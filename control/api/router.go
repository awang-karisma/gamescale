package api

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"gamescale/control/auth"
	"gamescale/control/store"
	"gamescale/control/tsapi"
	"gamescale/internal/cli"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/gofiber/fiber/v3/middleware/session"
)

type Config struct {
	MasterKey            [32]byte
	JWTSecret            []byte
	BootstrapAdminEmails []string
	TSAPIBaseURL         string
	PublicURL            string
}

type Router struct {
	cfg          Config
	store        *store.Store
	tsClient     *tsapi.Client
	googleAuth   *auth.GoogleAuth
	app          *fiber.App
	adminSessions *session.Store
	adminOrigin string
	oneTimeCodes sync.Map // code string -> oneTimeEntry
}

type oneTimeEntry struct {
	token     string
	user      store.User
	expiresAt time.Time
}

func NewRouter(cfg Config, st *store.Store, tsClient *tsapi.Client, gAuth *auth.GoogleAuth) *Router {
	r := &Router{
		cfg:        cfg,
		store:      st,
		tsClient:   tsClient,
		googleAuth: gAuth,
		app:        fiber.New(fiber.Config{CaseSensitive: true, StrictRouting: true}),
	}
	r.app.Use(recover.New())
	r.initAdminSessions()
	r.registerOpenAPI()
	return r
}

func (r *Router) App() *fiber.App {
	return r.app
}

func jsonResponse(c fiber.Ctx, code int, data any) {
	c.Set("Content-Type", "application/json")
	c.Status(code)
	_ = json.NewEncoder(c.Response().BodyWriter()).Encode(data)
}

func jsonError(c fiber.Ctx, code int, errCode, msg string) {
	jsonResponse(c, code, errorResponse{Error: errCode, Message: msg})
}

// GET /auth/google/start?redirect_uri=...&state=...
func (r *Router) handleGoogleStart(c fiber.Ctx) error {
	redirectURI := strings.Clone(c.Query("redirect_uri"))
	cliState := strings.Clone(c.Query("state"))

	authURL, _, err := r.googleAuth.StartLogin(redirectURI, cliState)
	if err != nil {
		jsonError(c, http.StatusBadRequest, "invalid_request", err.Error())
		return nil
	}
	return c.Redirect().Status(http.StatusFound).To(authURL)
}

// GET /auth/google/callback?code=...&state=...
func (r *Router) handleGoogleCallback(c fiber.Ctx) error {
	noStore(c)
	state := c.Query("state")
	code := c.Query("code")
	var browserSession *session.Session
	var browserState string
	if r.adminSessions != nil && c.Cookies(adminCookie) != "" {
		var err error
		browserSession, err = r.adminSessions.Get(c)
		if err == nil {
			defer browserSession.Release()
			browserState, _ = browserSession.Get("oauth_state").(string)
		}
	}
	pending, _, claims, err := r.googleAuth.HandleCallback(c.Context(), state, code, browserState)
	bound := pending != nil && pending.BrowserAdmin && browserState != "" && browserState == state
	if err != nil {
		if bound {
			if destroyErr := browserSession.Destroy(); destroyErr != nil { log.Printf("admin session error: %v", destroyErr) }
			return c.Redirect().Status(http.StatusFound).To("/admin/?login=error")
		}
		jsonError(c, http.StatusBadRequest, "oauth_error", err.Error())
		return nil
	}

	u, err := r.store.UpsertUser(claims.Sub, claims.Email, claims.Name, r.cfg.BootstrapAdminEmails)
	if err != nil {
		if bound {
			if destroyErr := browserSession.Destroy(); destroyErr != nil { log.Printf("admin session error: %v", destroyErr) }
			return c.Redirect().Status(http.StatusFound).To("/admin/?login=error")
		}
		jsonError(c, http.StatusInternalServerError, "store_error", err.Error())
		return nil
	}
	if bound {
		if u.Role != "admin" || u.Status == "blocked" {
			if err := browserSession.Destroy(); err != nil { log.Printf("admin session error: %v", err); return c.Redirect().Status(http.StatusFound).To("/admin/?login=error") }
			return c.Redirect().Status(http.StatusFound).To("/admin/?login=denied")
		}
		if err := browserSession.Regenerate(); err != nil {
			log.Printf("admin session error: %v", err)
			if err := browserSession.Destroy(); err != nil { log.Printf("admin session error: %v", err) }
			return c.Redirect().Status(http.StatusFound).To("/admin/?login=error")
		}
		browserSession.Delete("oauth_state")
		browserSession.Set("user_id", u.ID)
		browserSession.SetIdleTimeout(8*time.Hour)
		if err := browserSession.Save(); err != nil {
			log.Printf("admin session error: %v", err)
			if err := browserSession.Destroy(); err != nil { log.Printf("admin session error: %v", err) }
			return c.Redirect().Status(http.StatusFound).To("/admin/?login=error")
		}
		return c.Redirect().Status(http.StatusFound).To("/admin/")
	}

	token, err := auth.SignToken(r.cfg.JWTSecret, u.ID, u.Role, 24*time.Hour)
	if err != nil {
		jsonError(c, http.StatusInternalServerError, "token_error", err.Error())
		return nil
	}

	var codeBytes [32]byte
	_, _ = rand.Read(codeBytes[:])
	oneTimeCode := hex.EncodeToString(codeBytes[:])

	r.oneTimeCodes.Store(oneTimeCode, oneTimeEntry{
		token:     token,
		user:      u,
		expiresAt: time.Now().Add(60 * time.Second),
	})

	sep := "?"
	if strings.Contains(pending.RedirectURI, "?") {
		sep = "&"
	}
	targetURL := fmt.Sprintf("%s%scode=%s&state=%s", pending.RedirectURI, sep, oneTimeCode, pending.CLIState)
	return c.Redirect().Status(http.StatusFound).To(targetURL)
}

// POST /auth/token
func (r *Router) handleExchangeToken(c fiber.Ctx) error {
	var body tokenExchangeRequest
	if err := json.NewDecoder(bytes.NewReader(c.Body())).Decode(&body); err != nil {
		jsonError(c, http.StatusBadRequest, "invalid_json", err.Error())
		return nil
	}

	raw, ok := r.oneTimeCodes.LoadAndDelete(body.Code)
	if !ok {
		jsonError(c, http.StatusUnauthorized, "invalid_code", "one-time code invalid or already used")
		return nil
	}

	entry := raw.(oneTimeEntry)
	if time.Now().After(entry.expiresAt) {
		jsonError(c, http.StatusUnauthorized, "expired_code", "one-time code expired")
		return nil
	}

	jsonResponse(c, http.StatusOK, tokenExchangeResponse{
		AccessToken: entry.token,
		User:        entry.user,
	})
	return nil
}

// GET /api/v1/me
func (r *Router) handleMe(c fiber.Ctx) error {
	u := auth.UserFromContext(c.Context())
	devices, err := r.store.ListUserDevices(u.ID)
	if err != nil {
		jsonError(c, http.StatusInternalServerError, "store_error", err.Error())
		return nil
	}
	jsonResponse(c, http.StatusOK, meResponse{
		User:    u,
		Devices: devices,
	})
	return nil
}

// POST /api/v1/enrollments
func (r *Router) handleCreateEnrollment(c fiber.Ctx) error {
	u := auth.UserFromContext(c.Context())
	if u.Status == "blocked" {
		jsonError(c, http.StatusForbidden, "forbidden", "user is blocked")
		return nil
	}

	var body createEnrollmentRequest
	_ = json.NewDecoder(bytes.NewReader(c.Body())).Decode(&body)

	name := strings.TrimSpace(body.Name)
	if name == "" {
		parts := strings.SplitN(u.Email, "@", 2)
		local := parts[0]
		var b [2]byte
		_, _ = rand.Read(b[:])
		name = fmt.Sprintf("%s-%s", local, hex.EncodeToString(b[:]))
	}

	expectedHostname, err := cli.FormatNodeHostname("client", name)
	if err != nil {
		jsonError(c, http.StatusBadRequest, "invalid_name", err.Error())
		return nil
	}

	inUse, err := r.store.HasActiveEnrollmentOrDeviceName(expectedHostname)
	if err != nil {
		jsonError(c, http.StatusInternalServerError, "store_error", err.Error())
		return nil
	}
	if inUse {
		jsonError(c, http.StatusConflict, "conflict", "device name already in use")
		return nil
	}

	if !r.tsClient.Configured() {
		jsonError(c, http.StatusServiceUnavailable, "tailscale_unconfigured", "tailscale oauth is not configured")
		return nil
	}

	keyID, authKey, err := r.tsClient.CreateClientKey(c.Context())
	if err != nil {
		jsonError(c, http.StatusInternalServerError, "tailscale_error", err.Error())
		return nil
	}

	enrollment := store.Enrollment{
		ID:               store.NewID(),
		UserID:           u.ID,
		ExpectedHostname: expectedHostname,
		TailscaleKeyID:   keyID,
		Status:           "key_issued",
		ExpiresAt:        time.Now().Add(15 * time.Minute),
		CreatedAt:        time.Now(),
	}

	if err := r.store.CreateEnrollment(enrollment); err != nil {
		jsonError(c, http.StatusInternalServerError, "store_error", err.Error())
		return nil
	}

	jsonResponse(c, http.StatusOK, createEnrollmentResponse{
		EnrollmentID: enrollment.ID,
		Hostname:     expectedHostname,
		AuthKey:      authKey,
		ExpiresAt:    enrollment.ExpiresAt,
	})
	return nil
}

// POST /api/v1/enrollments/{id}/claim
func (r *Router) handleClaimEnrollment(c fiber.Ctx) error {
	u := auth.UserFromContext(c.Context())
	enrollmentID := c.Params("id")

	var body nodeIdentityRequest
	if err := json.NewDecoder(bytes.NewReader(c.Body())).Decode(&body); err != nil {
		jsonError(c, http.StatusBadRequest, "invalid_json", err.Error())
		return nil
	}

	e, err := r.store.GetEnrollment(enrollmentID)
	if err != nil || e == nil {
		jsonError(c, http.StatusNotFound, "not_found", "enrollment not found")
		return nil
	}
	if e.UserID != u.ID {
		jsonError(c, http.StatusForbidden, "forbidden", "enrollment belongs to another user")
		return nil
	}
	if e.Status != "key_issued" && e.Status != "claimed" {
		jsonError(c, http.StatusBadRequest, "invalid_state", fmt.Sprintf("enrollment status is %s", e.Status))
		return nil
	}

	devices, err := r.tsClient.ListDevices(c.Context())
	if err != nil {
		jsonError(c, http.StatusInternalServerError, "tailscale_error", err.Error())
		return nil
	}

	var matched *tsapi.Device
	for _, d := range devices {
		if d.NodeKey == body.NodeKey {
			matched = &d
			break
		}
	}

	if matched == nil {
		jsonError(c, http.StatusBadRequest, "device_not_found", "no matching tailscale device found for node key")
		return nil
	}

	if matched.Authorized {
		jsonError(c, http.StatusBadRequest, "invalid_device", "device is already authorized")
		return nil
	}

	hasClientTag := false
	for _, t := range matched.Tags {
		if t == "tag:gamescale-client" {
			hasClientTag = true
			break
		}
	}
	if !hasClientTag {
		jsonError(c, http.StatusBadRequest, "invalid_device", "device lacks tag:gamescale-client")
		return nil
	}

	if matched.Hostname != e.ExpectedHostname && matched.Name != e.ExpectedHostname {
		jsonError(c, http.StatusBadRequest, "invalid_device", fmt.Sprintf("hostname mismatch: got %q, expected %q", matched.Hostname, e.ExpectedHostname))
		return nil
	}

	if err := r.store.ClaimEnrollment(enrollmentID, body.NodeKey, body.StableID, matched.ID); err != nil {
		jsonError(c, http.StatusInternalServerError, "store_error", err.Error())
		return nil
	}

	jsonResponse(c, http.StatusOK, claimEnrollmentResponse{
		Status:   "pending_approval",
		DeviceID: matched.ID,
	})
	return nil
}

// GET /api/v1/enrollments/{id}
func (r *Router) handleGetEnrollment(c fiber.Ctx) error {
	u := auth.UserFromContext(c.Context())
	enrollmentID := c.Params("id")

	e, err := r.store.GetEnrollment(enrollmentID)
	if err != nil || e == nil {
		jsonError(c, http.StatusNotFound, "not_found", "enrollment not found")
		return nil
	}
	if e.UserID != u.ID && u.Role != "admin" {
		jsonError(c, http.StatusForbidden, "forbidden", "enrollment belongs to another user")
		return nil
	}

	jsonResponse(c, http.StatusOK, statusResponse{
		Status: e.Status,
	})
	return nil
}

// GET /api/v1/servers
func (r *Router) handleListServers(c fiber.Ctx) error {
	u := auth.UserFromContext(c.Context())
	if u.Status == "blocked" {
		jsonError(c, http.StatusForbidden, "forbidden", "user is blocked")
		return nil
	}

	servers, err := r.store.ListActiveServers()
	if err != nil {
		jsonError(c, http.StatusInternalServerError, "store_error", err.Error())
		return nil
	}

	var list []serverListItem
	for _, s := range servers {
		var fwds []string
		_ = json.Unmarshal([]byte(s.ForwardsJSON), &fwds)
		list = append(list, serverListItem{
			Name:     s.Name,
			Hostname: s.Hostname,
			Region:   s.Region,
			Forwards: fwds,
		})
	}

	jsonResponse(c, http.StatusOK, serverListResponse{
		Servers: list,
	})
	return nil
}

// GET /api/v1/admin/tailscale-config
func (r *Router) handleGetTailscaleConfig(c fiber.Ctx) error {
	cfg, err := r.store.GetTailscaleConfig(r.cfg.MasterKey)
	if err != nil {
		jsonError(c, http.StatusInternalServerError, "store_error", err.Error())
		return nil
	}
	if cfg == nil {
		jsonResponse(c, http.StatusOK, tailscaleConfigResponse{Configured: false})
		return nil
	}

	mask := func(s string) string {
		if len(s) <= 4 {
			return "****"
		}
		return s[:4] + "..."
	}

	clientOAuthID := mask(cfg.ClientOAuthID)
	adminOAuthID := mask(cfg.AdminOAuthID)
	jsonResponse(c, http.StatusOK, tailscaleConfigResponse{
		Configured:    true,
		Tailnet:       &cfg.Tailnet,
		ClientOAuthID: &clientOAuthID,
		AdminOAuthID:  &adminOAuthID,
		UpdatedAt:     &cfg.UpdatedAt,
	})
	return nil
}

// PUT /api/v1/admin/tailscale-config
func (r *Router) handlePutTailscaleConfig(c fiber.Ctx) error {
	u := auth.UserFromContext(c.Context())

	var body putTailscaleConfigRequest
	if err := json.NewDecoder(bytes.NewReader(c.Body())).Decode(&body); err != nil {
		jsonError(c, http.StatusBadRequest, "invalid_json", err.Error())
		return nil
	}

	testClient := tsapi.New(r.cfg.TSAPIBaseURL)
	testClient.Configure(body.ClientOAuthID, body.ClientOAuthSecret, body.AdminOAuthID, body.AdminOAuthSecret, body.Tailnet)
	if err := testClient.ValidateCredentials(c.Context()); err != nil {
		jsonError(c, http.StatusBadRequest, "invalid_tailscale_credentials", err.Error())
		return nil
	}

	existing, _ := r.store.GetTailscaleConfig(r.cfg.MasterKey)
	if existing != nil && existing.Tailnet != body.Tailnet && !body.ConfirmReplaceTailnet {
		jsonError(c, http.StatusConflict, "tailnet_change_confirmation_required", "changing tailnet requires confirmReplaceTailnet=true")
		return nil
	}

	tailscaleCfg := store.TailscaleConfig{
		Tailnet:           body.Tailnet,
		ClientOAuthID:     body.ClientOAuthID,
		ClientOAuthSecret: body.ClientOAuthSecret,
		AdminOAuthID:      body.AdminOAuthID,
		AdminOAuthSecret:  body.AdminOAuthSecret,
		UpdatedBy:         u.ID,
	}

	changed, err := r.store.UpsertTailscaleConfig(tailscaleCfg, r.cfg.MasterKey)
	if err != nil {
		jsonError(c, http.StatusInternalServerError, "store_error", err.Error())
		return nil
	}

	r.tsClient.Configure(body.ClientOAuthID, body.ClientOAuthSecret, body.AdminOAuthID, body.AdminOAuthSecret, body.Tailnet)

	jsonResponse(c, http.StatusOK, putTailscaleConfigResponse{
		OK:             true,
		TailnetChanged: changed,
	})
	return nil
}

// GET /api/v1/admin/enrollments
func (r *Router) handleListEnrollments(c fiber.Ctx) error {
	enrollments, err := r.store.ListPendingEnrollments()
	if err != nil {
		jsonError(c, http.StatusInternalServerError, "store_error", err.Error())
		return nil
	}
	jsonResponse(c, http.StatusOK, enrollmentListResponse{
		Enrollments: enrollments,
	})
	return nil
}

// POST /api/v1/admin/enrollments/{id}/approve
func (r *Router) handleApproveEnrollment(c fiber.Ctx) error {
	u := auth.UserFromContext(c.Context())
	enrollmentID := c.Params("id")

	e, err := r.store.GetEnrollment(enrollmentID)
	if err != nil || e == nil {
		jsonError(c, http.StatusNotFound, "not_found", "enrollment not found")
		return nil
	}

	if err := r.tsClient.AuthorizeDevice(c.Context(), e.TailscaleDeviceID, true); err != nil {
		jsonError(c, http.StatusInternalServerError, "tailscale_error", err.Error())
		return nil
	}

	if err := r.tsClient.SetDeviceName(c.Context(), e.TailscaleDeviceID, e.ExpectedHostname); err != nil {
		log.Printf("warning: set device name %s failed: %v", e.ExpectedHostname, err)
	}

	if err := r.store.ApproveEnrollment(enrollmentID, u.ID); err != nil {
		jsonError(c, http.StatusInternalServerError, "store_error", err.Error())
		return nil
	}

	jsonResponse(c, http.StatusOK, statusResponse{
		Status: "approved",
	})
	return nil
}

// POST /api/v1/admin/enrollments/{id}/reject
func (r *Router) handleRejectEnrollment(c fiber.Ctx) error {
	enrollmentID := c.Params("id")

	var body rejectEnrollmentRequest
	_ = json.NewDecoder(bytes.NewReader(c.Body())).Decode(&body)

	e, err := r.store.GetEnrollment(enrollmentID)
	if err != nil || e == nil {
		jsonError(c, http.StatusNotFound, "not_found", "enrollment not found")
		return nil
	}

	if e.TailscaleDeviceID != "" {
		_ = r.tsClient.DeleteDevice(c.Context(), e.TailscaleDeviceID)
	}

	if _, err := r.store.RejectEnrollment(enrollmentID); err != nil {
		jsonError(c, http.StatusInternalServerError, "store_error", err.Error())
		return nil
	}

	if body.BlockUser {
		devIDs, _ := r.store.BlockUser(e.UserID)
		for _, devID := range devIDs {
			_ = r.tsClient.DeleteDevice(c.Context(), devID)
		}
	}

	jsonResponse(c, http.StatusOK, statusResponse{
		Status: "rejected",
	})
	return nil
}

// POST /api/v1/admin/devices/{id}/revoke
func (r *Router) handleRevokeDevice(c fiber.Ctx) error {
	deviceID := c.Params("id")

	tsDevID, err := r.store.RevokeDevice(deviceID)
	if err != nil {
		jsonError(c, http.StatusInternalServerError, "store_error", err.Error())
		return nil
	}

	if tsDevID != "" {
		_ = r.tsClient.DeleteDevice(c.Context(), tsDevID)
	}

	jsonResponse(c, http.StatusOK, statusResponse{
		Status: "revoked",
	})
	return nil
}

// POST /api/v1/admin/users/{id}/block
func (r *Router) handleBlockUser(c fiber.Ctx) error {
	userID := c.Params("id")

	devIDs, err := r.store.BlockUser(userID)
	if err != nil {
		jsonError(c, http.StatusInternalServerError, "store_error", err.Error())
		return nil
	}

	for _, devID := range devIDs {
		_ = r.tsClient.DeleteDevice(c.Context(), devID)
	}

	jsonResponse(c, http.StatusOK, statusResponse{
		Status: "blocked",
	})
	return nil
}

// POST /api/v1/admin/servers
func (r *Router) handleCreateServer(c fiber.Ctx) error {
	u := auth.UserFromContext(c.Context())

	var body createServerRequest
	if err := json.NewDecoder(bytes.NewReader(c.Body())).Decode(&body); err != nil {
		jsonError(c, http.StatusBadRequest, "invalid_json", err.Error())
		return nil
	}

	hostname, err := cli.FormatNodeHostname("server", body.Name)
	if err != nil {
		jsonError(c, http.StatusBadRequest, "invalid_name", err.Error())
		return nil
	}

	if !r.tsClient.Configured() {
		jsonError(c, http.StatusServiceUnavailable, "tailscale_unconfigured", "tailscale oauth is not configured")
		return nil
	}

	_, authKey, err := r.tsClient.CreateServerKey(c.Context())
	if err != nil {
		jsonError(c, http.StatusInternalServerError, "tailscale_error", err.Error())
		return nil
	}

	var tokenBytes [32]byte
	_, _ = rand.Read(tokenBytes[:])
	serviceToken := hex.EncodeToString(tokenBytes[:])
	tokenHash := hex.EncodeToString(func() []byte {
		h := sha256.Sum256([]byte(serviceToken))
		return h[:]
	}())

	forwardsJSON, err := json.Marshal(body.Forwards)
	if err != nil {
		jsonError(c, http.StatusBadRequest, "invalid_forwards", err.Error())
		return nil
	}

	serverID := store.NewID()
	srv := store.GameServer{
		ID:               serverID,
		Name:             body.Name,
		Hostname:         hostname,
		Region:           body.Region,
		ForwardsJSON:     string(forwardsJSON),
		ServiceTokenHash: tokenHash,
		Status:           "provisioning",
		CreatedBy:        u.ID,
		CreatedAt:        time.Now(),
	}

	if err := r.store.CreateGameServer(srv); err != nil {
		jsonError(c, http.StatusInternalServerError, "store_error", err.Error())
		return nil
	}

	jsonResponse(c, http.StatusOK, createServerResponse{
		ServerID:     serverID,
		Hostname:     hostname,
		AuthKey:      authKey,
		ServiceToken: serviceToken,
	})
	return nil
}

// POST /api/v1/internal/servers/{id}/register
func (r *Router) handleRegisterServer(c fiber.Ctx) error {
	srv := auth.ServerFromContext(c.Context())
	serverID := c.Params("id")
	if srv.ID != serverID {
		jsonError(c, http.StatusForbidden, "forbidden", "server id does not match token")
		return nil
	}

	var body nodeIdentityRequest
	if err := json.NewDecoder(bytes.NewReader(c.Body())).Decode(&body); err != nil {
		jsonError(c, http.StatusBadRequest, "invalid_json", err.Error())
		return nil
	}

	devices, err := r.tsClient.ListDevices(c.Context())
	if err != nil {
		jsonError(c, http.StatusInternalServerError, "tailscale_error", err.Error())
		return nil
	}

	var matched *tsapi.Device
	for _, d := range devices {
		if d.NodeKey == body.NodeKey {
			matched = &d
			break
		}
	}

	if matched == nil {
		jsonError(c, http.StatusBadRequest, "device_not_found", "device with matching node key not found")
		return nil
	}

	if !matched.Authorized {
		jsonError(c, http.StatusBadRequest, "invalid_device", "server node must be preauthorized")
		return nil
	}

	hasServerTag := false
	for _, t := range matched.Tags {
		if t == "tag:gamescale-server" {
			hasServerTag = true
			break
		}
	}
	if !hasServerTag {
		jsonError(c, http.StatusBadRequest, "invalid_device", "server node lacks tag:gamescale-server")
		return nil
	}

	if matched.Hostname != srv.Hostname && matched.Name != srv.Hostname {
		jsonError(c, http.StatusBadRequest, "invalid_device", fmt.Sprintf("hostname mismatch: got %q, expected %q", matched.Hostname, srv.Hostname))
		return nil
	}

	if err := r.store.RegisterGameServer(serverID, matched.ID, body.StableID); err != nil {
		jsonError(c, http.StatusInternalServerError, "store_error", err.Error())
		return nil
	}

	jsonResponse(c, http.StatusOK, statusResponse{
		Status: "active",
	})
	return nil
}

// GET /api/v1/internal/devices/by-stable-id/{stableId}
func (r *Router) handleLookupDevice(c fiber.Ctx) error {
	stableID := c.Params("stableId")

	dev, usr, err := r.store.GetDeviceByStableID(stableID)
	if err != nil {
		jsonError(c, http.StatusInternalServerError, "store_error", err.Error())
		return nil
	}
	if dev == nil || usr == nil {
		jsonError(c, http.StatusNotFound, "not_found", "device not found")
		return nil
	}

	allowed := dev.Status == "approved" && usr.Status == "active"
	jsonResponse(c, http.StatusOK, lookupDeviceResponse{
		Allowed:      allowed,
		UserID:       usr.ID,
		Email:        usr.Email,
		DisplayName:  usr.DisplayName,
		Role:         usr.Role,
		DeviceStatus: dev.Status,
		UserStatus:   usr.Status,
	})
	return nil
}
