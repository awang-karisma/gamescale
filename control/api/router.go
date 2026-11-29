package api

import (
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
)

type Config struct {
	MasterKey            [32]byte
	JWTSecret            []byte
	BootstrapAdminEmails []string
	TSAPIBaseURL         string
}

type Router struct {
	cfg          Config
	store        *store.Store
	tsClient     *tsapi.Client
	googleAuth   *auth.GoogleAuth
	mux          *http.ServeMux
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
		mux:        http.NewServeMux(),
	}
	r.registerRoutes()
	return r
}

func (r *Router) Handler() http.Handler {
	return r.mux
}

func jsonResponse(w http.ResponseWriter, code int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(data)
}

func jsonError(w http.ResponseWriter, code int, errCode, msg string) {
	jsonResponse(w, code, map[string]string{
		"error":   errCode,
		"message": msg,
	})
}

func (r *Router) registerRoutes() {
	requireUser := auth.RequireUser(r.cfg.JWTSecret, r.store)
	requireAdmin := auth.RequireAdmin(r.cfg.JWTSecret, r.store)
	requireServer := auth.RequireServerToken(r.store)

	// Auth routes
	r.mux.HandleFunc("GET /auth/google/start", r.handleGoogleStart)
	r.mux.HandleFunc("GET /auth/google/callback", r.handleGoogleCallback)
	r.mux.HandleFunc("POST /auth/token", r.handleExchangeToken)

	// User routes
	r.mux.Handle("GET /api/v1/me", requireUser(http.HandlerFunc(r.handleMe)))
	r.mux.Handle("POST /api/v1/enrollments", requireUser(http.HandlerFunc(r.handleCreateEnrollment)))
	r.mux.Handle("POST /api/v1/enrollments/{id}/claim", requireUser(http.HandlerFunc(r.handleClaimEnrollment)))
	r.mux.Handle("GET /api/v1/enrollments/{id}", requireUser(http.HandlerFunc(r.handleGetEnrollment)))
	r.mux.Handle("GET /api/v1/servers", requireUser(http.HandlerFunc(r.handleListServers)))

	// Admin routes
	r.mux.Handle("GET /api/v1/admin/tailscale-config", requireAdmin(http.HandlerFunc(r.handleGetTailscaleConfig)))
	r.mux.Handle("PUT /api/v1/admin/tailscale-config", requireAdmin(http.HandlerFunc(r.handlePutTailscaleConfig)))
	r.mux.Handle("GET /api/v1/admin/enrollments", requireAdmin(http.HandlerFunc(r.handleListEnrollments)))
	r.mux.Handle("POST /api/v1/admin/enrollments/{id}/approve", requireAdmin(http.HandlerFunc(r.handleApproveEnrollment)))
	r.mux.Handle("POST /api/v1/admin/enrollments/{id}/reject", requireAdmin(http.HandlerFunc(r.handleRejectEnrollment)))
	r.mux.Handle("POST /api/v1/admin/devices/{id}/revoke", requireAdmin(http.HandlerFunc(r.handleRevokeDevice)))
	r.mux.Handle("POST /api/v1/admin/users/{id}/block", requireAdmin(http.HandlerFunc(r.handleBlockUser)))
	r.mux.Handle("POST /api/v1/admin/servers", requireAdmin(http.HandlerFunc(r.handleCreateServer)))

	// Internal server routes
	r.mux.Handle("POST /api/v1/internal/servers/{id}/register", requireServer(http.HandlerFunc(r.handleRegisterServer)))
	r.mux.Handle("GET /api/v1/internal/devices/by-stable-id/{stableId}", requireServer(http.HandlerFunc(r.handleLookupDevice)))
}

// GET /auth/google/start?redirect_uri=...&state=...
func (r *Router) handleGoogleStart(w http.ResponseWriter, req *http.Request) {
	redirectURI := req.URL.Query().Get("redirect_uri")
	cliState := req.URL.Query().Get("state")

	authURL, _, err := r.googleAuth.StartLogin(redirectURI, cliState)
	if err != nil {
		jsonError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	http.Redirect(w, req, authURL, http.StatusFound)
}

// GET /auth/google/callback?code=...&state=...
func (r *Router) handleGoogleCallback(w http.ResponseWriter, req *http.Request) {
	state := req.URL.Query().Get("state")
	code := req.URL.Query().Get("code")

	pending, _, claims, err := r.googleAuth.HandleCallback(req.Context(), state, code)
	if err != nil {
		jsonError(w, http.StatusBadRequest, "oauth_error", err.Error())
		return
	}

	u, err := r.store.UpsertUser(claims.Sub, claims.Email, claims.Name, r.cfg.BootstrapAdminEmails)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	token, err := auth.SignToken(r.cfg.JWTSecret, u.ID, u.Role, 24*time.Hour)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "token_error", err.Error())
		return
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
	http.Redirect(w, req, targetURL, http.StatusFound)
}

// POST /auth/token
func (r *Router) handleExchangeToken(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	raw, ok := r.oneTimeCodes.LoadAndDelete(body.Code)
	if !ok {
		jsonError(w, http.StatusUnauthorized, "invalid_code", "one-time code invalid or already used")
		return
	}

	entry := raw.(oneTimeEntry)
	if time.Now().After(entry.expiresAt) {
		jsonError(w, http.StatusUnauthorized, "expired_code", "one-time code expired")
		return
	}

	jsonResponse(w, http.StatusOK, map[string]any{
		"accessToken": entry.token,
		"user":        entry.user,
	})
}

// GET /api/v1/me
func (r *Router) handleMe(w http.ResponseWriter, req *http.Request) {
	u := auth.UserFromContext(req.Context())
	devices, err := r.store.ListUserDevices(u.ID)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	jsonResponse(w, http.StatusOK, map[string]any{
		"user":    u,
		"devices": devices,
	})
}

// POST /api/v1/enrollments
func (r *Router) handleCreateEnrollment(w http.ResponseWriter, req *http.Request) {
	u := auth.UserFromContext(req.Context())
	if u.Status == "blocked" {
		jsonError(w, http.StatusForbidden, "forbidden", "user is blocked")
		return
	}

	var body struct {
		Name string `json:"name"`
	}
	_ = json.NewDecoder(req.Body).Decode(&body)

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
		jsonError(w, http.StatusBadRequest, "invalid_name", err.Error())
		return
	}

	inUse, err := r.store.HasActiveEnrollmentOrDeviceName(expectedHostname)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	if inUse {
		jsonError(w, http.StatusConflict, "conflict", "device name already in use")
		return
	}

	if !r.tsClient.Configured() {
		jsonError(w, http.StatusServiceUnavailable, "tailscale_unconfigured", "tailscale oauth is not configured")
		return
	}

	keyID, authKey, err := r.tsClient.CreateClientKey(req.Context())
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "tailscale_error", err.Error())
		return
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
		jsonError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	jsonResponse(w, http.StatusOK, map[string]any{
		"enrollmentId": enrollment.ID,
		"hostname":     expectedHostname,
		"authKey":      authKey,
		"expiresAt":    enrollment.ExpiresAt,
	})
}

// POST /api/v1/enrollments/{id}/claim
func (r *Router) handleClaimEnrollment(w http.ResponseWriter, req *http.Request) {
	u := auth.UserFromContext(req.Context())
	enrollmentID := req.PathValue("id")

	var body struct {
		NodeKey  string `json:"nodeKey"`
		StableID string `json:"stableId"`
	}
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	e, err := r.store.GetEnrollment(enrollmentID)
	if err != nil || e == nil {
		jsonError(w, http.StatusNotFound, "not_found", "enrollment not found")
		return
	}
	if e.UserID != u.ID {
		jsonError(w, http.StatusForbidden, "forbidden", "enrollment belongs to another user")
		return
	}
	if e.Status != "key_issued" && e.Status != "claimed" {
		jsonError(w, http.StatusBadRequest, "invalid_state", fmt.Sprintf("enrollment status is %s", e.Status))
		return
	}

	devices, err := r.tsClient.ListDevices(req.Context())
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "tailscale_error", err.Error())
		return
	}

	var matched *tsapi.Device
	for _, d := range devices {
		if d.NodeKey == body.NodeKey {
			matched = &d
			break
		}
	}

	if matched == nil {
		jsonError(w, http.StatusBadRequest, "device_not_found", "no matching tailscale device found for node key")
		return
	}

	if matched.Authorized {
		jsonError(w, http.StatusBadRequest, "invalid_device", "device is already authorized")
		return
	}

	hasClientTag := false
	for _, t := range matched.Tags {
		if t == "tag:gamescale-client" {
			hasClientTag = true
			break
		}
	}
	if !hasClientTag {
		jsonError(w, http.StatusBadRequest, "invalid_device", "device lacks tag:gamescale-client")
		return
	}

	if matched.Hostname != e.ExpectedHostname && matched.Name != e.ExpectedHostname {
		jsonError(w, http.StatusBadRequest, "invalid_device", fmt.Sprintf("hostname mismatch: got %q, expected %q", matched.Hostname, e.ExpectedHostname))
		return
	}

	if err := r.store.ClaimEnrollment(enrollmentID, body.NodeKey, body.StableID, matched.ID); err != nil {
		jsonError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	jsonResponse(w, http.StatusOK, map[string]any{
		"status":   "pending_approval",
		"deviceId": matched.ID,
	})
}

// GET /api/v1/enrollments/{id}
func (r *Router) handleGetEnrollment(w http.ResponseWriter, req *http.Request) {
	u := auth.UserFromContext(req.Context())
	enrollmentID := req.PathValue("id")

	e, err := r.store.GetEnrollment(enrollmentID)
	if err != nil || e == nil {
		jsonError(w, http.StatusNotFound, "not_found", "enrollment not found")
		return
	}
	if e.UserID != u.ID && u.Role != "admin" {
		jsonError(w, http.StatusForbidden, "forbidden", "enrollment belongs to another user")
		return
	}

	jsonResponse(w, http.StatusOK, map[string]any{
		"status": e.Status,
	})
}

// GET /api/v1/servers
func (r *Router) handleListServers(w http.ResponseWriter, req *http.Request) {
	u := auth.UserFromContext(req.Context())
	if u.Status == "blocked" {
		jsonError(w, http.StatusForbidden, "forbidden", "user is blocked")
		return
	}

	servers, err := r.store.ListActiveServers()
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	type serverItem struct {
		Name     string   `json:"name"`
		Hostname string   `json:"hostname"`
		Region   string   `json:"region"`
		Forwards []string `json:"forwards"`
	}

	var list []serverItem
	for _, s := range servers {
		var fwds []string
		_ = json.Unmarshal([]byte(s.ForwardsJSON), &fwds)
		list = append(list, serverItem{
			Name:     s.Name,
			Hostname: s.Hostname,
			Region:   s.Region,
			Forwards: fwds,
		})
	}

	jsonResponse(w, http.StatusOK, map[string]any{
		"servers": list,
	})
}

// GET /api/v1/admin/tailscale-config
func (r *Router) handleGetTailscaleConfig(w http.ResponseWriter, req *http.Request) {
	cfg, err := r.store.GetTailscaleConfig(r.cfg.MasterKey)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	if cfg == nil {
		jsonResponse(w, http.StatusOK, map[string]any{
			"configured": false,
		})
		return
	}

	mask := func(s string) string {
		if len(s) <= 4 {
			return "****"
		}
		return s[:4] + "..."
	}

	jsonResponse(w, http.StatusOK, map[string]any{
		"configured":    true,
		"tailnet":       cfg.Tailnet,
		"clientOauthId": mask(cfg.ClientOAuthID),
		"adminOauthId":  mask(cfg.AdminOAuthID),
		"updatedAt":     cfg.UpdatedAt,
	})
}

// PUT /api/v1/admin/tailscale-config
func (r *Router) handlePutTailscaleConfig(w http.ResponseWriter, req *http.Request) {
	u := auth.UserFromContext(req.Context())

	var body struct {
		Tailnet               string `json:"tailnet"`
		ClientOAuthID         string `json:"clientOauthId"`
		ClientOAuthSecret     string `json:"clientOauthSecret"`
		AdminOAuthID          string `json:"adminOauthId"`
		AdminOAuthSecret      string `json:"adminOauthSecret"`
		ConfirmReplaceTailnet bool   `json:"confirmReplaceTailnet"`
	}
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	testClient := tsapi.New(r.cfg.TSAPIBaseURL)
	testClient.Configure(body.ClientOAuthID, body.ClientOAuthSecret, body.AdminOAuthID, body.AdminOAuthSecret, body.Tailnet)
	if err := testClient.ValidateCredentials(req.Context()); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid_tailscale_credentials", err.Error())
		return
	}

	existing, _ := r.store.GetTailscaleConfig(r.cfg.MasterKey)
	if existing != nil && existing.Tailnet != body.Tailnet && !body.ConfirmReplaceTailnet {
		jsonError(w, http.StatusConflict, "tailnet_change_confirmation_required", "changing tailnet requires confirmReplaceTailnet=true")
		return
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
		jsonError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	r.tsClient.Configure(body.ClientOAuthID, body.ClientOAuthSecret, body.AdminOAuthID, body.AdminOAuthSecret, body.Tailnet)

	jsonResponse(w, http.StatusOK, map[string]any{
		"ok":             true,
		"tailnetChanged": changed,
	})
}

// GET /api/v1/admin/enrollments
func (r *Router) handleListEnrollments(w http.ResponseWriter, req *http.Request) {
	enrollments, err := r.store.ListPendingEnrollments()
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	jsonResponse(w, http.StatusOK, map[string]any{
		"enrollments": enrollments,
	})
}

// POST /api/v1/admin/enrollments/{id}/approve
func (r *Router) handleApproveEnrollment(w http.ResponseWriter, req *http.Request) {
	u := auth.UserFromContext(req.Context())
	enrollmentID := req.PathValue("id")

	e, err := r.store.GetEnrollment(enrollmentID)
	if err != nil || e == nil {
		jsonError(w, http.StatusNotFound, "not_found", "enrollment not found")
		return
	}

	if err := r.tsClient.AuthorizeDevice(req.Context(), e.TailscaleDeviceID, true); err != nil {
		jsonError(w, http.StatusInternalServerError, "tailscale_error", err.Error())
		return
	}

	if err := r.tsClient.SetDeviceName(req.Context(), e.TailscaleDeviceID, e.ExpectedHostname); err != nil {
		log.Printf("warning: set device name %s failed: %v", e.ExpectedHostname, err)
	}

	if err := r.store.ApproveEnrollment(enrollmentID, u.ID); err != nil {
		jsonError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	jsonResponse(w, http.StatusOK, map[string]any{
		"status": "approved",
	})
}

// POST /api/v1/admin/enrollments/{id}/reject
func (r *Router) handleRejectEnrollment(w http.ResponseWriter, req *http.Request) {
	enrollmentID := req.PathValue("id")

	var body struct {
		BlockUser bool `json:"blockUser"`
	}
	_ = json.NewDecoder(req.Body).Decode(&body)

	e, err := r.store.GetEnrollment(enrollmentID)
	if err != nil || e == nil {
		jsonError(w, http.StatusNotFound, "not_found", "enrollment not found")
		return
	}

	if e.TailscaleDeviceID != "" {
		_ = r.tsClient.DeleteDevice(req.Context(), e.TailscaleDeviceID)
	}

	if _, err := r.store.RejectEnrollment(enrollmentID); err != nil {
		jsonError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	if body.BlockUser {
		devIDs, _ := r.store.BlockUser(e.UserID)
		for _, devID := range devIDs {
			_ = r.tsClient.DeleteDevice(req.Context(), devID)
		}
	}

	jsonResponse(w, http.StatusOK, map[string]any{
		"status": "rejected",
	})
}

// POST /api/v1/admin/devices/{id}/revoke
func (r *Router) handleRevokeDevice(w http.ResponseWriter, req *http.Request) {
	deviceID := req.PathValue("id")

	tsDevID, err := r.store.RevokeDevice(deviceID)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	if tsDevID != "" {
		_ = r.tsClient.DeleteDevice(req.Context(), tsDevID)
	}

	jsonResponse(w, http.StatusOK, map[string]any{
		"status": "revoked",
	})
}

// POST /api/v1/admin/users/{id}/block
func (r *Router) handleBlockUser(w http.ResponseWriter, req *http.Request) {
	userID := req.PathValue("id")

	devIDs, err := r.store.BlockUser(userID)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	for _, devID := range devIDs {
		_ = r.tsClient.DeleteDevice(req.Context(), devID)
	}

	jsonResponse(w, http.StatusOK, map[string]any{
		"status": "blocked",
	})
}

// POST /api/v1/admin/servers
func (r *Router) handleCreateServer(w http.ResponseWriter, req *http.Request) {
	u := auth.UserFromContext(req.Context())

	var body struct {
		Name     string   `json:"name"`
		Region   string   `json:"region"`
		Forwards []string `json:"forwards"`
	}
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	hostname, err := cli.FormatNodeHostname("server", body.Name)
	if err != nil {
		jsonError(w, http.StatusBadRequest, "invalid_name", err.Error())
		return
	}

	if !r.tsClient.Configured() {
		jsonError(w, http.StatusServiceUnavailable, "tailscale_unconfigured", "tailscale oauth is not configured")
		return
	}

	_, authKey, err := r.tsClient.CreateServerKey(req.Context())
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "tailscale_error", err.Error())
		return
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
		jsonError(w, http.StatusBadRequest, "invalid_forwards", err.Error())
		return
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
		jsonError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	jsonResponse(w, http.StatusOK, map[string]any{
		"serverId":     serverID,
		"hostname":     hostname,
		"authKey":      authKey,
		"serviceToken": serviceToken,
	})
}

// POST /api/v1/internal/servers/{id}/register
func (r *Router) handleRegisterServer(w http.ResponseWriter, req *http.Request) {
	srv := auth.ServerFromContext(req.Context())
	serverID := req.PathValue("id")
	if srv.ID != serverID {
		jsonError(w, http.StatusForbidden, "forbidden", "server id does not match token")
		return
	}

	var body struct {
		NodeKey  string `json:"nodeKey"`
		StableID string `json:"stableId"`
	}
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	devices, err := r.tsClient.ListDevices(req.Context())
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "tailscale_error", err.Error())
		return
	}

	var matched *tsapi.Device
	for _, d := range devices {
		if d.NodeKey == body.NodeKey {
			matched = &d
			break
		}
	}

	if matched == nil {
		jsonError(w, http.StatusBadRequest, "device_not_found", "device with matching node key not found")
		return
	}

	if !matched.Authorized {
		jsonError(w, http.StatusBadRequest, "invalid_device", "server node must be preauthorized")
		return
	}

	hasServerTag := false
	for _, t := range matched.Tags {
		if t == "tag:gamescale-server" {
			hasServerTag = true
			break
		}
	}
	if !hasServerTag {
		jsonError(w, http.StatusBadRequest, "invalid_device", "server node lacks tag:gamescale-server")
		return
	}

	if matched.Hostname != srv.Hostname && matched.Name != srv.Hostname {
		jsonError(w, http.StatusBadRequest, "invalid_device", fmt.Sprintf("hostname mismatch: got %q, expected %q", matched.Hostname, srv.Hostname))
		return
	}

	if err := r.store.RegisterGameServer(serverID, matched.ID, body.StableID); err != nil {
		jsonError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	jsonResponse(w, http.StatusOK, map[string]any{
		"status": "active",
	})
}

// GET /api/v1/internal/devices/by-stable-id/{stableId}
func (r *Router) handleLookupDevice(w http.ResponseWriter, req *http.Request) {
	stableID := req.PathValue("stableId")

	dev, usr, err := r.store.GetDeviceByStableID(stableID)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	if dev == nil || usr == nil {
		jsonError(w, http.StatusNotFound, "not_found", "device not found")
		return
	}

	allowed := dev.Status == "approved" && usr.Status == "active"
	jsonResponse(w, http.StatusOK, map[string]any{
		"allowed":      allowed,
		"userId":       usr.ID,
		"email":        usr.Email,
		"displayName":  usr.DisplayName,
		"role":         usr.Role,
		"deviceStatus": dev.Status,
		"userStatus":   usr.Status,
	})
}
