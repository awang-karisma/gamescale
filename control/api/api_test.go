package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gamescale/control/auth"
	"gamescale/control/store"
	"gamescale/control/tsapi"
	"gamescale/internal/testutil/fakegoogle"
	"gamescale/internal/testutil/faketsapi"
	"gamescale/internal/testutil/fiberhttp"

	"github.com/gofiber/fiber/v3"
)

type testRig struct {
	store      *store.Store
	tsClient   *tsapi.Client
	fakeGoogle *fakegoogle.Server
	fakeTSAPI  *faketsapi.Server
	serverURL  string
	masterKey  [32]byte
	jwtSecret  []byte
}

func setupTestRig(t *testing.T, bootstrapAdmins []string) *testRig {
	t.Helper()

	var mk [32]byte
	_, _ = rand.Read(mk[:])
	jwtSecret := []byte("01234567890123456789012345678901")

	dbPath := filepath.Join(t.TempDir(), "control.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	fakeGoogle, err := fakegoogle.NewServer("client-id-test")
	if err != nil {
		t.Fatalf("new fake google: %v", err)
	}
	t.Cleanup(fakeGoogle.Close)

	fakeTS := faketsapi.NewServer()
	t.Cleanup(fakeTS.Close)

	tsClient := tsapi.New(fakeTS.URL())
	tsClient.Configure("cid", "csec", "aid", "asec", "test.ts.net")

	routerCfg := Config{
		MasterKey:            mk,
		JWTSecret:            jwtSecret,
		BootstrapAdminEmails: bootstrapAdmins,
		TSAPIBaseURL:         fakeTS.URL(),
	}
	serverURL := fiberhttp.Serve(t, func(baseURL string) *fiber.App {
		gAuth, err := auth.NewGoogleAuth(context.Background(), "client-id-test", "client-secret-test", fakeGoogle.URL(), baseURL)
		if err != nil {
			t.Fatalf("new google auth: %v", err)
		}
		routerCfg.PublicURL = baseURL
		return NewRouter(routerCfg, st, tsClient, gAuth).App()
	})

	return &testRig{
		store:      st,
		tsClient:   tsClient,
		fakeGoogle: fakeGoogle,
		fakeTSAPI:  fakeTS,
		serverURL:  serverURL,
		masterKey:  mk,
		jwtSecret:  jwtSecret,
	}
}

func (r *testRig) doReq(t *testing.T, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		bodyReader = bytes.NewReader(b)
	}

	req, err := http.NewRequest(method, r.serverURL+path, bodyReader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}

	var parsed map[string]any
	if len(respBytes) > 0 && respBytes[0] == '{' {
		_ = json.Unmarshal(respBytes, &parsed)
	}
	return resp.StatusCode, parsed
}

func TestControlAPI(t *testing.T) {
	rig := setupTestRig(t, []string{"admin@example.com"})

	// 1. Bootstrap admin email gets role=admin, status=active on first login
	rig.fakeGoogle.SetNextUser("code-admin", fakegoogle.UserClaims{
		Sub:   "sub-admin",
		Email: "admin@example.com",
		Name:  "Admin Alice",
	})

	// Login flow
	// a. GET /auth/google/start
	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	startResp, err := client.Get(rig.serverURL + "/auth/google/start?redirect_uri=http://127.0.0.1:9999/callback&state=cli-state-1")
	if err != nil || startResp.StatusCode != http.StatusFound {
		t.Fatalf("start login failed: code=%d err=%v", startResp.StatusCode, err)
	}
	loc := startResp.Header.Get("Location")
	if loc == "" {
		t.Fatal("expected Location header in start response")
	}

	// Extract internal state from Google auth URL
	var internalState string
	fmt.Sscanf(loc[strings.Index(loc, "state=")+6:], "%s", &internalState)
	if idx := strings.Index(internalState, "&"); idx != -1 {
		internalState = internalState[:idx]
	}

	// b. Callback
	cbResp, err := client.Get(fmt.Sprintf("%s/auth/google/callback?state=%s&code=code-admin", rig.serverURL, internalState))
	if err != nil || cbResp.StatusCode != http.StatusFound {
		t.Fatalf("callback failed: code=%d err=%v", cbResp.StatusCode, err)
	}
	cbLoc := cbResp.Header.Get("Location")
	// Extract one-time code
	var oneTimeCode string
	fmt.Sscanf(cbLoc[strings.Index(cbLoc, "code=")+5:], "%s", &oneTimeCode)
	if idx := strings.Index(oneTimeCode, "&"); idx != -1 {
		oneTimeCode = oneTimeCode[:idx]
	}

	// c. Exchange token
	code, tokenResp := rig.doReq(t, "POST", "/auth/token", "", map[string]string{"code": oneTimeCode})
	if code != http.StatusOK {
		t.Fatalf("exchange token failed: %d, %+v", code, tokenResp)
	}
	adminToken := tokenResp["accessToken"].(string)
	userObj := tokenResp["user"].(map[string]any)
	if userObj["role"] != "admin" || userObj["status"] != "active" {
		t.Fatalf("bootstrap admin role=%v status=%v want admin/active", userObj["role"], userObj["status"])
	}

	// 2. Normal player login
	player, _ := rig.store.UpsertUser("sub-bob", "bob@example.com", "Bob", nil)
	playerToken, _ := auth.SignToken(rig.jwtSecret, player.ID, player.Role, time.Hour)

	// Non-admin rejected on /admin/* -> 403
	code, _ = rig.doReq(t, "GET", "/api/v1/admin/enrollments", playerToken, nil)
	if code != http.StatusForbidden {
		t.Fatalf("player access to /admin/enrollments got %d want 403", code)
	}

	// Admin access to /admin/enrollments -> 200
	code, _ = rig.doReq(t, "GET", "/api/v1/admin/enrollments", adminToken, nil)
	if code != http.StatusOK {
		t.Fatalf("admin access to /admin/enrollments got %d want 200", code)
	}

	// 3. PUT tailscale-config
	// Without confirmReplaceTailnet on different tailnet -> 409
	code, _ = rig.doReq(t, "PUT", "/api/v1/admin/tailscale-config", adminToken, map[string]any{
		"tailnet":               "other.ts.net",
		"clientOauthId":         "c1",
		"clientOauthSecret":     "s1",
		"adminOauthId":          "a1",
		"adminOauthSecret":      "s2",
		"confirmReplaceTailnet": false,
	})
	// Initial config was test.ts.net in setupTestRig? Store has no config row yet, so first insert succeeds
	// Let's now change tailnet without confirm:
	code, _ = rig.doReq(t, "PUT", "/api/v1/admin/tailscale-config", adminToken, map[string]any{
		"tailnet":               "another.ts.net",
		"clientOauthId":         "c1",
		"clientOauthSecret":     "s1",
		"adminOauthId":          "a1",
		"adminOauthSecret":      "s2",
		"confirmReplaceTailnet": false,
	})
	if code != http.StatusConflict {
		t.Fatalf("tailnet change without confirm got %d want 409", code)
	}

	// With confirm -> 200
	code, resp := rig.doReq(t, "PUT", "/api/v1/admin/tailscale-config", adminToken, map[string]any{
		"tailnet":               "another.ts.net",
		"clientOauthId":         "c1",
		"clientOauthSecret":     "s1",
		"adminOauthId":          "a1",
		"adminOauthSecret":      "s2",
		"confirmReplaceTailnet": true,
	})
	if code != http.StatusOK || resp["tailnetChanged"] != true {
		t.Fatalf("tailnet change with confirm got %d resp=%+v", code, resp)
	}

	// 4. Create enrollment -> claim -> approve -> lookup device
	code, enResp := rig.doReq(t, "POST", "/api/v1/enrollments", playerToken, map[string]string{"name": "bob"})
	if code != http.StatusOK {
		t.Fatalf("create enrollment got %d, %+v", code, enResp)
	}
	enrollmentID := enResp["enrollmentId"].(string)
	hostname := enResp["hostname"].(string)

	// Add device to fake TS API
	rig.fakeTSAPI.AddDevice(tsapi.Device{
		ID:         "dev-bob-1",
		NodeKey:    "nodekey-bob-1",
		Hostname:   hostname,
		Name:       hostname,
		Authorized: false,
		Tags:       []string{"tag:gamescale-client"},
	})

	// Claim
	code, claimResp := rig.doReq(t, "POST", "/api/v1/enrollments/"+enrollmentID+"/claim", playerToken, map[string]string{
		"nodeKey":  "nodekey-bob-1",
		"stableId": "stable-bob-1",
	})
	if code != http.StatusOK {
		t.Fatalf("claim enrollment got %d, %+v", code, claimResp)
	}

	// Approve
	code, appResp := rig.doReq(t, "POST", "/api/v1/admin/enrollments/"+enrollmentID+"/approve", adminToken, nil)
	if code != http.StatusOK || appResp["status"] != "approved" {
		t.Fatalf("approve enrollment got %d, %+v", code, appResp)
	}

	// Create server and register to get server token for lookup
	code, srvResp := rig.doReq(t, "POST", "/api/v1/admin/servers", adminToken, map[string]any{
		"name":     "valheim",
		"region":   "us-east",
		"forwards": []string{"udp:2456=2456"},
	})
	if code != http.StatusOK {
		t.Fatalf("create server got %d, %+v", code, srvResp)
	}
	serviceToken := srvResp["serviceToken"].(string)

	// Device lookup by server token
	code, devLookup := rig.doReq(t, "GET", "/api/v1/internal/devices/by-stable-id/stable-bob-1", serviceToken, nil)
	if code != http.StatusOK || devLookup["allowed"] != true {
		t.Fatalf("device lookup got %d, %+v want allowed=true", code, devLookup)
	}

	// 5. Revoke device -> lookup returns allowed: false
	devicesList, _ := rig.store.ListUserDevices(player.ID)
	if len(devicesList) == 0 {
		t.Fatal("expected at least 1 device for bob")
	}
	code, _ = rig.doReq(t, "POST", "/api/v1/admin/devices/"+devicesList[0].ID+"/revoke", adminToken, nil)
	if code != http.StatusOK {
		t.Fatalf("revoke device got %d", code)
	}

	code, devLookupAfterRevoke := rig.doReq(t, "GET", "/api/v1/internal/devices/by-stable-id/stable-bob-1", serviceToken, nil)
	if code != http.StatusOK || devLookupAfterRevoke["allowed"] != false {
		t.Fatalf("device lookup after revoke got %d, %+v want allowed=false", code, devLookupAfterRevoke)
	}

	// 6. Create enrollment -> claim -> reject with blockUser
	code, en2Resp := rig.doReq(t, "POST", "/api/v1/enrollments", playerToken, map[string]string{"name": "bob-2"})
	if code != http.StatusOK {
		t.Fatalf("create enrollment 2 got %d, %+v", code, en2Resp)
	}
	en2ID := en2Resp["enrollmentId"].(string)
	en2Host := en2Resp["hostname"].(string)

	rig.fakeTSAPI.AddDevice(tsapi.Device{
		ID:         "dev-bob-2",
		NodeKey:    "nodekey-bob-2",
		Hostname:   en2Host,
		Authorized: false,
		Tags:       []string{"tag:gamescale-client"},
	})

	code, _ = rig.doReq(t, "POST", "/api/v1/enrollments/"+en2ID+"/claim", playerToken, map[string]string{
		"nodeKey":  "nodekey-bob-2",
		"stableId": "stable-bob-2",
	})
	if code != http.StatusOK {
		t.Fatal("claim en2 failed")
	}

	code, _ = rig.doReq(t, "POST", "/api/v1/admin/enrollments/"+en2ID+"/reject", adminToken, map[string]bool{
		"blockUser": true,
	})
	if code != http.StatusOK {
		t.Fatal("reject en2 failed")
	}

	// User should now be blocked
	blockedUser, _ := rig.store.GetUserByID(player.ID)
	if blockedUser.Status != "blocked" {
		t.Fatalf("user status=%s want blocked", blockedUser.Status)
	}

	// Subsequent requests with playerToken get 403 Forbidden
	code, _ = rig.doReq(t, "GET", "/api/v1/me", playerToken, nil)
	if code != http.StatusForbidden {
		t.Fatalf("blocked user get /me got %d want 403", code)
	}

	// 7. Reaper expires stale enrollments
	reaper := NewReaper(rig.store, rig.tsClient, 1*time.Millisecond, 1*time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	if err := reaper.ReapOnce(context.Background()); err != nil {
		t.Fatalf("reaper run error: %v", err)
	}
}
