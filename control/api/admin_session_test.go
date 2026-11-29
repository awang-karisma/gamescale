package api

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"gamescale/control/auth"
	"gamescale/control/store"
	"gamescale/internal/testutil/fakegoogle"
	"gamescale/internal/testutil/fiberhttp"

	"github.com/gofiber/fiber/v3"
)

func TestAdminBrowserSession(t *testing.T) {
	rig := setupTestRig(t, []string{"alice@example.com"})
	player, err := rig.store.UpsertUser("seed-player", "seed@example.com", "Seed", nil)
	if err != nil { t.Fatal(err) }
	now := time.Now()
	if err := rig.store.CreateEnrollment(store.Enrollment{ID: "browser-enrollment", UserID: player.ID, ExpectedHostname: "gamescale-client-browser", TailscaleKeyID: "key", Status: "key_issued", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil { t.Fatal(err) }
	if err := rig.store.ClaimEnrollment("browser-enrollment", "nodekey:browser", "stable-browser", "device-browser"); err != nil { t.Fatal(err) }

	newClient := func() *http.Client {
		t.Helper()
		jar, err := cookiejar.New(nil)
		if err != nil { t.Fatal(err) }
		return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	request := func(client *http.Client, method, target, origin, authorization string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequest(method, target, nil)
		if err != nil { t.Fatal(err) }
		if origin != "" { req.Header.Set("Origin", origin) }
		if authorization != "" { req.Header.Set("Authorization", authorization) }
		resp, err := client.Do(req)
		if err != nil { t.Fatal(err) }
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil { t.Fatal(err) }
		return resp, string(body)
	}
	queue := rig.serverURL + "/api/v1/admin/enrollments"
	login := func(client *http.Client) (string, *http.Response, *http.Response) {
		t.Helper()
		start, body := request(client, "GET", rig.serverURL+"/admin/auth/login", "", "")
		if start.StatusCode != 302 { t.Fatalf("login start: %d %s", start.StatusCode, body) }
		provider, body := request(client, "GET", start.Header.Get("Location"), "", "")
		if provider.StatusCode != 302 { t.Fatalf("provider: %d %s", provider.StatusCode, body) }
		callbackURL := provider.Header.Get("Location")
		callback, _ := request(client, "GET", callbackURL, "", "")
		return callbackURL, start, callback
	}
	cookie := func(resp *http.Response) *http.Cookie {
		t.Helper()
		for _, c := range resp.Cookies() { if c.Name == "gamescale_admin_session" { return c } }
		t.Fatalf("missing session cookie: %v", resp.Header)
		return nil
	}
	assertStatus := func(resp *http.Response, want int, body string) {
		t.Helper()
		if resp.StatusCode != want { t.Fatalf("status=%d want=%d body=%q", resp.StatusCode, want, body) }
	}

	admin := newClient()
	resp, body := request(admin, "GET", queue, "", "")
	assertStatus(resp, 401, body)
	callbackURL, start, callback := login(admin)
	pending, authenticated := cookie(start), cookie(callback)
	if pending.Value == authenticated.Value || pending.Value == "" || authenticated.Value == "" { t.Fatal("session ID was not rotated") }
	for _, c := range []*http.Cookie{pending, authenticated} {
		if c.Path != "/" || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Secure { t.Errorf("unexpected loopback cookie attributes: %+v", c) }
	}
	if callback.StatusCode != 302 || callback.Header.Get("Location") != "/admin/" { t.Fatalf("callback: %d location=%q", callback.StatusCode, callback.Header.Get("Location")) }
	if start.Header.Get("Cache-Control") != "no-store" || callback.Header.Get("Cache-Control") != "no-store" { t.Error("browser auth responses must not be cached") }
	resp, body = request(admin, "GET", queue, "", "")
	assertStatus(resp, 200, body)
	if !strings.Contains(body, "gamescale-client-browser") || resp.Header.Get("Cache-Control") != "no-store" { t.Errorf("queue response: headers=%v body=%q", resp.Header, body) }
	resp, body = request(admin, "GET", callbackURL, "", "")
	assertStatus(resp, 400, body)
	for _, target := range []string{"/api/v1/admin/tailscale-config", "/api/v1/admin/enrollments/browser-enrollment/approve"} {
		method := "GET"; if strings.HasSuffix(target, "/approve") { method = "POST" }
		resp, body = request(admin, method, rig.serverURL+target, "", "")
		assertStatus(resp, 401, body)
	}
	resp, body = request(admin, "GET", queue, "", "Bearer invalid")
	assertStatus(resp, 401, body)
	resp, body = request(admin, "HEAD", queue, "", "")
	assertStatus(resp, 401, body)
	for _, origin := range []string{"", "https://evil.example"} {
		resp, body = request(admin, "POST", rig.serverURL+"/admin/auth/logout", origin, "")
		assertStatus(resp, 403, body)
		resp, body = request(admin, "GET", queue, "", "")
		assertStatus(resp, 200, body)
	}
	oldCookie := *authenticated
	resp, body = request(admin, "POST", rig.serverURL+"/admin/auth/logout", rig.serverURL, "")
	assertStatus(resp, 204, body)
	resp, body = request(admin, "GET", queue, "", "")
	assertStatus(resp, 401, body)
	base, err := url.Parse(rig.serverURL); if err != nil { t.Fatal(err) }
	admin.Jar.SetCookies(base, []*http.Cookie{&oldCookie})
	resp, body = request(admin, "GET", queue, "", "")
	assertStatus(resp, 401, body)

	// A callback bound to a different browser must not establish a session.
	browserA, browserB := newClient(), newClient()
	start, body = request(browserA, "GET", rig.serverURL+"/admin/auth/login", "", "")
	assertStatus(start, 302, body)
	provider, body := request(browserA, "GET", start.Header.Get("Location"), "", "")
	assertStatus(provider, 302, body)
	resp, body = request(browserB, "GET", provider.Header.Get("Location"), "", "")
	assertStatus(resp, 400, body)
	resp, body = request(browserB, "GET", queue, "", "")
	assertStatus(resp, 401, body)

	rig.fakeGoogle.SetNextUser("fake-auth-code-123", fakegoogle.UserClaims{Sub: "browser-player", Email: "player@example.com", Name: "Player"})
	playerBrowser := newClient()
	_, _, callback = login(playerBrowser)
	if callback.StatusCode != 302 || callback.Header.Get("Location") != "/admin/?login=denied" { t.Fatalf("player callback: %d %q", callback.StatusCode, callback.Header.Get("Location")) }
	resp, body = request(playerBrowser, "GET", queue, "", "")
	assertStatus(resp, 401, body)

	blockedBrowser := newClient()
	_, _, callback = login(blockedBrowser)
	if callback.Header.Get("Location") != "/admin/" { t.Fatalf("admin login: %q", callback.Header.Get("Location")) }
	adminUser, err := rig.store.UpsertUser("google-sub-alice", "alice@example.com", "Alice Example", []string{"alice@example.com"})
	if err != nil { t.Fatal(err) }
	if _, err := rig.store.BlockUser(adminUser.ID); err != nil { t.Fatal(err) }
	resp, body = request(blockedBrowser, "GET", queue, "", "")
	assertStatus(resp, 403, body)
	resp, body = request(blockedBrowser, "GET", queue, "", "")
	assertStatus(resp, 401, body)

	// Unsupported public origins disable cookie login without disabling bearer clients.
	otherAdmin, err := rig.store.UpsertUser("other-admin", "other@example.com", "Other", []string{"other@example.com"})
	if err != nil { t.Fatal(err) }
	token, err := auth.SignToken(rig.jwtSecret, otherAdmin.ID, otherAdmin.Role, time.Hour)
	if err != nil { t.Fatal(err) }
	unsupported := fiberhttp.Serve(t, func(baseURL string) *fiber.App {
		g, err := auth.NewGoogleAuth(context.Background(), "client-id-test", "client-secret-test", rig.fakeGoogle.URL(), baseURL)
		if err != nil { t.Fatal(err) }
		return NewRouter(Config{PublicURL: "http://example.com", JWTSecret: rig.jwtSecret, MasterKey: rig.masterKey}, rig.store, rig.tsClient, g).App()
	})
	for _, item := range []struct{ method, path string }{{"GET", "/admin/auth/login"}, {"POST", "/admin/auth/logout"}} {
		resp, body = request(newClient(), item.method, unsupported+item.path, "", "")
		assertStatus(resp, 503, body)
		if !strings.Contains(body, "admin_origin_required") { t.Errorf("unsupported origin: %q", body) }
	}
	resp, body = request(newClient(), "GET", unsupported+"/api/v1/admin/enrollments", "", "Bearer "+token)
	assertStatus(resp, 200, body)
	if resp.Header.Get("Cache-Control") != "no-store" { t.Error("bearer queue must not be cached") }

	secure := fiberhttp.Serve(t, func(baseURL string) *fiber.App {
		g, err := auth.NewGoogleAuth(context.Background(), "client-id-test", "client-secret-test", rig.fakeGoogle.URL(), baseURL)
		if err != nil { t.Fatal(err) }
		return NewRouter(Config{PublicURL: "https://admin.example.com", JWTSecret: rig.jwtSecret, MasterKey: rig.masterKey}, rig.store, rig.tsClient, g).App()
	})
	resp, body = request(newClient(), "GET", secure+"/admin/auth/login", "", "")
	assertStatus(resp, 302, body)
	if !cookie(resp).Secure { t.Error("HTTPS origin must set Secure cookie") }
}
