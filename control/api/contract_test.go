package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"gamescale/control/auth"

	"go.yaml.in/yaml/v3"
)

func TestLegacyHTTPContract(t *testing.T) {
	rig := setupTestRig(t, []string{"admin@example.com"})
	admin, err := rig.store.UpsertUser("contract-admin", "admin@example.com", "Admin", []string{"admin@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := auth.SignToken(rig.jwtSecret, admin.ID, admin.Role, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	request := func(method, path, bearer, body string) (int, http.Header, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, rig.serverURL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, resp.Header, data
	}

	status, headers, body := request("POST", "/api/v1/enrollments", "", "{")
	if status != http.StatusUnauthorized || string(body) != "{\"error\":\"unauthorized\",\"message\":\"missing bearer token\"}\n" || headers.Get("Content-Type") != "text/plain; charset=utf-8" || headers.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unauthenticated malformed request: status=%d headers=%v body=%q", status, headers, body)
	}
	status, headers, body = request("POST", "/auth/token", "", "{")
	var problem map[string]any
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("invalid token JSON response: %q: %v", body, err)
	}
	if status != http.StatusBadRequest || headers.Get("Content-Type") != "application/json" || problem["error"] != "invalid_json" || problem["message"] != "unexpected EOF" || len(problem) != 2 || !strings.HasSuffix(string(body), "\n") {
		t.Fatalf("malformed token exchange: status=%d headers=%v body=%q", status, headers, body)
	}
	status, _, body = request("POST", "/api/v1/enrollments", token, "")
	if status != http.StatusOK {
		t.Fatalf("empty enrollment request: status=%d body=%q", status, body)
	}
	var enrollment map[string]any
	if err := json.Unmarshal(body, &enrollment); err != nil {
		t.Fatalf("empty enrollment response: %q (%v)", body, err)
	}
	for _, field := range []string{"enrollmentId", "hostname", "authKey", "expiresAt"} {
		if value, ok := enrollment[field].(string); !ok || value == "" {
			t.Errorf("empty enrollment response missing %s: %q", field, body)
		}
	}

	status, server := rig.doReq(t, "POST", "/api/v1/admin/servers", token, map[string]any{"name": "contract", "region": "test", "forwards": []string{"udp:2456=2456"}})
	serviceToken, ok := server["serviceToken"].(string)
	if status != http.StatusOK || !ok || serviceToken == "" {
		t.Fatalf("create server: status=%d body=%v", status, server)
	}
	status, _, body = request("GET", "/api/v1/internal/devices/by-stable-id/missing", serviceToken, "")
	if status != http.StatusNotFound || string(body) != "{\"error\":\"not_found\",\"message\":\"device not found\"}\n" {
		t.Fatalf("missing device: status=%d body=%q", status, body)
	}
	status, _, body = request("HEAD", "/api/v1/me", token, "")
	if status != http.StatusOK || len(body) != 0 {
		t.Fatalf("HEAD /api/v1/me: status=%d body=%q", status, body)
	}
	status, _, _ = request("GET", "/api/v1/no-such-route", "", "")
	if status != http.StatusNotFound {
		t.Fatalf("unknown API route: status=%d", status)
	}
}

func TestOpenAPI(t *testing.T) {
	rig := setupTestRig(t, nil)
	fetch := func(path, contentType string) []byte {
		t.Helper()
		resp, err := http.Get(rig.serverURL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != contentType {
			t.Fatalf("%s: status=%d content-type=%q", path, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		return body
	}
	var jsonDoc, yamlDoc map[string]any
	if err := json.Unmarshal(fetch("/openapi.json", "application/openapi+json"), &jsonDoc); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(fetch("/openapi.yaml", "application/openapi+yaml"), &yamlDoc); err != nil {
		t.Fatal(err)
	}
	inventory := map[string]string{
		"GET /auth/google/start": "startGoogleLogin", "GET /auth/google/callback": "completeGoogleLogin", "POST /auth/token": "exchangeLoginCode",
		"GET /admin/auth/login": "startAdminLogin", "POST /admin/auth/logout": "endAdminSession",
		"GET /api/v1/me": "getMe", "POST /api/v1/enrollments": "createEnrollment", "POST /api/v1/enrollments/{id}/claim": "claimEnrollment", "GET /api/v1/enrollments/{id}": "getEnrollmentStatus", "GET /api/v1/servers": "listServers",
		"GET /api/v1/admin/tailscale-config": "getTailscaleConfig", "PUT /api/v1/admin/tailscale-config": "putTailscaleConfig", "GET /api/v1/admin/enrollments": "listPendingEnrollments", "POST /api/v1/admin/enrollments/{id}/approve": "approveEnrollment", "POST /api/v1/admin/enrollments/{id}/reject": "rejectEnrollment", "POST /api/v1/admin/devices/{id}/revoke": "revokeDevice", "POST /api/v1/admin/users/{id}/block": "blockUser", "POST /api/v1/admin/servers": "createServer",
		"POST /api/v1/internal/servers/{id}/register": "registerServer", "GET /api/v1/internal/devices/by-stable-id/{stableId}": "lookupDevice",
	}
	requestBodies := map[string]bool{
		"POST /auth/token": true, "POST /api/v1/enrollments": false, "POST /api/v1/enrollments/{id}/claim": true,
		"PUT /api/v1/admin/tailscale-config": true, "POST /api/v1/admin/enrollments/{id}/reject": false,
		"POST /api/v1/admin/servers": true, "POST /api/v1/internal/servers/{id}/register": true,
	}
	statuses := map[string][]string{
		"GET /auth/google/start": {"302", "400"}, "GET /auth/google/callback": {"302", "400", "500"}, "POST /auth/token": {"200", "400", "401"},
		"GET /admin/auth/login": {"302", "500", "503"}, "POST /admin/auth/logout": {"204", "403", "500", "503"},
		"GET /api/v1/me": {"200", "401", "403", "500"}, "POST /api/v1/enrollments": {"200", "400", "401", "403", "409", "500", "503"},
		"POST /api/v1/enrollments/{id}/claim": {"200", "400", "401", "403", "404", "500"}, "GET /api/v1/enrollments/{id}": {"200", "401", "403", "404"}, "GET /api/v1/servers": {"200", "401", "403", "500"},
		"GET /api/v1/admin/tailscale-config": {"200", "401", "403", "500"}, "PUT /api/v1/admin/tailscale-config": {"200", "400", "401", "403", "409", "500"}, "GET /api/v1/admin/enrollments": {"200", "401", "403", "500"},
		"POST /api/v1/admin/enrollments/{id}/approve": {"200", "401", "403", "404", "500"}, "POST /api/v1/admin/enrollments/{id}/reject": {"200", "401", "403", "404", "500"}, "POST /api/v1/admin/devices/{id}/revoke": {"200", "401", "403", "500"}, "POST /api/v1/admin/users/{id}/block": {"200", "401", "403", "500"}, "POST /api/v1/admin/servers": {"200", "400", "401", "403", "500", "503"},
		"POST /api/v1/internal/servers/{id}/register": {"200", "400", "401", "403", "500"}, "GET /api/v1/internal/devices/by-stable-id/{stableId}": {"200", "401", "403", "404", "500"},
	}
	object := func(v any) map[string]any {
		t.Helper()
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("expected object, got %T: %#v", v, v)
		}
		return m
	}
	for name, doc := range map[string]map[string]any{"json": jsonDoc, "yaml": yamlDoc} {
		paths := object(doc["paths"])
		got := map[string]string{}
		for path, raw := range paths {
			for method, rawOp := range object(raw) {
				op := object(rawOp)
				id, _ := op["operationId"].(string)
				key := strings.ToUpper(method) + " " + path
				responses := object(op["responses"])
				for _, status := range statuses[key] {
					if responses[status] == nil { t.Errorf("%s: %s missing response %s", name, key, status) }
				}
				required, hasBody := requestBodies[key]
				if hasBody {
					body := object(op["requestBody"])
					if (body["required"] == true) != required || object(body["content"])["application/json"] == nil { t.Errorf("%s: %s has wrong request body: %v", name, key, body) }
				} else if op["requestBody"] != nil { t.Errorf("%s: %s unexpectedly has a request body", name, key) }
				got[strings.ToUpper(method)+" "+path] = id
				if _, ok := object(op["responses"])["422"]; ok {
					t.Errorf("%s: %s %s advertises 422", name, method, path)
				}
			}
		}
		if !reflect.DeepEqual(got, inventory) {
			t.Errorf("%s operation inventory: got %v, want %v", name, got, inventory)
		}
		var visit func(any)
		visit = func(v any) {
			switch value := v.(type) {
			case map[string]any:
				if ref, ok := value["$ref"].(string); ok {
					if !strings.HasPrefix(ref, "#/") {
						t.Errorf("%s: non-local reference %q", name, ref)
					} else {
						var target any = doc
						for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
							part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
							m, ok := target.(map[string]any)
							if !ok { target = nil; break }
							target = m[part]
						}
						if target == nil { t.Errorf("%s: unresolved reference %q", name, ref) }
					}
				}
				for _, child := range value { visit(child) }
			case []any:
				for _, child := range value { visit(child) }
			}
		}
		visit(doc)
	}
	paths := object(jsonDoc["paths"])
	op := func(method, path string) map[string]any { return object(object(paths[path])[method]) }
	for _, item := range []struct{ method, path string }{{"post", "/api/v1/enrollments"}, {"post", "/api/v1/admin/enrollments/{id}/reject"}} {
		body := object(op(item.method, item.path)["requestBody"])
		if body["required"] == true || object(body["content"])["application/json"] == nil {
			t.Errorf("%s %s: expected optional JSON body, got %v", item.method, item.path, body)
		}
	}
	for _, item := range []struct{ method, path, param string }{
		{"post", "/api/v1/enrollments/{id}/claim", "id"}, {"get", "/api/v1/enrollments/{id}", "id"}, {"post", "/api/v1/admin/enrollments/{id}/approve", "id"}, {"post", "/api/v1/admin/enrollments/{id}/reject", "id"}, {"post", "/api/v1/admin/devices/{id}/revoke", "id"}, {"post", "/api/v1/admin/users/{id}/block", "id"}, {"post", "/api/v1/internal/servers/{id}/register", "id"}, {"get", "/api/v1/internal/devices/by-stable-id/{stableId}", "stableId"},
	} {
		params, _ := op(item.method, item.path)["parameters"].([]any)
		if len(params) != 1 { t.Errorf("%s %s: expected one path parameter: %v", item.method, item.path, params); continue }
		p := object(params[0])
		if p["name"] != item.param || p["in"] != "path" || p["required"] != true || object(p["schema"])["type"] != "string" { t.Errorf("unexpected parameter: %v", p) }
	}
	for _, item := range []struct{ path, param string; required bool }{
		{"/auth/google/start", "redirect_uri", true}, {"/auth/google/start", "state", false},
		{"/auth/google/callback", "state", true}, {"/auth/google/callback", "code", true},
	} {
		params, _ := op("get", item.path)["parameters"].([]any)
		found := false
		for _, raw := range params {
			p := object(raw)
			if p["name"] == item.param && p["in"] == "query" && (p["required"] == true) == item.required { found = true }
		}
		if !found { t.Errorf("%s missing query parameter %s (required=%t)", item.path, item.param, item.required) }
	}
	for _, path := range []string{"/auth/google/start", "/auth/google/callback"} {
		redirect := object(object(op("get", path)["responses"])["302"])
		if object(redirect["headers"])["Location"] == nil { t.Errorf("%s: missing Location header", path) }
	}
	components := object(jsonDoc["components"])
	schemes := object(components["securitySchemes"])
	userScheme, serverScheme := object(schemes["userBearer"]), object(schemes["serverBearer"])
	if userScheme["type"] != "http" || userScheme["scheme"] != "bearer" || userScheme["bearerFormat"] != "JWT" || serverScheme["type"] != "http" || serverScheme["scheme"] != "bearer" || serverScheme["bearerFormat"] == "JWT" { t.Errorf("security schemes: %v", schemes) }
	cookieScheme := object(schemes["adminSession"])
	if cookieScheme["type"] != "apiKey" || cookieScheme["in"] != "cookie" || cookieScheme["name"] != "gamescale_admin_session" { t.Errorf("admin session scheme: %v", cookieScheme) }
	for key := range inventory {
		parts := strings.SplitN(key, " ", 2)
		security, _ := op(strings.ToLower(parts[0]), parts[1])["security"].([]any)
		expected := "userBearer"
		if strings.HasPrefix(parts[1], "/auth/") || strings.HasPrefix(parts[1], "/admin/auth/") { if len(security) != 0 { t.Errorf("public operation %s has security: %v", key, security) }; continue }
		if key == "GET /api/v1/admin/enrollments" {
			if len(security) != 2 { t.Errorf("%s: expected bearer or cookie, got %v", key, security); continue }
			found := map[string]bool{}
			for _, item := range security { for scheme := range object(item) { found[scheme] = true } }
			if !found["userBearer"] || !found["adminSession"] { t.Errorf("%s: expected bearer or cookie, got %v", key, security) }
			continue
		}
		if strings.HasPrefix(parts[1], "/api/v1/internal/") { expected = "serverBearer" }
		if len(security) != 1 || object(security[0])[expected] == nil { t.Errorf("%s: expected %s security, got %v", key, expected, security) }
	}
	queue := object(object(object(object(op("get", "/api/v1/admin/enrollments")["responses"])["200"])["content"])["application/json"])
	schema := object(queue["schema"])
	if ref, ok := schema["$ref"].(string); ok { schema = object(object(components["schemas"])[strings.TrimPrefix(ref, "#/components/schemas/")]) }
	list := object(object(schema["properties"])["enrollments"])
	if !strings.Contains(fmt.Sprint(list), "null") && list["nullable"] != true { t.Errorf("queue list must be nullable: %v", list) }
}
