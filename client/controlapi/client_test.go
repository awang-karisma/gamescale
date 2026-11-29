package controlapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestControlClient(t *testing.T) {
	mux := http.NewServeMux()

	mux.HandleFunc("POST /auth/token", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Code != "valid-code" {
			http.Error(w, `{"error":"invalid_code"}`, http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(TokenResp{
			AccessToken: "jwt-token-123",
			User: UserInfo{
				ID:    "user-1",
				Email: "test@example.com",
			},
		})
	})

	mux.HandleFunc("GET /api/v1/me", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth != "Bearer jwt-token-123" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"user": UserInfo{
				ID:    "user-1",
				Email: "test@example.com",
			},
		})
	})

	mux.HandleFunc("POST /api/v1/enrollments", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(EnrollmentResp{
			EnrollmentID: "en-1",
			Hostname:     "gamescale-client-test",
			AuthKey:      "tskey-auth-1",
			ExpiresAt:    time.Now().Add(time.Hour),
		})
	})

	mux.HandleFunc("POST /api/v1/enrollments/en-1/claim", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(ClaimResp{
			Status:   "pending_approval",
			DeviceID: "dev-1",
		})
	})

	mux.HandleFunc("GET /api/v1/enrollments/en-1", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(EnrollmentStatus{
			Status: "approved",
		})
	})

	mux.HandleFunc("GET /api/v1/servers", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"servers": []ServerInfo{
				{
					Name:     "arena",
					Hostname: "gamescale-server-arena",
					Forwards: []string{"udp:17777=17777"},
				},
			},
		})
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	c := New(ts.URL, "")
	ctx := context.Background()

	// 1. ExchangeCode
	tResp, err := c.ExchangeCode(ctx, "valid-code")
	if err != nil || tResp.AccessToken != "jwt-token-123" {
		t.Fatalf("exchange code: %v, resp: %+v", err, tResp)
	}

	c.SetToken(tResp.AccessToken)

	// 2. GetMe
	u, err := c.GetMe(ctx)
	if err != nil || u.Email != "test@example.com" {
		t.Fatalf("get me: %v, user: %+v", err, u)
	}

	// 3. CreateEnrollment
	en, err := c.CreateEnrollment(ctx, "test")
	if err != nil || en.EnrollmentID != "en-1" {
		t.Fatalf("create enrollment: %v, en: %+v", err, en)
	}

	// 4. ClaimEnrollment
	claim, err := c.ClaimEnrollment(ctx, en.EnrollmentID, "nodekey:123", "stable:123")
	if err != nil || claim.Status != "pending_approval" {
		t.Fatalf("claim: %v, claim: %+v", err, claim)
	}

	// 5. GetEnrollment
	st, err := c.GetEnrollment(ctx, en.EnrollmentID)
	if err != nil || st.Status != "approved" {
		t.Fatalf("get enrollment: %v, status: %+v", err, st)
	}

	// 6. ListServers
	servers, err := c.ListServers(ctx)
	if err != nil || len(servers) != 1 || servers[0].Name != "arena" {
		t.Fatalf("list servers: %v, servers: %+v", err, servers)
	}
}
