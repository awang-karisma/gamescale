package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"gamescale/client/controlapi"
	"gamescale/client/enrollment"
	"gamescale/internal/cli"
)

func TestEnrollmentFlagsValidation(t *testing.T) {
	ctx := context.Background()

	// --hostname cannot be used with --control-api
	common := cli.CommonFlags{
		ControlAPI: "http://127.0.0.1:8080",
		Hostname:   "my-host",
	}
	server := "arena"
	var fwds ForwardList
	_, err := RunEnrollment(ctx, &common, &server, &fwds, nil, nil)
	if err == nil {
		t.Fatal("expected error for --hostname with --control-api")
	}

	// --ephemeral cannot be used with --control-api
	common = cli.CommonFlags{
		ControlAPI: "http://127.0.0.1:8080",
		Ephemeral:  true,
	}
	_, err = RunEnrollment(ctx, &common, &server, &fwds, nil, nil)
	if err == nil {
		t.Fatal("expected error for --ephemeral with --control-api")
	}

	// --server is required with --control-api
	common = cli.CommonFlags{
		ControlAPI: "http://127.0.0.1:8080",
	}
	server = ""
	_, err = RunEnrollment(ctx, &common, &server, &fwds, nil, nil)
	if err == nil {
		t.Fatal("expected error for empty --server with --control-api")
	}
}

func TestEnrollmentCatalogResolutionAndState(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/me", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"user": controlapi.UserInfo{ID: "u1", Email: "u1@test.com"},
		})
	})
	mux.HandleFunc("GET /api/v1/servers", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"servers": []controlapi.ServerInfo{
				{
					Name:     "arena",
					Hostname: "gamescale-server-arena",
					Forwards: []string{"udp:17777=17777"},
				},
			},
		})
	})
	mux.HandleFunc("POST /api/v1/enrollments", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(controlapi.EnrollmentResp{
			EnrollmentID: "en-123",
			Hostname:     "gamescale-client-player1",
			AuthKey:      "tskey-auth-mock",
			ExpiresAt:    time.Now().Add(15 * time.Minute),
		})
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	stateDir := t.TempDir()

	// Pre-create state with token so login is not triggered
	_ = enrollment.SaveState(stateDir, &enrollment.ClientState{
		ControlURL: ts.URL,
		Token:      "valid-token",
	})

	common := cli.CommonFlags{
		ControlAPI: ts.URL,
		Name:       "player1",
		StateDir:   stateDir,
	}
	server := "arena"
	var fwds ForwardList

	opts, err := RunEnrollment(context.Background(), &common, &server, &fwds, nil, nil)
	if err != nil {
		t.Fatalf("run enrollment: %v", err)
	}

	if server != "gamescale-server-arena" {
		t.Fatalf("expected server target resolved to gamescale-server-arena, got %q", server)
	}
	if len(fwds) != 1 || fwds[0].RemotePort != 17777 {
		t.Fatalf("expected adopted forwards, got %+v", fwds)
	}
	if common.Hostname != "gamescale-client-player1" {
		t.Fatalf("expected common.Hostname set to gamescale-client-player1, got %q", common.Hostname)
	}
	if common.AuthKey != "tskey-auth-mock" {
		t.Fatalf("expected authkey tskey-auth-mock, got %q", common.AuthKey)
	}
	if opts.OnNeedsMachineAuth == nil {
		t.Fatal("expected OnNeedsMachineAuth hook to be set")
	}

	// Verify saved state has key_issued
	savedState, err := enrollment.LoadState(stateDir)
	if err != nil || savedState.Status != "key_issued" {
		t.Fatalf("saved state status=%s want key_issued", savedState.Status)
	}

	// Now mark state approved: second run should skip enrollment
	savedState.Status = "approved"
	_ = enrollment.SaveState(stateDir, savedState)

	common2 := cli.CommonFlags{
		ControlAPI: ts.URL,
		Name:       "player1",
		StateDir:   stateDir,
	}
	server2 := "arena"
	var fwds2 ForwardList
	opts2, err := RunEnrollment(context.Background(), &common2, &server2, &fwds2, nil, nil)
	if err != nil {
		t.Fatalf("second run enrollment: %v", err)
	}
	if opts2.OnNeedsMachineAuth != nil {
		t.Fatal("expected OnNeedsMachineAuth to be nil when already approved")
	}
}
