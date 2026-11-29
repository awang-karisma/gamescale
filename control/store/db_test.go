package store

import (
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open test store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestStoreUserAndTailscaleConfig(t *testing.T) {
	s := newTestStore(t)

	// Normal user
	u1, err := s.UpsertUser("sub-1", "user@example.com", "User One", []string{"admin@example.com"})
	if err != nil {
		t.Fatalf("upsert user1: %v", err)
	}
	if u1.Role != "player" || u1.Status != "pending" {
		t.Fatalf("user1 role=%s status=%s want player/pending", u1.Role, u1.Status)
	}

	// Bootstrap admin user
	u2, err := s.UpsertUser("sub-2", "admin@example.com", "Admin One", []string{"admin@example.com"})
	if err != nil {
		t.Fatalf("upsert user2: %v", err)
	}
	if u2.Role != "admin" || u2.Status != "active" {
		t.Fatalf("user2 role=%s status=%s want admin/active", u2.Role, u2.Status)
	}

	// User promotion
	u1Promoted, err := s.UpsertUser("sub-1", "user@example.com", "User One", []string{"user@example.com"})
	if err != nil {
		t.Fatalf("upsert u1 promote: %v", err)
	}
	if u1Promoted.Role != "admin" || u1Promoted.Status != "active" {
		t.Fatalf("promoted role=%s status=%s want admin/active", u1Promoted.Role, u1Promoted.Status)
	}

	// TailscaleConfig with encryption
	var masterKey [32]byte
	_, _ = rand.Read(masterKey[:])

	cfg := TailscaleConfig{
		Tailnet:           "example.ts.net",
		ClientOAuthID:     "cli-id",
		ClientOAuthSecret: "cli-secret-val",
		AdminOAuthID:      "admin-id",
		AdminOAuthSecret:  "admin-secret-val",
		UpdatedBy:         u2.ID,
	}

	changed, err := s.UpsertTailscaleConfig(cfg, masterKey)
	if err != nil {
		t.Fatalf("upsert tailscale config: %v", err)
	}
	if changed {
		t.Fatal("expected changed=false on first insert")
	}

	loaded, err := s.GetTailscaleConfig(masterKey)
	if err != nil {
		t.Fatalf("get tailscale config: %v", err)
	}
	if loaded == nil || loaded.Tailnet != cfg.Tailnet || loaded.ClientOAuthSecret != cfg.ClientOAuthSecret || loaded.AdminOAuthSecret != cfg.AdminOAuthSecret {
		t.Fatalf("loaded config mismatch: %+v", loaded)
	}
}

func TestEnrollmentAndDeviceFlow(t *testing.T) {
	s := newTestStore(t)
	admin, _ := s.UpsertUser("admin-sub", "admin@test.com", "Admin", []string{"admin@test.com"})
	player, _ := s.UpsertUser("player-sub", "player@test.com", "Player", nil)

	// Create enrollment
	enrollmentID := NewID()
	e := Enrollment{
		ID:               enrollmentID,
		UserID:           player.ID,
		ExpectedHostname: "gamescale-client-player1",
		TailscaleKeyID:   "tskey-123",
		Status:           "key_issued",
		ExpiresAt:        time.Now().Add(15 * time.Minute),
		CreatedAt:        time.Now(),
	}
	if err := s.CreateEnrollment(e); err != nil {
		t.Fatalf("create enrollment: %v", err)
	}

	// Check name in use
	inUse, err := s.HasActiveEnrollmentOrDeviceName("gamescale-client-player1")
	if err != nil || !inUse {
		t.Fatalf("expected name in use, inUse=%v, err=%v", inUse, err)
	}

	// Claim enrollment
	if err := s.ClaimEnrollment(enrollmentID, "nodekey:abc", "stable:123", "tsdev:123"); err != nil {
		t.Fatalf("claim enrollment: %v", err)
	}

	pending, err := s.ListPendingEnrollments()
	if err != nil || len(pending) != 1 || pending[0].ID != enrollmentID {
		t.Fatalf("list pending enrollments: %v, list=%+v", err, pending)
	}

	// Approve enrollment
	if err := s.ApproveEnrollment(enrollmentID, admin.ID); err != nil {
		t.Fatalf("approve enrollment: %v", err)
	}

	// Device lookup by stable_id
	dev, usr, err := s.GetDeviceByStableID("stable:123")
	if err != nil {
		t.Fatalf("get device by stable id: %v", err)
	}
	if dev == nil || usr == nil {
		t.Fatalf("dev or user is nil")
	}
	if dev.Status != "approved" || usr.Status != "active" {
		t.Fatalf("dev status=%s usr status=%s want approved/active", dev.Status, usr.Status)
	}

	// Revoke device
	tsDevID, err := s.RevokeDevice(dev.ID)
	if err != nil || tsDevID != "tsdev:123" {
		t.Fatalf("revoke device: %v, tsDevID=%s", err, tsDevID)
	}

	// After revocation, name should be available again for re-enrolling
	inUseAfterRevoke, err := s.HasActiveEnrollmentOrDeviceName("gamescale-client-player1")
	if err != nil || inUseAfterRevoke {
		t.Fatalf("expected name to be available after revocation, got inUse=%v", inUseAfterRevoke)
	}
}

func TestTailnetChangeCascades(t *testing.T) {
	s := newTestStore(t)
	admin, _ := s.UpsertUser("admin-sub", "admin@test.com", "Admin", []string{"admin@test.com"})

	var masterKey [32]byte
	_, _ = rand.Read(masterKey[:])

	_, _ = s.UpsertTailscaleConfig(TailscaleConfig{
		Tailnet:           "tailnet-1.ts.net",
		ClientOAuthID:     "c1",
		ClientOAuthSecret: "s1",
		AdminOAuthID:      "a1",
		AdminOAuthSecret:  "s2",
		UpdatedBy:         admin.ID,
	}, masterKey)

	// Create active server and enrollment
	e := Enrollment{
		ID:               NewID(),
		UserID:           admin.ID,
		ExpectedHostname: "gamescale-client-test",
		Status:           "key_issued",
		ExpiresAt:        time.Now().Add(10 * time.Minute),
		CreatedAt:        time.Now(),
	}
	_ = s.CreateEnrollment(e)

	srv := GameServer{
		ID:                 NewID(),
		Name:               "arena",
		Hostname:           "gamescale-server-arena",
		TailscaleDeviceID:  "tsdev:srv",
		StableID:           "stable:srv",
		ForwardsJSON:       `["udp:17777=17777"]`,
		ServiceTokenHash:   "hash123",
		Status:             "active",
		CreatedBy:          admin.ID,
		CreatedAt:          time.Now(),
	}
	_ = s.CreateGameServer(srv)

	// Update tailnet
	changed, err := s.UpsertTailscaleConfig(TailscaleConfig{
		Tailnet:           "tailnet-2.ts.net",
		ClientOAuthID:     "c1",
		ClientOAuthSecret: "s1",
		AdminOAuthID:      "a1",
		AdminOAuthSecret:  "s2",
		UpdatedBy:         admin.ID,
	}, masterKey)
	if err != nil || !changed {
		t.Fatalf("expected changed=true, got err=%v changed=%v", err, changed)
	}

	// Verify server disabled and cleared
	gs, err := s.GetGameServerByID(srv.ID)
	if err != nil || gs.Status != "disabled" || gs.TailscaleDeviceID != "" {
		t.Fatalf("expected disabled server, got %+v", gs)
	}

	// Verify enrollment expired
	en, err := s.GetEnrollment(e.ID)
	if err != nil || en.Status != "expired" {
		t.Fatalf("expected expired enrollment, got %+v", en)
	}
}
