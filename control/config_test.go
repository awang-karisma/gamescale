package control

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfigDefaultConfigYML(t *testing.T) {
	tmp := t.TempDir()

	var mk [32]byte
	_, _ = rand.Read(mk[:])
	mkHex := hex.EncodeToString(mk[:])

	var jwtSec [32]byte
	_, _ = rand.Read(jwtSec[:])
	jwtHex := hex.EncodeToString(jwtSec[:])

	yamlContent := fmt.Sprintf(`listen_addr: ":9988"
public_url: "http://localhost:9988"
master_key: %s
jwt_secret: %s
google_client_id: "google-cid"
google_client_secret: "google-csec"
bootstrap_admin_emails:
  - "admin1@example.com"
  - "admin2@example.com"
db_path: "/tmp/test-config.db"
`, mkHex, jwtHex)

	if err := os.WriteFile(filepath.Join(tmp, "config.yml"), []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	origDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origDir) }()

	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig without --config failed to read config.yml: %v", err)
	}

	if cfg.ListenAddr != ":9988" {
		t.Fatalf("ListenAddr=%q want :9988", cfg.ListenAddr)
	}
	if cfg.PublicURL != "http://localhost:9988" {
		t.Fatalf("PublicURL=%q want http://localhost:9988", cfg.PublicURL)
	}
	if cfg.MasterKeyHex != mkHex {
		t.Fatalf("MasterKeyHex=%q want %s", cfg.MasterKeyHex, mkHex)
	}
	if cfg.JWTSecretHex != jwtHex {
		t.Fatalf("JWTSecretHex=%q want %s", cfg.JWTSecretHex, jwtHex)
	}
	if cfg.GoogleClientID != "google-cid" || cfg.GoogleClientSecret != "google-csec" {
		t.Fatalf("google creds mismatch: id=%q secret=%q", cfg.GoogleClientID, cfg.GoogleClientSecret)
	}
	if len(cfg.BootstrapAdminEmails) != 2 || cfg.BootstrapAdminEmails[0] != "admin1@example.com" {
		t.Fatalf("bootstrap admins mismatch: %v", cfg.BootstrapAdminEmails)
	}
	if cfg.DBPath != "/tmp/test-config.db" {
		t.Fatalf("DBPath=%q want /tmp/test-config.db", cfg.DBPath)
	}
}
