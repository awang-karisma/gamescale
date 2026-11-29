package cli

import (
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestRegisterCommonFlagsAndValidation(t *testing.T) {
	t.Run("reject wg-port 65536", func(t *testing.T) {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		cfg := RegisterCommonFlags(fs, CommonFlags{})
		if err := fs.Parse([]string{"--wg-port", "65536"}); err != nil {
			t.Fatal(err)
		}
		if err := cfg.Finalize(); err == nil {
			t.Fatal("expected error for --wg-port 65536")
		}
	})

	t.Run("reject udp-timeout 0s", func(t *testing.T) {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		cfg := RegisterCommonFlags(fs, CommonFlags{})
		if err := fs.Parse([]string{"--udp-timeout", "0s"}); err != nil {
			t.Fatal(err)
		}
		if err := cfg.Finalize(); err == nil {
			t.Fatal("expected error for --udp-timeout 0s")
		}
	})

	t.Run("accept explicit wg-port and udp-timeout", func(t *testing.T) {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		cfg := RegisterCommonFlags(fs, CommonFlags{})
		if err := fs.Parse([]string{"--wg-port", "41641", "--udp-timeout", "30s"}); err != nil {
			t.Fatal(err)
		}
		if err := cfg.Finalize(); err != nil {
			t.Fatal(err)
		}
		if cfg.WGPort != 41641 || cfg.UDPTimeout != 30*time.Second {
			t.Fatalf("unexpected values: %+v", cfg)
		}
	})
}

func TestLoadDotEnvAndViperPrecedence(t *testing.T) {
	tmp := t.TempDir()
	t.Chdir(tmp)

	// Clear potentially pre-existing env vars in test scope (restored on cleanup).
	for _, k := range []string{
		"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CONTROL_URL",
		"GAMESCALE_AUTHKEY", "GAMESCALE_CONTROL_URL", "GAMESCALE_HOSTNAME",
		"GAMESCALE_EPHEMERAL", "GAMESCALE_WG_PORT", "GAMESCALE_UDP_TIMEOUT",
		"GAMESCALE_FORWARD", "GAMESCALE_CONFIG",
	} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

	// Missing .env should be ignored without error.
	if err := LoadDotEnv(); err != nil {
		t.Fatalf("LoadDotEnv missing file: %v", err)
	}

	// Write .env using TS_AUTH_KEY and GAMESCALE_* vars; ensure LoadDotEnv loads them.
	dotEnv := "TS_AUTH_KEY=tskey-from-dotenv\nTS_CONTROL_URL=http://127.0.0.1:9001\nGAMESCALE_EPHEMERAL=true\nGAMESCALE_UDP_TIMEOUT=45s\nGAMESCALE_FORWARD=udp:7777=7777,tcp:7778=7778\n"
	if err := os.WriteFile(filepath.Join(tmp, ".env"), []byte(dotEnv), 0o600); err != nil {
		t.Fatal(err)
	}

	// Set TS_AUTHKEY in process env? First verify TS_AUTH_KEY from .env works on its own.
	// Reset TS_AUTH_KEY via t.Setenv cleanup after testing.
	t.Cleanup(func() {
		_ = os.Unsetenv("TS_AUTH_KEY")
		_ = os.Unsetenv("TS_CONTROL_URL")
		_ = os.Unsetenv("GAMESCALE_EPHEMERAL")
		_ = os.Unsetenv("GAMESCALE_UDP_TIMEOUT")
		_ = os.Unsetenv("GAMESCALE_FORWARD")
	})

	if err := LoadDotEnv(); err != nil {
		t.Fatalf("LoadDotEnv valid file: %v", err)
	}

	// Write a config file whose values should be overridden by env, which in turn
	// is overridden by explicit CLI flags.
	cfgYAML := "hostname: yaml-host\nwg-port: 41000\nephemeral: false\n"
	cfgPath := filepath.Join(tmp, "custom.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	defaults := CommonFlags{Hostname: "gamescale-default"}
	fs := flag.NewFlagSet("gamescale-server", flag.ContinueOnError)
	RegisterCommonFlags(fs, defaults)
	if err := fs.Parse([]string{"--config", cfgPath, "--hostname", "flag-host"}); err != nil {
		t.Fatal(err)
	}

	v, err := LoadViper("gamescale-server", fs, defaults)
	if err != nil {
		t.Fatalf("LoadViper: %v", err)
	}
	common, err := CommonFromViper(v)
	if err != nil {
		t.Fatalf("CommonFromViper: %v", err)
	}

	if common.Hostname != "flag-host" {
		t.Fatalf("Hostname=%q want flag-host (CLI flag should override YAML)", common.Hostname)
	}
	if common.WGPort != 41000 {
		t.Fatalf("WGPort=%d want 41000 (from YAML config)", common.WGPort)
	}
	if !common.Ephemeral {
		t.Fatal("Ephemeral=false want true (env should override YAML)")
	}
	if common.UDPTimeout != 45*time.Second {
		t.Fatalf("UDPTimeout=%s want 45s (from AutomaticEnv)", common.UDPTimeout)
	}
	if common.AuthKey != "tskey-from-dotenv" {
		t.Fatalf("AuthKey=%q want tskey-from-dotenv", common.AuthKey)
	}
	if common.ControlURL != "http://127.0.0.1:9001" {
		t.Fatalf("ControlURL=%q want http://127.0.0.1:9001", common.ControlURL)
	}

	wantFwds := []string{"udp:7777=7777", "tcp:7778=7778"}
	if gotFwds := StringSliceFromViper(v, "forward"); !reflect.DeepEqual(gotFwds, wantFwds) {
		t.Fatalf("forward=%v want %v", gotFwds, wantFwds)
	}

	// Verify TS_AUTHKEY overrides TS_AUTH_KEY and CLI --authkey overrides env.
	t.Setenv("TS_AUTHKEY", "tskey-standard-env")
	v2, err := LoadViper("gamescale-server", fs, defaults)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := CommonFromViper(v2)
	if err != nil {
		t.Fatal(err)
	}
	if c2.AuthKey != "tskey-standard-env" {
		t.Fatalf("AuthKey=%q want tskey-standard-env", c2.AuthKey)
	}

	fs3 := flag.NewFlagSet("gamescale-server", flag.ContinueOnError)
	RegisterCommonFlags(fs3, defaults)
	if err := fs3.Parse([]string{"--authkey", "tskey-cli-override"}); err != nil {
		t.Fatal(err)
	}
	v3, err := LoadViper("gamescale-server", fs3, defaults)
	if err != nil {
		t.Fatal(err)
	}
	c3, err := CommonFromViper(v3)
	if err != nil {
		t.Fatal(err)
	}
	if c3.AuthKey != "tskey-cli-override" {
		t.Fatalf("AuthKey=%q want tskey-cli-override", c3.AuthKey)
	}
}

func TestLoadViperRejectsInvalidEnvValues(t *testing.T) {
	tmp := t.TempDir()
	t.Chdir(tmp)

	t.Run("wg-port overflow from env", func(t *testing.T) {
		t.Setenv("GAMESCALE_WG_PORT", "65536")
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		defaults := CommonFlags{}
		RegisterCommonFlags(fs, defaults)
		_ = fs.Parse(nil)
		v, err := LoadViper("test", fs, defaults)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CommonFromViper(v); err == nil {
			t.Fatal("expected error for GAMESCALE_WG_PORT=65536")
		}
	})

	t.Run("invalid udp-timeout from env", func(t *testing.T) {
		t.Setenv("GAMESCALE_UDP_TIMEOUT", "not-a-duration")
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		defaults := CommonFlags{}
		RegisterCommonFlags(fs, defaults)
		_ = fs.Parse(nil)
		v, err := LoadViper("test", fs, defaults)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CommonFromViper(v); err == nil {
			t.Fatal("expected error for invalid GAMESCALE_UDP_TIMEOUT")
		}
	})

	t.Run("missing explicit config file", func(t *testing.T) {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		defaults := CommonFlags{}
		RegisterCommonFlags(fs, defaults)
		_ = fs.Parse([]string{"--config", filepath.Join(tmp, "missing.yaml")})
		if _, err := LoadViper("test", fs, defaults); err == nil {
			t.Fatal("expected error for missing --config file")
		}
	})
}

func TestLoadViperDefaultConfigYML(t *testing.T) {
	tmp := t.TempDir()
	configContent := `name: my-node
hostname: custom-host
control_api: http://control.local:8080
authkey: tskey-auth-yaml
control_url: http://custom-control.local
state_dir: /custom/state
ephemeral: true
wg_port: 41234
udp_timeout: 90s
verbose: true
server_id: srv-123
server_token: token-abc
server: target-server
forward:
  - udp:17777=127.0.0.1:17777
  - tcp:17778=127.0.0.1:17778
`
	if err := os.WriteFile(filepath.Join(tmp, "config.yml"), []byte(configContent), 0o600); err != nil {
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

	defaults := CommonFlags{}
	fs := flag.NewFlagSet("gamescale-server", flag.ContinueOnError)
	RegisterCommonFlags(fs, defaults)
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}

	// Should read config.yml without any --config flag
	v, err := LoadViper("gamescale-server", fs, defaults)
	if err != nil {
		t.Fatalf("LoadViper failed to read config.yml by default: %v", err)
	}

	common, err := CommonFromViper(v)
	if err != nil {
		t.Fatalf("CommonFromViper: %v", err)
	}

	if common.Name != "my-node" {
		t.Fatalf("Name=%q want my-node", common.Name)
	}
	if common.Hostname != "custom-host" {
		t.Fatalf("Hostname=%q want custom-host", common.Hostname)
	}
	if common.ControlAPI != "http://control.local:8080" {
		t.Fatalf("ControlAPI=%q want http://control.local:8080", common.ControlAPI)
	}
	if common.AuthKey != "tskey-auth-yaml" {
		t.Fatalf("AuthKey=%q want tskey-auth-yaml", common.AuthKey)
	}
	if common.ControlURL != "http://custom-control.local" {
		t.Fatalf("ControlURL=%q want http://custom-control.local", common.ControlURL)
	}
	if common.StateDir != "/custom/state" {
		t.Fatalf("StateDir=%q want /custom/state", common.StateDir)
	}
	if !common.Ephemeral {
		t.Fatal("Ephemeral=false want true")
	}
	if common.WGPort != 41234 {
		t.Fatalf("WGPort=%d want 41234", common.WGPort)
	}
	if common.UDPTimeout != 90*time.Second {
		t.Fatalf("UDPTimeout=%s want 90s", common.UDPTimeout)
	}
	if !common.Verbose {
		t.Fatal("Verbose=false want true")
	}

	if srvID := GetStringFromViper(v, "server-id", "server_id"); srvID != "srv-123" {
		t.Fatalf("server-id=%q want srv-123", srvID)
	}
	if srvToken := GetStringFromViper(v, "server-token", "server_token"); srvToken != "token-abc" {
		t.Fatalf("server-token=%q want token-abc", srvToken)
	}
	if srvTarget := GetStringFromViper(v, "server"); srvTarget != "target-server" {
		t.Fatalf("server=%q want target-server", srvTarget)
	}

	fwds := StringSliceFromViper(v, "forward", "forwards")
	if len(fwds) != 2 || fwds[0] != "udp:17777=127.0.0.1:17777" {
		t.Fatalf("forwards mismatch: %v", fwds)
	}
}
