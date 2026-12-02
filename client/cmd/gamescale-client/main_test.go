package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadClientConfigAutoLocalIPPrecedence(t *testing.T) {
	tmp := t.TempDir()
	t.Chdir(tmp)

	t.Setenv("GAMESCALE_AUTO_LOCAL_IP", "")
	_ = os.Unsetenv("GAMESCALE_AUTO_LOCAL_IP")

	cfgPath := filepath.Join(tmp, "config.yml")
	cfgYAML := "server: arena\nforward:\n  - \"udp:17777=17777\"\nauto_local_ip: true\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Config file auto_local_ip: true
	cfg, _, err := loadClientConfig([]string{"--config", cfgPath})
	if err != nil {
		t.Fatalf("loadClientConfig from yaml: %v", err)
	}
	if !cfg.AutoLocalIP {
		t.Fatal("AutoLocalIP=false want true from config.yml")
	}

	// 2. Env var overrides config file
	t.Setenv("GAMESCALE_AUTO_LOCAL_IP", "false")
	cfg, _, err = loadClientConfig([]string{"--config", cfgPath})
	if err != nil {
		t.Fatalf("loadClientConfig with env override: %v", err)
	}
	if cfg.AutoLocalIP {
		t.Fatal("AutoLocalIP=true want false from GAMESCALE_AUTO_LOCAL_IP env")
	}

	// 3. Explicit CLI --auto-local-ip overrides env and config
	cfg, _, err = loadClientConfig([]string{"--config", cfgPath, "--auto-local-ip"})
	if err != nil {
		t.Fatalf("loadClientConfig with CLI flag true: %v", err)
	}
	if !cfg.AutoLocalIP {
		t.Fatal("AutoLocalIP=false want true from --auto-local-ip CLI flag")
	}

	// 4. Explicit CLI --auto-local-ip=false overrides env=true and config=true
	t.Setenv("GAMESCALE_AUTO_LOCAL_IP", "true")
	cfg, _, err = loadClientConfig([]string{"--config", cfgPath, "--auto-local-ip=false"})
	if err != nil {
		t.Fatalf("loadClientConfig with CLI flag false: %v", err)
	}
	if cfg.AutoLocalIP {
		t.Fatal("AutoLocalIP=true want false from --auto-local-ip=false CLI flag")
	}
}
