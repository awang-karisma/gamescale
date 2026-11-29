package control

import (
	"cmp"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gamescale/control/crypto"
	"github.com/joho/godotenv"
	"github.com/spf13/viper"
)

type Config struct {
	ListenAddr           string
	PublicURL            string
	MasterKeyHex         string
	MasterKey            [32]byte
	JWTSecretHex         string
	JWTSecret            []byte
	GoogleClientID       string
	GoogleClientSecret   string
	GoogleIssuerURL      string
	TSAPIBaseURL         string
	BootstrapAdminEmails []string
	DBPath               string
}

func LoadConfig(paths ...string) (Config, error) {
	_ = godotenv.Load()

	v := viper.New()
	v.SetDefault("listen-addr", ":8080")
	v.SetDefault("public-url", "http://127.0.0.1:8080")
	v.SetDefault("google-issuer-url", "https://accounts.google.com")
	v.SetDefault("tsapi-base-url", "https://api.tailscale.com")
	v.SetDefault("db-path", "gamescale.db")

	v.SetEnvPrefix("GAMESCALE")
	v.SetEnvKeyReplacer(strings.NewReplacer("-", "_", ".", "_"))
	v.AutomaticEnv()

	var configPath string
	if len(paths) > 0 && strings.TrimSpace(paths[0]) != "" {
		configPath = strings.TrimSpace(paths[0])
	} else if envPath := strings.TrimSpace(os.Getenv("GAMESCALE_CONFIG")); envPath != "" {
		configPath = envPath
	}

	if configPath != "" {
		v.SetConfigFile(configPath)
		if err := v.ReadInConfig(); err != nil {
			return Config{}, fmt.Errorf("read config %q: %w", configPath, err)
		}
	} else {
		candidates := []string{"config", "gamescale-control"}
		v.AddConfigPath(".")
		if dir, err := os.UserConfigDir(); err == nil {
			v.AddConfigPath(filepath.Join(dir, "gamescale-control"))
			v.AddConfigPath(filepath.Join(dir, "gamescale"))
		}

		for _, name := range candidates {
			candidateV := viper.New()
			candidateV.SetConfigName(name)
			candidateV.AddConfigPath(".")
			if dir, err := os.UserConfigDir(); err == nil {
				candidateV.AddConfigPath(filepath.Join(dir, "gamescale-control"))
				candidateV.AddConfigPath(filepath.Join(dir, "gamescale"))
			}
			if err := candidateV.ReadInConfig(); err == nil {
				v.SetConfigFile(candidateV.ConfigFileUsed())
				if err := v.ReadInConfig(); err != nil {
					return Config{}, fmt.Errorf("read config %q: %w", candidateV.ConfigFileUsed(), err)
				}
				break
			}
		}
	}

	getStr := func(keys ...string) string {
		for _, k := range keys {
			envKey := "GAMESCALE_" + strings.ToUpper(strings.ReplaceAll(k, "-", "_"))
			if val := os.Getenv(envKey); val != "" {
				return val
			}
		}
		for _, k := range keys {
			if v.InConfig(k) {
				if s := strings.TrimSpace(v.GetString(k)); s != "" {
					return s
				}
			}
		}
		for _, k := range keys {
			if v.IsSet(k) {
				if s := strings.TrimSpace(v.GetString(k)); s != "" {
					return s
				}
			}
		}
		return ""
	}

	cfg := Config{
		ListenAddr:         cmp.Or(getStr("listen-addr", "listen_addr"), ":8080"),
		PublicURL:          strings.TrimRight(cmp.Or(getStr("public-url", "public_url"), "http://127.0.0.1:8080"), "/"),
		MasterKeyHex:       getStr("master-key", "master_key"),
		JWTSecretHex:       getStr("jwt-secret", "jwt_secret"),
		GoogleClientID:     getStr("google-client-id", "google_client_id"),
		GoogleClientSecret: getStr("google-client-secret", "google_client_secret"),
		GoogleIssuerURL:    strings.TrimRight(cmp.Or(getStr("google-issuer-url", "google_issuer_url"), "https://accounts.google.com"), "/"),
		TSAPIBaseURL:       strings.TrimRight(cmp.Or(getStr("tsapi-base-url", "tsapi_base_url"), "https://api.tailscale.com"), "/"),
		DBPath:             cmp.Or(getStr("db-path", "db_path"), "gamescale.db"),
	}

	for _, key := range []string{"bootstrap-admin-emails", "bootstrap_admin_emails"} {
		if !v.IsSet(key) {
			continue
		}
		switch val := v.Get(key).(type) {
		case []any:
			for _, item := range val {
				if s := strings.TrimSpace(fmt.Sprint(item)); s != "" {
					cfg.BootstrapAdminEmails = append(cfg.BootstrapAdminEmails, s)
				}
			}
		case []string:
			for _, s := range val {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					cfg.BootstrapAdminEmails = append(cfg.BootstrapAdminEmails, trimmed)
				}
			}
		case string:
			for _, email := range strings.Split(val, ",") {
				trimmed := strings.TrimSpace(email)
				if trimmed != "" {
					cfg.BootstrapAdminEmails = append(cfg.BootstrapAdminEmails, trimmed)
				}
			}
		}
		break
	}

	if cfg.MasterKeyHex == "" {
		return cfg, errors.New("GAMESCALE_MASTER_KEY is required")
	}
	mk, err := crypto.ParseMasterKey(cfg.MasterKeyHex)
	if err != nil {
		return cfg, fmt.Errorf("invalid GAMESCALE_MASTER_KEY: %w", err)
	}
	cfg.MasterKey = mk

	if cfg.JWTSecretHex == "" {
		return cfg, errors.New("GAMESCALE_JWT_SECRET is required")
	}
	jwtBytes, err := hex.DecodeString(cfg.JWTSecretHex)
	if err != nil || len(jwtBytes) < 32 {
		if len(cfg.JWTSecretHex) >= 32 {
			jwtBytes = []byte(cfg.JWTSecretHex)
		} else {
			return cfg, errors.New("GAMESCALE_JWT_SECRET must be at least 32 bytes (or 64 hex chars)")
		}
	}
	cfg.JWTSecret = jwtBytes

	return cfg, nil
}
