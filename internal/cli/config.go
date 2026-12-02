package cli

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/joho/godotenv"
	"github.com/spf13/viper"
)

// LoadDotEnv loads environment variables from .env (or explicit paths) via
// godotenv without overwriting variables already present in the environment.
// A missing .env file is ignored.
func LoadDotEnv(paths ...string) error {
	err := godotenv.Load(paths...)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("load .env: %w", err)
	}
	return nil
}

type stdFlagValue struct {
	flag    *flag.Flag
	changed bool
}

func (s stdFlagValue) HasChanged() bool { return s.changed }
func (s stdFlagValue) Name() string     { return s.flag.Name }
func (s stdFlagValue) ValueString() string {
	return s.flag.Value.String()
}
func (s stdFlagValue) ValueType() string {
	if bf, ok := s.flag.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
		return "bool"
	}
	return "string"
}

type stdFlagSet struct {
	flags []stdFlagValue
}

func (s stdFlagSet) VisitAll(fn func(viper.FlagValue)) {
	for _, f := range s.flags {
		fn(f)
	}
}

// BindFlagSet binds a parsed standard-library flag.FlagSet to v so only flags
// explicitly provided on the command line override env and config file values.
func BindFlagSet(v *viper.Viper, fs *flag.FlagSet) error {
	changed := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		changed[f.Name] = true
	})

	var set stdFlagSet
	fs.VisitAll(func(f *flag.Flag) {
		set.flags = append(set.flags, stdFlagValue{
			flag:    f,
			changed: changed[f.Name],
		})
	})
	return v.BindFlagValues(set)
}

// LoadViper creates a Viper configuration instance with:
//   - AutomaticEnv (GAMESCALE_ prefix, '-' -> '_')
//   - explicit auth/control aliases (TS_AUTHKEY, TS_AUTH_KEY, TS_CONTROL_URL)
//   - optional YAML/JSON/TOML config file (--config / GAMESCALE_CONFIG or <appName>.*)
//   - parsed CLI flags bound with higher precedence than env and config files
func LoadViper(appName string, fs *flag.FlagSet, defaults CommonFlags) (*viper.Viper, error) {
	v := viper.New()

	timeout := defaults.UDPTimeout
	if timeout == 0 {
		timeout = 2 * time.Minute
	}

	v.SetDefault("hostname", defaults.Hostname)
	v.SetDefault("name", defaults.Name)
	v.SetDefault("control-api", defaults.ControlAPI)
	v.SetDefault("authkey", defaults.AuthKey)
	v.SetDefault("control-url", defaults.ControlURL)
	v.SetDefault("state-dir", defaults.StateDir)
	v.SetDefault("ephemeral", defaults.Ephemeral)
	v.SetDefault("wg-port", uint(defaults.WGPort))
	v.SetDefault("udp-timeout", timeout)
	v.SetDefault("verbose", defaults.Verbose)

	v.SetEnvPrefix("GAMESCALE")
	v.SetEnvKeyReplacer(strings.NewReplacer("-", "_", ".", "_"))
	v.AutomaticEnv()

	for _, binding := range [][]string{
		{"authkey", "GAMESCALE_AUTHKEY", "TS_AUTHKEY", "TS_AUTH_KEY"},
		{"control-url", "GAMESCALE_CONTROL_URL", "TS_CONTROL_URL"},
	} {
		if err := v.BindEnv(binding...); err != nil {
			return nil, fmt.Errorf("bind env %s: %w", binding[0], err)
		}
	}

	if fs != nil {
		if err := BindFlagSet(v, fs); err != nil {
			return nil, fmt.Errorf("bind flags: %w", err)
		}
	}

	configPath := cmp.Or(strings.TrimSpace(v.GetString("config")), strings.TrimSpace(defaults.ConfigFile))
	if configPath != "" {
		v.SetConfigFile(configPath)
		if err := v.ReadInConfig(); err != nil {
			return nil, fmt.Errorf("read config %q: %w", configPath, err)
		}
	} else {
		// By default search for config.yml/config.yaml/etc. or <appName>.* in current directory,
		// falling back to user config directories.
		candidates := []string{"config"}
		if appName != "" {
			candidates = append(candidates, appName)
		}

		var lastErr error
		for _, name := range candidates {
			candidateV := viper.New()
			candidateV.SetConfigName(name)
			candidateV.AddConfigPath(".")
			if dir, err := os.UserConfigDir(); err == nil {
				if appName != "" {
					candidateV.AddConfigPath(filepath.Join(dir, appName))
				}
				candidateV.AddConfigPath(filepath.Join(dir, "gamescale"))
			}
			if err := candidateV.ReadInConfig(); err == nil {
				v.SetConfigFile(candidateV.ConfigFileUsed())
				if err := v.ReadInConfig(); err != nil {
					return nil, fmt.Errorf("read config %q: %w", candidateV.ConfigFileUsed(), err)
				}
				break
			} else {
				var notFound viper.ConfigFileNotFoundError
				if !errors.As(err, &notFound) {
					lastErr = err
					break
				}
			}
		}
		if lastErr != nil {
			return nil, fmt.Errorf("read config: %w", lastErr)
		}
	}

	return v, nil
}

// CommonFromViper extracts and validates CommonFlags from v.
func CommonFromViper(v *viper.Viper) (CommonFlags, error) {
	wgRawStr := GetStringFromViper(v, "wg-port", "wg_port")
	var wgRaw uint
	if wgRawStr != "" {
		parsed, err := strconv.ParseUint(wgRawStr, 10, 64)
		if err != nil {
			return CommonFlags{}, fmt.Errorf("invalid wg-port %q: %w", wgRawStr, err)
		}
		wgRaw = uint(parsed)
	}

	var udpTimeout time.Duration
	var rawTimeout any
	for _, k := range []string{"udp-timeout", "udp_timeout"} {
		if v.InConfig(k) {
			rawTimeout = v.Get(k)
			break
		}
	}
	if rawTimeout == nil {
		for _, k := range []string{"udp-timeout", "udp_timeout"} {
			if v.IsSet(k) {
				rawTimeout = v.Get(k)
				break
			}
		}
	}

	switch val := rawTimeout.(type) {
	case time.Duration:
		udpTimeout = val
	case string:
		if strings.TrimSpace(val) != "" {
			d, err := time.ParseDuration(strings.TrimSpace(val))
			if err != nil {
				return CommonFlags{}, fmt.Errorf("invalid udp-timeout %q: %w", val, err)
			}
			udpTimeout = d
		}
	default:
		udpTimeout = v.GetDuration("udp-timeout")
	}

	getBool := func(keys ...string) bool {
		return GetBoolFromViper(v, keys...)
	}
	cfg := CommonFlags{
		ConfigFile:  GetStringFromViper(v, "config"),
		Hostname:    GetStringFromViper(v, "hostname"),
		Name:        GetStringFromViper(v, "name"),
		ControlAPI:  GetStringFromViper(v, "control-api", "control_api"),
		AuthKey:     GetStringFromViper(v, "authkey", "auth_key"),
		ControlURL:  GetStringFromViper(v, "control-url", "control_url"),
		StateDir:    GetStringFromViper(v, "state-dir", "state_dir"),
		Ephemeral:   getBool("ephemeral"),
		UDPTimeout:  udpTimeout,
		Verbose:     getBool("verbose"),
		NoUpdate:    getBool("no-update", "no_update"),
		wgPortRaw:   wgRaw,
		wgPortBound: true,
	}
	if err := cfg.Finalize(); err != nil {
		return CommonFlags{}, err
	}
	return cfg, nil
}

// GetStringFromViper checks keys in order (preferring values from config file) and returns the first non-empty value.
func GetStringFromViper(v *viper.Viper, keys ...string) string {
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

// GetBoolFromViper checks keys in order (preferring values from config file,
// while preserving Viper's flag/env precedence on the matched key) and returns
// the resolved boolean value.
func GetBoolFromViper(v *viper.Viper, keys ...string) bool {
	for _, k := range keys {
		if v.InConfig(k) {
			return v.GetBool(k)
		}
	}
	for _, k := range keys {
		if v.IsSet(k) {
			return v.GetBool(k)
		}
	}
	return false
}

// StringSliceFromViper reads a string list from v, splitting string values
// (e.g. from env vars) on commas or whitespace while preserving YAML/JSON slices.
func StringSliceFromViper(v *viper.Viper, keys ...string) []string {
	for _, k := range keys {
		if !v.IsSet(k) {
			continue
		}
		switch val := v.Get(k).(type) {
		case []any:
			var res []string
			for _, item := range val {
				if s := strings.TrimSpace(fmt.Sprint(item)); s != "" {
					res = append(res, s)
				}
			}
			return res
		case []string:
			return val
		case string:
			return strings.FieldsFunc(val, func(r rune) bool {
				return r == ',' || unicode.IsSpace(r)
			})
		default:
			return v.GetStringSlice(k)
		}
	}
	return nil
}
