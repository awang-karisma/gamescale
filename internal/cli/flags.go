package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// CommonFlags holds CLI flags shared between gamescale-server and gamescale-client.
type CommonFlags struct {
	ConfigFile string
	Hostname   string
	Name       string
	ControlAPI string
	AuthKey    string
	ControlURL string
	StateDir   string
	Ephemeral  bool
	WGPort     uint16
	UDPTimeout time.Duration
	Verbose    bool
	NoUpdate   bool
	wgPortRaw   uint
	wgPortBound bool
}

// RegisterCommonFlags binds shared flags onto fs using defaults (falling back
// to a 2m UDP timeout when unset in defaults). Environment variables and .env
// files are resolved via LoadDotEnv + LoadViper.
func RegisterCommonFlags(fs *flag.FlagSet, defaults CommonFlags) *CommonFlags {
	cfg := defaults
	if cfg.UDPTimeout == 0 {
		cfg.UDPTimeout = 2 * time.Minute
	}
	cfg.wgPortRaw = uint(cfg.WGPort)
	cfg.wgPortBound = true

	fs.StringVar(&cfg.ConfigFile, "config", cfg.ConfigFile, "Optional config file path (YAML/JSON/TOML)")
	fs.StringVar(&cfg.Hostname, "hostname", cfg.Hostname, "Tailscale node hostname")
	fs.StringVar(&cfg.Name, "name", cfg.Name, "Logical node name used to format node hostname")
	fs.StringVar(&cfg.ControlAPI, "control-api", cfg.ControlAPI, "Gamescale control plane API URL (env: $GAMESCALE_CONTROL_API)")
	fs.StringVar(&cfg.AuthKey, "authkey", cfg.AuthKey, "Tailscale auth key (env: $TS_AUTHKEY / $TS_AUTH_KEY)")
	fs.StringVar(&cfg.ControlURL, "control-url", cfg.ControlURL, "Tailscale control plane URL (env: $TS_CONTROL_URL)")
	fs.StringVar(&cfg.StateDir, "state-dir", cfg.StateDir, "Directory for persistent tsnet state")
	fs.BoolVar(&cfg.Ephemeral, "ephemeral", cfg.Ephemeral, "Register as an ephemeral Tailscale node")
	fs.UintVar(&cfg.wgPortRaw, "wg-port", cfg.wgPortRaw, "WireGuard UDP listen port (0 for auto)")
	fs.DurationVar(&cfg.UDPTimeout, "udp-timeout", cfg.UDPTimeout, "Idle UDP session expiration timeout")
	fs.BoolVar(&cfg.Verbose, "verbose", cfg.Verbose, "Enable verbose tsnet backend logging")
	fs.BoolVar(&cfg.NoUpdate, "no-update", cfg.NoUpdate, "Disable launch-time auto-update check (env: $GAMESCALE_NO_UPDATE)")
	return &cfg
}

// Finalize validates and normalizes CommonFlags after flag parsing.
func (c *CommonFlags) Finalize() error {
	if c.wgPortBound {
		if c.wgPortRaw > 65535 {
			return fmt.Errorf("invalid --wg-port %d (must be 0..65535)", c.wgPortRaw)
		}
		c.WGPort = uint16(c.wgPortRaw)
	}
	if c.UDPTimeout <= 0 {
		return fmt.Errorf("invalid --udp-timeout %s (must be > 0)", c.UDPTimeout)
	}
	return nil
}

// RunWithSignal executes run with a SIGINT/SIGTERM-bound context, blocks until
// termination signal if run returns nil, and closes resources cleanly.
func RunWithSignal(run func(context.Context) error, closeFn func() error) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx); err != nil {
		if ctx.Err() != nil && errors.Is(err, context.Canceled) {
			if closeFn != nil {
				_ = closeFn()
			}
			return 0
		}
		log.Printf("error: %v", err)
		if closeFn != nil {
			_ = closeFn()
		}
		return 1
	}

	<-ctx.Done()
	stop()

	if closeFn != nil {
		if err := closeFn(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("shutdown error: %v", err)
			return 1
		}
	}
	return 0
}
