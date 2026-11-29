package cli
import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"tailscale.com/hostinfo"
	"tailscale.com/tailcfg"
	"tailscale.com/util/dnsname"
	"tailscale.com/version"
)

// Version is the gamescale application version, overridable at build time via:
// -ldflags "-X gamescale/internal/cli.Version=..."
var Version = "0.1.0"

var initHostinfoOnce sync.Once

// FormatIPNVersion formats a compact Tailscale-compatible IPNVersion string
// embedding the underlying Tailscale version, gamescale branding, role, and Version.
func FormatIPNVersion(role, appVersion string) string {
	tsVer, _, _ := strings.Cut(version.Short(), "-")
	if tsVer == "" {
		tsVer = "0.0.0"
	}
	shortRole := role
	switch role {
	case "server":
		shortRole = "srv"
	case "client":
		shortRole = "cli"
	}
	ver := strings.TrimSpace(appVersion)
	if ver == "" {
		ver = "dev"
	}
	return fmt.Sprintf("%s-gamescale-%s-%s", tsVer, shortRole, ver)
}

// InitHostinfo configures process-global Tailscale Hostinfo metadata for a
// gamescale binary ("server" or "client") before tsnet starts.
func InitHostinfo(role string) {
	initHostinfoOnce.Do(func() {
		hostinfo.SetApp("gamescale-" + role)
		ipnVersion := FormatIPNVersion(role, Version)
		hostinfo.RegisterHostinfoNewHook(func(hi *tailcfg.Hostinfo) {
			hi.IPNVersion = ipnVersion
		})
	})
}

// FormatNodeHostname formats a DNS-safe hostname with a role prefix.
// role must be "server" or "client".
func FormatNodeHostname(role, name string) (string, error) {
	var prefix string
	switch role {
	case "server":
		prefix = "gamescale-server-"
	case "client":
		prefix = "gamescale-client-"
	default:
		return "", fmt.Errorf("invalid role %q: must be server or client", role)
	}

	sanitized := dnsname.SanitizeHostname(name)
	if sanitized == "" {
		return "", fmt.Errorf("name %q produces empty DNS label after sanitizing", name)
	}
	if len(sanitized) > 46 {
		sanitized = strings.TrimRight(sanitized[:46], "-")
	}
	if sanitized == "" {
		return "", fmt.Errorf("name %q produces empty DNS label after sanitizing", name)
	}
	full := prefix + sanitized
	if err := dnsname.ValidLabel(full); err != nil {
		return "", fmt.Errorf("invalid hostname %q: %w", full, err)
	}
	return full, nil
}

// DefaultClientHostname builds a DNS-safe machine name (gamescale-client-<host>)
// falling back to random hex when the OS hostname is unavailable or empty.
func DefaultClientHostname() string {
	var sanitizedHost string
	if h, err := os.Hostname(); err == nil && h != "" {
		sanitizedHost = dnsname.SanitizeHostname(dnsname.FirstLabel(h))
	}
	if sanitizedHost != "" {
		res := "gamescale-client-" + sanitizedHost
		if len(res) > 63 {
			res = strings.TrimRight(res[:63], "-")
		}
		return res
	}

	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("gamescale-client-%08x", time.Now().UnixNano()&0xffffffff)
	}
	return "gamescale-client-" + hex.EncodeToString(b[:])
}

// ResolveHostname resolves the node hostname according to the precedence rules:
// - If both hostname and name are specified: returns an error.
// - If hostname is specified: returns hostname verbatim.
// - If name is specified: formats as gamescale-<role>-<name>.
// - If neither: defaults to "gamescale-server" for server, or DefaultClientHostname() for client.
func ResolveHostname(role, hostname, name string) (string, error) {
	if hostname != "" && name != "" {
		return "", errors.New("--hostname and --name are mutually exclusive")
	}
	if hostname != "" {
		return hostname, nil
	}
	if name != "" {
		return FormatNodeHostname(role, name)
	}
	switch role {
	case "server":
		return "gamescale-server", nil
	case "client":
		return DefaultClientHostname(), nil
	default:
		return "", fmt.Errorf("invalid role %q: must be server or client", role)
	}
}
