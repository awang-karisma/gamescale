package cli

import (
	"regexp"
	"strings"
	"testing"

	"tailscale.com/util/dnsname"
)

func TestFormatIPNVersion(t *testing.T) {
	srv := FormatIPNVersion("server", "0.1.0")
	cli := FormatIPNVersion("client", "0.1.0")

	if !strings.HasSuffix(srv, "-gamescale-srv-0.1.0") {
		t.Fatalf("unexpected server IPNVersion: %q", srv)
	}
	if !strings.HasSuffix(cli, "-gamescale-cli-0.1.0") {
		t.Fatalf("unexpected client IPNVersion: %q", cli)
	}
	if matched, _ := regexp.MatchString(`^\d+\.\d+\.\d+-gamescale-(srv|cli)-`, srv); !matched {
		t.Fatalf("server IPNVersion missing semver prefix: %q", srv)
	}
}

func TestDefaultClientHostname(t *testing.T) {
	h := DefaultClientHostname()
	if h == "" || len(h) > 63 {
		t.Fatalf("invalid hostname %q (len=%d)", h, len(h))
	}
	if !strings.HasPrefix(h, "gamescale-client-") {
		t.Fatalf("expected prefix gamescale-client-, got %q", h)
	}
	if err := dnsname.ValidLabel(h); err != nil {
		t.Fatalf("hostname %q is not a valid DNS label: %v", h, err)
	}
}

func TestFormatNodeHostname(t *testing.T) {
	srv, err := FormatNodeHostname("server", "arena")
	if err != nil || srv != "gamescale-server-arena" {
		t.Fatalf("unexpected server hostname: %q, err=%v", srv, err)
	}
	cli, err := FormatNodeHostname("client", "player1")
	if err != nil || cli != "gamescale-client-player1" {
		t.Fatalf("unexpected client hostname: %q, err=%v", cli, err)
	}

	// Long name truncated to <= 63 total; trailing '-' trimmed
	longName := strings.Repeat("abcdefghij", 6) // 60 chars
	formatted, err := FormatNodeHostname("server", longName)
	if err != nil {
		t.Fatalf("unexpected error for long name: %v", err)
	}
	if len(formatted) > 63 {
		t.Fatalf("expected len <= 63, got %d (%q)", len(formatted), formatted)
	}
	if strings.HasSuffix(formatted, "-") {
		t.Fatalf("expected no trailing dash: %q", formatted)
	}
	if err := dnsname.ValidLabel(formatted); err != nil {
		t.Fatalf("invalid DNS label: %v", err)
	}

	// "!!!" -> error (empty after sanitize)
	if _, err := FormatNodeHostname("server", "!!!"); err == nil {
		t.Fatalf("expected error for empty sanitized name, got nil")
	}

	// "Arena Server!" -> "gamescale-server-arena-server"
	arenaSrv, err := FormatNodeHostname("server", "Arena Server!")
	if err != nil || arenaSrv != "gamescale-server-arena-server" {
		t.Fatalf("unexpected result for Arena Server!: %q, err=%v", arenaSrv, err)
	}
}

func TestResolveHostname(t *testing.T) {
	// Both set -> error
	if _, err := ResolveHostname("server", "my-host", "my-name"); err == nil {
		t.Fatalf("expected error when both hostname and name set, got nil")
	}

	// Hostname-only -> passthrough
	h, err := ResolveHostname("server", "custom-host", "")
	if err != nil || h != "custom-host" {
		t.Fatalf("unexpected hostname passthrough: %q, err=%v", h, err)
	}

	// Name-only -> formatted
	h, err = ResolveHostname("server", "", "arena")
	if err != nil || h != "gamescale-server-arena" {
		t.Fatalf("unexpected name-only resolution: %q, err=%v", h, err)
	}

	// Neither for server -> "gamescale-server"
	h, err = ResolveHostname("server", "", "")
	if err != nil || h != "gamescale-server" {
		t.Fatalf("unexpected default server hostname: %q, err=%v", h, err)
	}

	// Neither for client -> starts with "gamescale-client-"
	h, err = ResolveHostname("client", "", "")
	if err != nil || !strings.HasPrefix(h, "gamescale-client-") {
		t.Fatalf("unexpected default client hostname: %q, err=%v", h, err)
	}
}
