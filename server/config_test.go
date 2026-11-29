package server

import (
	"testing"
	"time"

	"gamescale/internal/cli"
	"gamescale/internal/fwd"
)

func TestParseForwardRule(t *testing.T) {
	valid := []struct {
		in   string
		want ForwardRule
	}{
		{"udp:7777=7777", ForwardRule{Proto: fwd.ProtoUDP, TunnelPort: 7777, Target: "127.0.0.1:7777"}},
		{"TCP:25565=10.0.0.5:25565", ForwardRule{Proto: fwd.ProtoTCP, TunnelPort: 25565, Target: "10.0.0.5:25565"}},
		{"udp:7778=[::1]:8888", ForwardRule{Proto: fwd.ProtoUDP, TunnelPort: 7778, Target: "[::1]:8888"}},
	}
	for _, tc := range valid {
		got, err := ParseForwardRule(tc.in)
		if err != nil {
			t.Fatalf("ParseForwardRule(%q) unexpected err: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ParseForwardRule(%q)=%+v want %+v", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"udp:7777",
		"udp:7777=",
		"=7777",
		"sctp:7777=7777",
		"udp:0=7777",
		"udp:65536=7777",
		"udp:7777=0",
		"udp:7777=:8080",
		"udp:7777=127.0.0.1",
		"udp:7777=127.0.0.1:70000",
	}
	for _, in := range invalid {
		if got, err := ParseForwardRule(in); err == nil {
			t.Fatalf("ParseForwardRule(%q) succeeded with %+v, want error", in, got)
		}
	}
}

func TestForwardListAndValidate(t *testing.T) {
	var fl ForwardList
	if err := fl.Set("udp:7777=7777,tcp:7777=127.0.0.1:8777"); err != nil {
		t.Fatalf("ForwardList.Set: %v", err)
	}
	if len(fl) != 2 {
		t.Fatalf("len(fl)=%d want 2", len(fl))
	}

	cfg := Config{
		CommonFlags: cli.CommonFlags{UDPTimeout: time.Minute},
		Forwards:    fl,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate valid config: %v", err)
	}

	// Empty forwards rejected.
	emptyCfg := Config{CommonFlags: cli.CommonFlags{UDPTimeout: time.Minute}}
	if err := emptyCfg.Validate(); err == nil {
		t.Fatal("expected error when Forwards is empty")
	}

	// Duplicate (Proto, TunnelPort) rejected.
	dupCfg := Config{
		CommonFlags: cli.CommonFlags{UDPTimeout: time.Minute},
		Forwards: []ForwardRule{
			{Proto: fwd.ProtoUDP, TunnelPort: 7777, Target: "127.0.0.1:7777"},
			{Proto: fwd.ProtoUDP, TunnelPort: 7777, Target: "127.0.0.1:7778"},
		},
	}
	if err := dupCfg.Validate(); err == nil {
		t.Fatal("expected error for duplicate udp:7777")
	}
}
