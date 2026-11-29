package client

import (
	"net/netip"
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
		{
			"udp:7777",
			ForwardRule{Proto: fwd.ProtoUDP, LocalAddr: netip.MustParseAddrPort("127.0.0.1:7777"), RemotePort: 7777},
		},
		{
			"tcp:25565=15565",
			ForwardRule{Proto: fwd.ProtoTCP, LocalAddr: netip.MustParseAddrPort("127.0.0.1:25565"), RemotePort: 15565},
		},
		{
			"UDP:127.0.0.2:9000=7777",
			ForwardRule{Proto: fwd.ProtoUDP, LocalAddr: netip.MustParseAddrPort("127.0.0.2:9000"), RemotePort: 7777},
		},
		{
			"tcp:[::1]:8080",
			ForwardRule{Proto: fwd.ProtoTCP, LocalAddr: netip.MustParseAddrPort("[::1]:8080"), RemotePort: 8080},
		},
	}
	for _, tc := range valid {
		got, err := ParseForwardRule(tc.in)
		if err != nil {
			t.Fatalf("ParseForwardRule(%q) err=%v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ParseForwardRule(%q)=%+v want %+v", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"udp:7777=",
		"udp:0",
		"udp:65536",
		"udp:0.0.0.0:7777",
		"udp:[::]:7777",
		"udp:127.0.0.1:0=7777",
		"udp:7777=0",
		"udp:7777=70000",
		"sctp:7777",
		"udp7777",
	}
	for _, in := range invalid {
		if got, err := ParseForwardRule(in); err == nil {
			t.Fatalf("ParseForwardRule(%q) succeeded with %+v, want error", in, got)
		}
	}
}

func TestForwardListAndValidate(t *testing.T) {
	var fl ForwardList
	if err := fl.Set("udp:7777,tcp:127.0.0.1:8888=7778"); err != nil {
		t.Fatalf("ForwardList.Set: %v", err)
	}
	if len(fl) != 2 {
		t.Fatalf("len(fl)=%d want 2", len(fl))
	}

	cfg := Config{
		CommonFlags: cli.CommonFlags{UDPTimeout: time.Minute},
		Server:      "gamescale-server",
		Forwards:    fl,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate valid config: %v", err)
	}

	// Port 0 on LocalAddr is allowed in Validate for programmatic tests.
	portZeroCfg := Config{
		CommonFlags: cli.CommonFlags{UDPTimeout: time.Minute},
		Server:      "gamescale-server",
		Forwards: []ForwardRule{
			{Proto: fwd.ProtoUDP, LocalAddr: netip.MustParseAddrPort("127.0.0.1:0"), RemotePort: 7777},
		},
	}
	if err := portZeroCfg.Validate(); err != nil {
		t.Fatalf("Validate port 0 failed: %v", err)
	}

	// Missing server rejected.
	noServer := cfg
	noServer.Server = ""
	if err := noServer.Validate(); err == nil {
		t.Fatal("expected error for missing server")
	}

	// Unspecified LocalAddr rejected.
	unspec := cfg
	unspec.Forwards = []ForwardRule{{Proto: fwd.ProtoUDP, LocalAddr: netip.MustParseAddrPort("0.0.0.0:7777"), RemotePort: 7777}}
	if err := unspec.Validate(); err == nil {
		t.Fatal("expected error for unspecified LocalAddr")
	}

	// Duplicate (Proto, LocalAddr) rejected.
	dup := cfg
	dup.Forwards = []ForwardRule{
		{Proto: fwd.ProtoTCP, LocalAddr: netip.MustParseAddrPort("127.0.0.1:7777"), RemotePort: 7777},
		{Proto: fwd.ProtoTCP, LocalAddr: netip.MustParseAddrPort("127.0.0.1:7777"), RemotePort: 8888},
	}
	if err := dup.Validate(); err == nil {
		t.Fatal("expected error for duplicate tcp:127.0.0.1:7777")
	}
}
