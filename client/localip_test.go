package client

import (
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestSelectLocalIP(t *testing.T) {
	t.Run("prefers outbound route IPv4 when non-CGNAT", func(t *testing.T) {
		got, err := selectLocalIP(
			func() (netip.Addr, error) {
				return netip.MustParseAddr("192.168.1.42"), nil
			},
			func() ([]localIface, error) {
				return nil, errors.New("should not be called")
			},
		)
		if err != nil {
			t.Fatalf("selectLocalIP error: %v", err)
		}
		if got != netip.MustParseAddr("192.168.1.42") {
			t.Fatalf("got %s want 192.168.1.42", got)
		}
	})

	t.Run("falls back to physical private IPv4 when route lookup fails", func(t *testing.T) {
		got, err := selectLocalIP(
			func() (netip.Addr, error) {
				return netip.Addr{}, errors.New("network unreachable")
			},
			func() ([]localIface, error) {
				return []localIface{
					{
						Name:  "lo",
						Flags: net.FlagUp | net.FlagLoopback,
						Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
					},
					{
						Name:  "eth-down",
						Flags: 0,
						Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.5")},
					},
					{
						Name:  "docker0",
						Flags: net.FlagUp,
						Addrs: []netip.Addr{netip.MustParseAddr("172.17.0.1")},
					},
					{
						Name:  "linklocal0",
						Flags: net.FlagUp,
						Addrs: []netip.Addr{netip.MustParseAddr("169.254.10.20")},
					},
					{
						Name:  "tun0",
						Flags: net.FlagUp | net.FlagPointToPoint,
						Addrs: []netip.Addr{netip.MustParseAddr("100.64.0.9")},
					},
					{
						Name:  "wlan0",
						Flags: net.FlagUp,
						Addrs: []netip.Addr{
							netip.MustParseAddr("fe80::1"),
							netip.MustParseAddr("192.168.1.17"),
						},
					},
				}, nil
			},
		)
		if err != nil {
			t.Fatalf("selectLocalIP error: %v", err)
		}
		if got != netip.MustParseAddr("192.168.1.17") {
			t.Fatalf("got %s want 192.168.1.17", got)
		}
	})

	t.Run("prefers LAN interface over CGNAT outbound route", func(t *testing.T) {
		got, err := selectLocalIP(
			func() (netip.Addr, error) {
				return netip.MustParseAddr("100.64.1.2"), nil
			},
			func() ([]localIface, error) {
				return []localIface{
					{
						Name:  "enp3s0",
						Flags: net.FlagUp,
						Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.88")},
					},
				}, nil
			},
		)
		if err != nil {
			t.Fatalf("selectLocalIP error: %v", err)
		}
		if got != netip.MustParseAddr("10.0.0.88") {
			t.Fatalf("got %s want 10.0.0.88", got)
		}
	})

	t.Run("uses CGNAT outbound route when no non-CGNAT interface exists", func(t *testing.T) {
		got, err := selectLocalIP(
			func() (netip.Addr, error) {
				return netip.MustParseAddr("100.64.1.2"), nil
			},
			func() ([]localIface, error) {
				return []localIface{
					{
						Name:  "tailscale0",
						Flags: net.FlagUp | net.FlagPointToPoint,
						Addrs: []netip.Addr{netip.MustParseAddr("100.64.1.2")},
					},
				}, nil
			},
		)
		if err != nil {
			t.Fatalf("selectLocalIP error: %v", err)
		}
		if got != netip.MustParseAddr("100.64.1.2") {
			t.Fatalf("got %s want 100.64.1.2", got)
		}
	})

	t.Run("returns error when no usable non-loopback IPv4 exists", func(t *testing.T) {
		_, err := selectLocalIP(
			func() (netip.Addr, error) {
				return netip.Addr{}, errors.New("network unreachable")
			},
			func() ([]localIface, error) {
				return []localIface{
					{
						Name:  "lo",
						Flags: net.FlagUp | net.FlagLoopback,
						Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
					},
					{
						Name:  "eth0",
						Flags: net.FlagUp,
						Addrs: []netip.Addr{netip.MustParseAddr("169.254.1.1"), netip.MustParseAddr("::1")},
					},
				}, nil
			},
		)
		if err == nil {
			t.Fatal("expected error when no usable non-loopback IPv4 exists")
		}
	})
}
