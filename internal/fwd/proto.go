package fwd

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// MaxUDPPacketSize is the maximum payload size of an IPv4/IPv6 UDP datagram.
const MaxUDPPacketSize = 65535

// Proto identifies a forwarded transport protocol.
type Proto string

const (
	ProtoUDP Proto = "udp"
	ProtoTCP Proto = "tcp"
)

// ParseProto parses "udp" or "tcp" (case-insensitive).
func ParseProto(s string) (Proto, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case string(ProtoUDP):
		return ProtoUDP, nil
	case string(ProtoTCP):
		return ProtoTCP, nil
	default:
		return "", fmt.Errorf("invalid protocol %q (expected udp or tcp)", s)
	}
}

// ParsePort parses a strict TCP/UDP port number in 1..65535.
func ParsePort(s string) (uint16, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, fmt.Errorf("empty port")
	}
	p, err := strconv.ParseUint(trimmed, 10, 16)
	if err != nil || p == 0 {
		return 0, fmt.Errorf("invalid port %q (expected 1..65535)", s)
	}
	return uint16(p), nil
}

// TCPNetFor returns "tcp4" or "tcp6" matching addr's family.
func TCPNetFor(addr netip.Addr) string {
	if addr.Is6() {
		return "tcp6"
	}
	return "tcp4"
}

// UDPNetFor returns "udp4" or "udp6" matching addr's family.
func UDPNetFor(addr netip.Addr) string {
	if addr.Is6() {
		return "udp6"
	}
	return "udp4"
}
