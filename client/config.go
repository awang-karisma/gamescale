package client

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"gamescale/internal/cli"
	"gamescale/internal/fwd"
)

// ForwardRule maps a local loopback/interface socket on the client to a remote
// port on the Tailscale server node.
type ForwardRule struct {
	Proto      fwd.Proto
	LocalAddr  netip.AddrPort
	RemotePort uint16
}

// String formats a ForwardRule in canonical CLI form.
func (r ForwardRule) String() string {
	return fmt.Sprintf("%s:%s=%d", r.Proto, r.LocalAddr, r.RemotePort)
}

// Config configures the client tunnel daemon.
type Config struct {
	cli.CommonFlags
	Server      string
	Forwards    []ForwardRule
	AutoLocalIP bool
}
// ForwardList implements flag.Value for repeatable/comma-separated --forward flags.
type ForwardList []ForwardRule

func (f *ForwardList) String() string {
	parts := make([]string, len(*f))
	for i, rule := range *f {
		parts[i] = rule.String()
	}
	return strings.Join(parts, ",")
}

func (f *ForwardList) Set(val string) error {
	items := strings.Split(val, ",")
	for _, item := range items {
		rule, err := ParseForwardRule(item)
		if err != nil {
			return err
		}
		*f = append(*f, rule)
	}
	return nil
}

// ParseForwardRule parses "<proto>:<localSpec>[=<remotePort>]", where
// <localSpec> is either a port (defaulting address to 127.0.0.1) or an
// explicit non-unspecified IP:port (e.g. 127.0.0.1:7777 or [::1]:7777).
func ParseForwardRule(raw string) (ForwardRule, error) {
	trimmed := strings.TrimSpace(raw)
	lhs, rhs, hasEq := strings.Cut(trimmed, "=")
	lhs = strings.TrimSpace(lhs)
	rhs = strings.TrimSpace(rhs)
	if lhs == "" {
		return ForwardRule{}, fmt.Errorf("invalid forward rule %q (expected <proto>:<localSpec>[=<remotePort>])", raw)
	}
	if hasEq && rhs == "" {
		return ForwardRule{}, fmt.Errorf("invalid forward rule %q: empty remote port after '='", raw)
	}

	protoStr, localSpec, hasColon := strings.Cut(lhs, ":")
	if !hasColon {
		return ForwardRule{}, fmt.Errorf("invalid forward rule %q (expected <proto>:<localSpec>[=<remotePort>])", raw)
	}

	proto, err := fwd.ParseProto(protoStr)
	if err != nil {
		return ForwardRule{}, fmt.Errorf("forward rule %q: %w", raw, err)
	}

	localSpec = strings.TrimSpace(localSpec)
	var localAddr netip.AddrPort
	if port, err := fwd.ParsePort(localSpec); err == nil {
		localAddr = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port)
	} else {
		ap, parseErr := netip.ParseAddrPort(localSpec)
		if parseErr != nil {
			return ForwardRule{}, fmt.Errorf("forward rule %q local address: %w", raw, parseErr)
		}
		if !ap.IsValid() || ap.Addr().IsUnspecified() || ap.Port() == 0 {
			return ForwardRule{}, fmt.Errorf("forward rule %q local address %q must be a non-unspecified IP with port 1..65535", raw, localSpec)
		}
		localAddr = ap
	}

	remotePort := localAddr.Port()
	if hasEq {
		rp, err := fwd.ParsePort(rhs)
		if err != nil {
			return ForwardRule{}, fmt.Errorf("forward rule %q remote port: %w", raw, err)
		}
		remotePort = rp
	} else if _, portErr := strconv.ParseUint(strconv.Itoa(int(remotePort)), 10, 16); portErr != nil {
		return ForwardRule{}, fmt.Errorf("forward rule %q invalid remote port", raw)
	}

	return ForwardRule{
		Proto:      proto,
		LocalAddr:  localAddr,
		RemotePort: remotePort,
	}, nil
}

// Validate checks CommonFlags, Server, and Forwards rules.
func (c *Config) Validate() error {
	if err := c.CommonFlags.Finalize(); err != nil {
		return err
	}
	if strings.TrimSpace(c.Server) == "" {
		return fmt.Errorf("--server is required")
	}
	if len(c.Forwards) == 0 {
		return fmt.Errorf("at least one --forward rule is required")
	}

	type ruleKey struct {
		proto fwd.Proto
		addr  netip.AddrPort
	}
	seen := make(map[ruleKey]struct{}, len(c.Forwards))
	for i, rule := range c.Forwards {
		proto, err := fwd.ParseProto(string(rule.Proto))
		if err != nil {
			return fmt.Errorf("forward[%d]: %w", i, err)
		}
		if !rule.LocalAddr.IsValid() || !rule.LocalAddr.Addr().IsValid() || rule.LocalAddr.Addr().IsUnspecified() {
			return fmt.Errorf("forward[%d]: local address %q must be a valid non-unspecified IP", i, rule.LocalAddr)
		}
		if rule.RemotePort == 0 {
			return fmt.Errorf("forward[%d]: remote port must be 1..65535", i)
		}
		k := ruleKey{proto: proto, addr: rule.LocalAddr}
		if _, dup := seen[k]; dup {
			return fmt.Errorf("duplicate forward rule for %s:%s", proto, rule.LocalAddr)
		}
		seen[k] = struct{}{}
	}
	return nil
}
