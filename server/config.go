package server

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"gamescale/internal/cli"
	"gamescale/internal/fwd"
)

// ForwardRule maps a tailnet listener port on the server to a local or LAN target.
type ForwardRule struct {
	Proto      fwd.Proto
	TunnelPort uint16
	Target     string
}

// String formats a ForwardRule in canonical CLI form.
func (r ForwardRule) String() string {
	return fmt.Sprintf("%s:%d=%s", r.Proto, r.TunnelPort, r.Target)
}

// Config configures the server tunnel daemon.
type Config struct {
	cli.CommonFlags
	ServerID    string
	ServerToken string
	Forwards    []ForwardRule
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

// ParseForwardRule parses "<proto>:<tunnelPort>=<target>", where <target> may
// be a port (defaulting host to 127.0.0.1) or <host>:<port>.
func ParseForwardRule(raw string) (ForwardRule, error) {
	trimmed := strings.TrimSpace(raw)
	lhs, rhs, hasEq := strings.Cut(trimmed, "=")
	if !hasEq || strings.TrimSpace(lhs) == "" || strings.TrimSpace(rhs) == "" {
		return ForwardRule{}, fmt.Errorf("invalid forward rule %q (expected <proto>:<tunnelPort>=<target>)", raw)
	}

	protoStr, portStr, hasColon := strings.Cut(strings.TrimSpace(lhs), ":")
	if !hasColon {
		return ForwardRule{}, fmt.Errorf("invalid forward rule %q (expected <proto>:<tunnelPort>=<target>)", raw)
	}

	proto, err := fwd.ParseProto(protoStr)
	if err != nil {
		return ForwardRule{}, fmt.Errorf("forward rule %q: %w", raw, err)
	}
	tunnelPort, err := fwd.ParsePort(portStr)
	if err != nil {
		return ForwardRule{}, fmt.Errorf("forward rule %q tunnel port: %w", raw, err)
	}

	targetSpec := strings.TrimSpace(rhs)
	var target string
	if port, err := fwd.ParsePort(targetSpec); err == nil {
		target = fmt.Sprintf("127.0.0.1:%d", port)
	} else {
		host, targetPortStr, splitErr := net.SplitHostPort(targetSpec)
		if splitErr != nil {
			return ForwardRule{}, fmt.Errorf("forward rule %q target: %w", raw, splitErr)
		}
		host = strings.TrimSpace(host)
		if host == "" || strings.ContainsAny(host, " \t\r\n") {
			return ForwardRule{}, fmt.Errorf("forward rule %q target host is invalid", raw)
		}
		targetPort, portErr := fwd.ParsePort(targetPortStr)
		if portErr != nil {
			return ForwardRule{}, fmt.Errorf("forward rule %q target port: %w", raw, portErr)
		}
		target = net.JoinHostPort(host, strconv.Itoa(int(targetPort)))
	}

	return ForwardRule{
		Proto:      proto,
		TunnelPort: tunnelPort,
		Target:     target,
	}, nil
}

// Validate checks CommonFlags, requires at least one rule, validates each
// rule, and rejects duplicate (Proto, TunnelPort) listeners.
func (c *Config) Validate() error {
	if err := c.CommonFlags.Finalize(); err != nil {
		return err
	}
	if len(c.Forwards) == 0 {
		return fmt.Errorf("at least one --forward rule is required")
	}

	type ruleKey struct {
		proto fwd.Proto
		port  uint16
	}
	seen := make(map[ruleKey]struct{}, len(c.Forwards))
	for i, rule := range c.Forwards {
		proto, err := fwd.ParseProto(string(rule.Proto))
		if err != nil {
			return fmt.Errorf("forward[%d]: %w", i, err)
		}
		if rule.TunnelPort == 0 {
			return fmt.Errorf("forward[%d]: tunnel port must be 1..65535", i)
		}
		host, portStr, err := net.SplitHostPort(rule.Target)
		if err != nil {
			return fmt.Errorf("forward[%d] target %q: %w", i, rule.Target, err)
		}
		if strings.TrimSpace(host) == "" {
			return fmt.Errorf("forward[%d] target %q: empty host", i, rule.Target)
		}
		if _, err := fwd.ParsePort(portStr); err != nil {
			return fmt.Errorf("forward[%d] target %q: %w", i, rule.Target, err)
		}

		k := ruleKey{proto: proto, port: rule.TunnelPort}
		if _, dup := seen[k]; dup {
			return fmt.Errorf("duplicate forward rule for %s:%d", proto, rule.TunnelPort)
		}
		seen[k] = struct{}{}
	}
	return nil
}
