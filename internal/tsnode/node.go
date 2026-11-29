package tsnode

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

// Config configures an embedded Tailscale userspace node.
type Config struct {
	AppName    string // "gamescale-server" | "gamescale-client"
	Hostname   string
	AuthKey    string
	ControlURL string
	StateDir   string
	Ephemeral  bool
	WGPort     uint16
	Verbose    bool
}

// Options allows overriding the state store and logger (mainly for tests).
type Options struct {
	Store              ipn.StateStore
	Logf               func(string, ...any)
	OnNeedsMachineAuth func(ctx context.Context, status *ipnstate.Status) error
}

// PeerIdentity holds the Tailscale peer metadata resolved via LocalClient.WhoIsProto.
type PeerIdentity struct {
	Addr     netip.AddrPort
	NodeName string
	NodeID   tailcfg.NodeID
	StableID tailcfg.StableNodeID
	User     string
	Found    bool
	Err      error
}

// Node manages the lifecycle and inspection APIs of a tsnet.Server.
type Node struct {
	cfg     Config
	opts    Options
	logf    func(string, ...any)
	ts      *tsnet.Server
	tempDir string
	mu      sync.Mutex
	started bool
	closed  bool

	lc        atomic.Pointer[local.Client]
	closeOnce sync.Once
	closeErr  error
}

// New constructs a Node without starting it yet. Call Start to join the tailnet.
func New(cfg Config, opts Options) (*Node, error) {
	appName := strings.TrimSpace(cfg.AppName)
	if appName == "" {
		appName = "gamescale"
	}

	logf := opts.Logf
	if logf == nil {
		logf = log.Printf
	}

	dir := cfg.StateDir
	store := opts.Store
	var tempDir string

	if dir == "" {
		if cfg.Ephemeral && store == nil {
			td, err := os.MkdirTemp("", appName+"-*")
			if err != nil {
				return nil, fmt.Errorf("create ephemeral state dir: %w", err)
			}
			dir = td
			tempDir = td
			store = new(mem.Store)
		} else {
			base, err := os.UserConfigDir()
			if err != nil {
				return nil, fmt.Errorf("resolve user config dir: %w", err)
			}
			dir = filepath.Join(base, appName)
		}
	}

	backendLogf := logger.Discard
	if cfg.Verbose {
		backendLogf = logf
	}

	ts := &tsnet.Server{
		Dir:        dir,
		Store:      store,
		Hostname:   cfg.Hostname,
		AuthKey:    cfg.AuthKey,
		ControlURL: cfg.ControlURL,
		Ephemeral:  cfg.Ephemeral,
		Port:       cfg.WGPort,
		UserLogf:   logf,
		Logf:       backendLogf,
	}

	return &Node{
		cfg:     cfg,
		opts:    opts,
		logf:    logf,
		ts:      ts,
		tempDir: tempDir,
	}, nil
}

// Start starts the embedded tsnet server synchronously before calling Up, and
// waits until the node reaches Running state on the tailnet.
func (n *Node) Start(ctx context.Context) (*ipnstate.Status, error) {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil, net.ErrClosed
	}
	if !n.started {
		err := n.ts.Start()
		n.started = true
		n.mu.Unlock()
		if err != nil {
			_ = n.Close()
			return nil, fmt.Errorf("tsnet start: %w", err)
		}
	} else {
		n.mu.Unlock()
	}

	lc, err := n.ts.LocalClient()
	if err != nil {
		_ = n.Close()
		return nil, fmt.Errorf("tsnet local client: %w", err)
	}
	n.lc.Store(lc)

	if n.opts.OnNeedsMachineAuth != nil {
		watcher, err := lc.WatchIPNBus(ctx, ipn.NotifyInitialState)
		if err != nil {
			_ = n.Close()
			return nil, fmt.Errorf("watch ipn bus: %w", err)
		}
		defer watcher.Close()
		var seenNeedsMachineAuth bool
		for {
			notify, err := watcher.Next()
			if err != nil {
				_ = n.Close()
				return nil, fmt.Errorf("ipn watcher: %w", err)
			}
			if notify.ErrMessage != nil {
				_ = n.Close()
				return nil, errors.New(*notify.ErrMessage)
			}
			if notify.State != nil {
				switch *notify.State {
				case ipn.NeedsMachineAuth:
					seenNeedsMachineAuth = true
					status, err := lc.Status(ctx)
					if err != nil {
						_ = n.Close()
						return nil, fmt.Errorf("status on needs machine auth: %w", err)
					}
					if err := n.opts.OnNeedsMachineAuth(ctx, status); err != nil {
						_ = n.Close()
						return nil, err
					}
				case ipn.NeedsLogin:
					if seenNeedsMachineAuth {
						_ = n.Close()
						return nil, errors.New("node needs re-authentication; clear state directory and re-enroll")
					}
				case ipn.Running:
					status, err := lc.Status(ctx)
					if err != nil {
						_ = n.Close()
						return nil, err
					}
					return status, nil
				}
			}
		}
	}

	status, err := n.ts.Up(ctx)
	if err != nil {
		_ = n.Close()
		return nil, err
	}
	return status, nil
}

// Close shuts down the tsnet server (if started) and deletes any auto-created
// ephemeral temp directory. Safe to call multiple times or before Start.
func (n *Node) Close() error {
	n.closeOnce.Do(func() {
		n.mu.Lock()
		n.closed = true
		started := n.started
		n.mu.Unlock()

		var errs []error
		if started {
			if err := n.ts.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		if n.tempDir != "" {
			if err := os.RemoveAll(n.tempDir); err != nil {
				errs = append(errs, err)
			}
		}
		n.closeErr = errors.Join(errs...)
	})
	return n.closeErr
}

// TS returns the underlying tsnet.Server.
func (n *Node) TS() *tsnet.Server {
	return n.ts
}

// LocalClient returns the cached LocalClient after Start succeeds.
func (n *Node) LocalClient() *local.Client {
	return n.lc.Load()
}

// TailscaleIPs returns the node's IPv4 and IPv6 Tailscale addresses.
func (n *Node) TailscaleIPs() (netip.Addr, netip.Addr) {
	return n.ts.TailscaleIPs()
}

// Status queries the current Tailscale status via LocalClient.
func (n *Node) Status(ctx context.Context) (*ipnstate.Status, error) {
	lc := n.lc.Load()
	if lc == nil {
		return nil, errors.New("tsnode: node not started")
	}
	return lc.Status(ctx)
}

// WhoIs resolves the Tailscale peer identity for a remote IP:port and protocol
// ("tcp" or "udp") using a bounded 2-second lookup timeout.
func (n *Node) WhoIs(ctx context.Context, proto string, remote netip.AddrPort) PeerIdentity {
	norm := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	out := PeerIdentity{Addr: norm}

	lc := n.lc.Load()
	if lc == nil {
		out.Err = errors.New("tsnode: node not started")
		return out
	}

	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	res, err := lc.WhoIsProto(cctx, proto, norm.String())
	if err != nil {
		if errors.Is(err, local.ErrPeerNotFound) {
			return out
		}
		out.Err = err
		return out
	}

	out.Found = true
	if res.Node != nil {
		out.NodeID = res.Node.ID
		out.StableID = res.Node.StableID
		out.NodeName = res.Node.ComputedName
		if out.NodeName == "" {
			out.NodeName = strings.TrimSuffix(res.Node.Name, ".")
		}
	}
	if res.UserProfile != nil {
		out.User = res.UserProfile.LoginName
	}
	return out
}

// LogPeerPath logs whether traffic to target is direct, peer-relay, or DERP-relayed.
func (n *Node) LogPeerPath(ctx context.Context, target string) {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	st, err := n.Status(cctx)
	if err != nil {
		return
	}

	targetAddr, addrErr := netip.ParseAddr(strings.TrimSpace(target))
	targetNorm := strings.TrimSuffix(strings.TrimSpace(target), ".")

	for _, ps := range st.Peer {
		matched := false
		if addrErr == nil {
			for _, ip := range ps.TailscaleIPs {
				if ip == targetAddr {
					matched = true
					break
				}
			}
		}
		if !matched {
			dnsNoDot := strings.TrimSuffix(ps.DNSName, ".")
			firstLabel, _, _ := strings.Cut(dnsNoDot, ".")
			if strings.EqualFold(dnsNoDot, targetNorm) ||
				strings.EqualFold(ps.HostName, targetNorm) ||
				(firstLabel != "" && strings.EqualFold(firstLabel, targetNorm)) {
				matched = true
			}
		}
		if !matched {
			continue
		}

		pathDesc := "unknown"
		switch {
		case ps.CurAddr != "":
			pathDesc = fmt.Sprintf("direct (%s)", ps.CurAddr)
		case ps.PeerRelay != "":
			pathDesc = fmt.Sprintf("peer-relay (%s)", ps.PeerRelay)
		case ps.Relay != "":
			pathDesc = fmt.Sprintf("derp (%s)", ps.Relay)
		}

		peerLabel := strings.TrimSuffix(ps.DNSName, ".")
		if peerLabel == "" {
			peerLabel = ps.HostName
		}
		n.logf("peer path target=%s node=%s (%s) path=%s", target, peerLabel, ps.ID, pathDesc)
		return
	}
}
