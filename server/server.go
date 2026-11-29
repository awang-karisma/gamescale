package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"gamescale/internal/fwd"
	"gamescale/internal/tsnode"
	"gamescale/server/controlapi"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
)

type udpSessionKey struct {
	tunnelPort uint16
	peer       netip.AddrPort
}

type udpSession struct {
	key         udpSessionKey
	target      string
	targetConn  net.Conn
	replyPC     net.PacketConn
	peerUDPAddr *net.UDPAddr
	nodeID      tailcfg.NodeID
}
func (s *udpSession) Close() error {
	return s.targetConn.Close()
}
type connSet struct {
	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

func (s *Server) trackTCPConn(nodeID tailcfg.NodeID, c net.Conn) {
	if s.logf != nil {
		s.logf("DEBUG trackTCPConn nodeID=%d", nodeID)
	}
	val, _ := s.peerConns.LoadOrStore(nodeID, &connSet{conns: make(map[net.Conn]struct{})})
	cs := val.(*connSet)
	cs.mu.Lock()
	cs.conns[c] = struct{}{}
	cs.mu.Unlock()
}

func (s *Server) untrackTCPConn(nodeID tailcfg.NodeID, c net.Conn) {
	if val, ok := s.peerConns.Load(nodeID); ok {
		cs := val.(*connSet)
		cs.mu.Lock()
		delete(cs.conns, c)
		cs.mu.Unlock()
	}
}

func (s *Server) closePeerTCPConns(nodeID tailcfg.NodeID) {
	if val, ok := s.peerConns.LoadAndDelete(nodeID); ok {
		cs := val.(*connSet)
		cs.mu.Lock()
		conns := make([]net.Conn, 0, len(cs.conns))
		for c := range cs.conns {
			conns = append(conns, c)
		}
		clear(cs.conns)
		cs.mu.Unlock()
		if s.logf != nil {
			s.logf("DEBUG closePeerTCPConns nodeID=%d count=%d", nodeID, len(conns))
		}
		for _, c := range conns {
			_ = c.Close()
		}
	} else if s.logf != nil {
		s.logf("DEBUG closePeerTCPConns nodeID=%d NOT FOUND", nodeID)
	}
}

func (s *Server) watchPeerRemovals(ctx context.Context) {
	defer s.wg.Done()
	lc := s.node.LocalClient()
	if lc == nil {
		return
	}
	watcher, err := lc.WatchIPNBus(ctx, ipn.NotifyPeerChanges)
	if err != nil {
		s.logf("watch ipn bus error: %v", err)
		return
	}
	defer watcher.Close()

	for {
		notify, err := watcher.Next()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.logf("ipn bus watcher error: %v", err)
			return
		}
		if len(notify.PeersRemoved) > 0 {
			for _, nodeID := range notify.PeersRemoved {
				s.logf("peer removed: node_id=%d", nodeID)
				s.closePeerTCPConns(nodeID)
				s.sessions.CloseWhere(func(k udpSessionKey, v *udpSession) bool {
					return v.nodeID == nodeID
				})
			}
		}
	}
}


// Server exposes configured UDP and TCP listeners on the tailnet and forwards
// traffic to local or LAN targets while logging Tailscale peer identities.
type Server struct {
	cfg       Config
	logf      func(string, ...any)
	node      *tsnode.Node
	sessions  *fwd.SessionTable[udpSessionKey, *udpSession]
	resolver  *IdentityResolver
	peerConns sync.Map
	mu           sync.Mutex
	started      bool
	closed       bool
	tcpListeners []net.Listener
	udpListeners []net.PacketConn

	stopCtx    context.Context
	stopCancel context.CancelFunc
	wg         sync.WaitGroup
	closeOnce  sync.Once
	closeErr   error
}

// New validates cfg and creates an unstarted Server.
func New(cfg Config, opts tsnode.Options) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	logf := opts.Logf
	if logf == nil {
		logf = log.Printf
	}
	nodeOpts := opts
	nodeOpts.Logf = logf

	node, err := tsnode.New(tsnode.Config{
		AppName:    "gamescale-server",
		Hostname:   cfg.Hostname,
		AuthKey:    cfg.AuthKey,
		ControlURL: cfg.ControlURL,
		StateDir:   cfg.StateDir,
		Ephemeral:  cfg.Ephemeral,
		WGPort:     cfg.WGPort,
		Verbose:    cfg.Verbose,
	}, nodeOpts)
	if err != nil {
		return nil, err
	}

	srv := &Server{
		cfg:      cfg,
		logf:     logf,
		node:     node,
		sessions: fwd.NewSessionTable[udpSessionKey, *udpSession](),
	}
	if cfg.ControlAPI != "" && cfg.ServerToken != "" {
		srv.resolver = NewIdentityResolver(controlapi.New(cfg.ControlAPI, cfg.ServerToken), 30*time.Second)
	}
	return srv, nil
}

// Node returns the underlying tsnode.Node.
func (s *Server) Node() *tsnode.Node {
	return s.node
}

// Start brings up the Tailscale node, binds every configured tailnet listener,
// starts forwarding loops and the UDP session reaper, and returns once ready.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	if s.started {
		s.mu.Unlock()
		return errors.New("server already started")
	}
	s.started = true
	s.mu.Unlock()

	st, err := s.node.Start(ctx)
	if err != nil {
		_ = s.Close()
		return err
	}

	ip4, ip6 := s.node.TailscaleIPs()
	hostname := s.cfg.Hostname
	if hostname == "" && st != nil && st.Self != nil {
		hostname = st.Self.HostName
	}
	var ips []netip.Addr
	if st != nil {
		ips = st.TailscaleIPs
	}
	s.logf("ready: server hostname=%s ips=%v", hostname, ips)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = s.Close()
		return net.ErrClosed
	}
	s.stopCtx, s.stopCancel = context.WithCancel(context.Background())

	var pendingTCP []struct {
		ln   net.Listener
		rule ForwardRule
	}
	var pendingUDP []struct {
		pc   net.PacketConn
		rule ForwardRule
	}

	for _, rule := range s.cfg.Forwards {
		switch rule.Proto {
		case fwd.ProtoTCP:
			ln, err := s.node.TS().Listen("tcp", fmt.Sprintf(":%d", rule.TunnelPort))
			if err != nil {
				s.mu.Unlock()
				_ = s.Close()
				return fmt.Errorf("listen tcp:%d: %w", rule.TunnelPort, err)
			}
			s.tcpListeners = append(s.tcpListeners, ln)
			pendingTCP = append(pendingTCP, struct {
				ln   net.Listener
				rule ForwardRule
			}{ln: ln, rule: rule})

		case fwd.ProtoUDP:
			if !ip4.IsValid() && !ip6.IsValid() {
				s.mu.Unlock()
				_ = s.Close()
				return fmt.Errorf("listen udp:%d: no tailscale IP available", rule.TunnelPort)
			}
			if ip4.IsValid() {
				pc4, err := s.node.TS().ListenPacket("udp4", netip.AddrPortFrom(ip4, rule.TunnelPort).String())
				if err != nil {
					s.mu.Unlock()
					_ = s.Close()
					return fmt.Errorf("listen udp4:%d: %w", rule.TunnelPort, err)
				}
				s.udpListeners = append(s.udpListeners, pc4)
				pendingUDP = append(pendingUDP, struct {
					pc   net.PacketConn
					rule ForwardRule
				}{pc: pc4, rule: rule})
			}
			if ip6.IsValid() {
				pc6, err := s.node.TS().ListenPacket("udp6", netip.AddrPortFrom(ip6, rule.TunnelPort).String())
				if err != nil {
					s.mu.Unlock()
					_ = s.Close()
					return fmt.Errorf("listen udp6:%d: %w", rule.TunnelPort, err)
				}
				s.udpListeners = append(s.udpListeners, pc6)
				pendingUDP = append(pendingUDP, struct {
					pc   net.PacketConn
					rule ForwardRule
				}{pc: pc6, rule: rule})
			}
		}
	}
	s.mu.Unlock()

	for _, item := range pendingTCP {
		s.wg.Add(1)
		go s.serveTCPListener(item.ln, item.rule)
	}
	for _, item := range pendingUDP {
		s.wg.Add(1)
		go s.serveUDPListener(item.pc, item.rule)
	}

	s.wg.Add(1)
	go s.watchPeerRemovals(s.stopCtx)

	s.sessions.StartReaper(s.stopCtx, &s.wg, s.cfg.UDPTimeout, func(k udpSessionKey, sess *udpSession) {
		s.logf("udp session expired rule=udp:%d peer=%s -> target=%s", k.tunnelPort, k.peer, sess.target)
	})

	s.logf("listening: %d rule(s)", len(s.cfg.Forwards))
	return nil
}

func (s *Server) serveTCPListener(ln net.Listener, rule ForwardRule) {
	defer s.wg.Done()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.stopCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.logf("tcp accept rule=tcp:%d err=%v", rule.TunnelPort, err)
			return
		}

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleTCPConn(c, rule)
		}(conn)
	}
}

func (s *Server) handleTCPConn(conn net.Conn, rule ForwardRule) {
	remote, parseErr := netip.ParseAddrPort(conn.RemoteAddr().String())
	var id tsnode.PeerIdentity
	if parseErr == nil {
		id = s.node.WhoIs(s.stopCtx, "tcp", remote)
		nodeName, stableID, user := formatIdentity(id)
		s.logf("tcp connect rule=tcp:%d peer=%s node=%s (%s) user=%s -> target=%s",
			rule.TunnelPort, id.Addr, nodeName, stableID, user, rule.Target)
	} else {
		s.logf("tcp connect rule=tcp:%d peer=%s node=unknown (unknown) user=unknown -> target=%s",
			rule.TunnelPort, conn.RemoteAddr().String(), rule.Target)
	}

	if s.resolver != nil {
		if !id.Found || id.StableID == "" {
			s.logf("tcp reject: unknown peer %s", conn.RemoteAddr())
			_ = conn.Close()
			return
		}
		lookup, err := s.resolver.Resolve(s.stopCtx, string(id.StableID))
		if err != nil || lookup == nil || !lookup.Allowed {
			reason := "not allowed"
			if err != nil {
				reason = err.Error()
			}
			s.logf("tcp reject: identity denied stable=%s reason=%s", id.StableID, reason)
			_ = conn.Close()
			return
		}
		s.logf("tcp identity user_id=%s email=%s name=%s stable=%s", lookup.UserID, lookup.Email, lookup.DisplayName, id.StableID)
	}

	if id.NodeID != 0 {
		s.trackTCPConn(id.NodeID, conn)
		defer s.untrackTCPConn(id.NodeID, conn)
	}
	dialCtx, cancel := context.WithTimeout(s.stopCtx, 5*time.Second)
	targetConn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", rule.Target)
	cancel()
	if err != nil {
		if s.stopCtx.Err() == nil {
			s.logf("tcp dial target=%s err=%v", rule.Target, err)
		}
		_ = conn.Close()
		return
	}

	fwd.ProxyStream(s.stopCtx, conn, targetConn)
}

func (s *Server) serveUDPListener(pc net.PacketConn, rule ForwardRule) {
	defer s.wg.Done()

	buf := make([]byte, fwd.MaxUDPPacketSize)
	for {
		n, remoteAddr, err := pc.ReadFrom(buf)
		if err != nil {
			if s.stopCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.logf("udp read rule=udp:%d err=%v", rule.TunnelPort, err)
			return
		}

		peer, ok := normalizeRemoteUDPAddr(remoteAddr)
		if !ok {
			continue
		}
		key := udpSessionKey{tunnelPort: rule.TunnelPort, peer: peer}

		sess, created, err := s.sessions.GetOrCreate(key, func() (*udpSession, error) {
			var nodeID tailcfg.NodeID
			if s.resolver != nil {
				id := s.node.WhoIs(s.stopCtx, "udp", peer)
				if !id.Found || id.StableID == "" {
					s.logf("udp reject: unknown peer %s", peer)
					return nil, errors.New("unknown peer")
				}
				lookup, err := s.resolver.Resolve(s.stopCtx, string(id.StableID))
				if err != nil || lookup == nil || !lookup.Allowed {
					reason := "not allowed"
					if err != nil {
						reason = err.Error()
					}
					s.logf("udp reject: identity denied stable=%s reason=%s", id.StableID, reason)
					return nil, errors.New("identity denied")
				}
				nodeID = id.NodeID
				s.logf("udp identity user_id=%s email=%s name=%s stable=%s", lookup.UserID, lookup.Email, lookup.DisplayName, id.StableID)
			} else {
				id := s.node.WhoIs(s.stopCtx, "udp", peer)
				nodeID = id.NodeID
			}

			dialCtx, cancel := context.WithTimeout(s.stopCtx, 5*time.Second)
			defer cancel()
			targetConn, err := (&net.Dialer{}).DialContext(dialCtx, "udp", rule.Target)
			if err != nil {
				return nil, err
			}
			return &udpSession{
				key:         key,
				target:      rule.Target,
				targetConn:  targetConn,
				replyPC:     pc,
				peerUDPAddr: net.UDPAddrFromAddrPort(peer),
				nodeID:      nodeID,
			}, nil
		})
		if err != nil {
			if s.stopCtx.Err() == nil && !errors.Is(err, fwd.ErrTableClosed) {
				s.logf("udp dial target=%s peer=%s err=%v", rule.Target, peer, err)
			}
			continue
		}

		if created {
			s.wg.Add(1)
			go func(k udpSessionKey, r ForwardRule, peerAddr netip.AddrPort) {
				defer s.wg.Done()
				id := s.node.WhoIs(s.stopCtx, "udp", peerAddr)
				nodeName, stableID, user := formatIdentity(id)
				s.logf("udp session open rule=udp:%d peer=%s node=%s (%s) user=%s -> target=%s",
					r.TunnelPort, id.Addr, nodeName, stableID, user, r.Target)
			}(key, rule, peer)

			s.wg.Add(1)
			go s.pumpUDPReturns(sess)
		}

		if _, werr := sess.targetConn.Write(buf[:n]); werr != nil {
			if s.stopCtx.Err() == nil && !errors.Is(werr, net.ErrClosed) {
				s.logf("udp write target=%s peer=%s err=%v", rule.Target, peer, werr)
			}
		}
	}
}

func (s *Server) pumpUDPReturns(sess *udpSession) {
	defer s.wg.Done()

	replyBuf := make([]byte, fwd.MaxUDPPacketSize)
	for {
		rn, err := sess.targetConn.Read(replyBuf)
		if err != nil {
			return
		}
		s.sessions.Touch(sess.key)
		if _, werr := sess.replyPC.WriteTo(replyBuf[:rn], sess.peerUDPAddr); werr != nil {
			if s.stopCtx.Err() != nil || errors.Is(werr, net.ErrClosed) {
				return
			}
			s.logf("udp write reply peer=%s err=%v", sess.key.peer, werr)
		}
	}
}

// Close shuts down all tailnet listeners, UDP sessions, goroutines, and the node.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		cancel := s.stopCancel
		tcpLns := append([]net.Listener(nil), s.tcpListeners...)
		udpLns := append([]net.PacketConn(nil), s.udpListeners...)
		s.mu.Unlock()

		if cancel != nil {
			cancel()
		}

		var errs []error
		for _, ln := range tcpLns {
			if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		for _, pc := range udpLns {
			if err := pc.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}

		s.sessions.CloseAll()
		s.wg.Wait()

		if err := s.node.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
		s.closeErr = errors.Join(errs...)
	})
	return s.closeErr
}

func normalizeRemoteUDPAddr(addr net.Addr) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	var ap netip.AddrPort
	if ua, ok := addr.(*net.UDPAddr); ok {
		ap = ua.AddrPort()
	} else {
		var err error
		ap, err = netip.ParseAddrPort(addr.String())
		if err != nil {
			return netip.AddrPort{}, false
		}
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	return ap, ap.IsValid()
}

func formatIdentity(id tsnode.PeerIdentity) (nodeName, stableID, user string) {
	nodeName = id.NodeName
	if nodeName == "" {
		nodeName = "unknown"
	}
	stableID = string(id.StableID)
	if stableID == "" {
		stableID = "unknown"
	}
	user = id.User
	if user == "" {
		user = "unknown"
	}
	return nodeName, stableID, user
}
