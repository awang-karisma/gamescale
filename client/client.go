package client

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"gamescale/internal/fwd"
	"gamescale/internal/tsnode"
)

// BoundForward describes an active local listener bound by Client.Start.
type BoundForward struct {
	Proto      fwd.Proto
	LocalAddr  netip.AddrPort
	RemotePort uint16
}

type udpSessionKey struct {
	ruleIdx     int
	localClient netip.AddrPort
}

type udpSession struct {
	key         udpSessionKey
	tailConn    net.Conn
	localPC     *net.UDPConn
	localClient netip.AddrPort
}

func (s *udpSession) Close() error {
	return s.tailConn.Close()
}

// Client binds local TCP and UDP sockets and forwards traffic over the tailnet
// to the configured gamescale server node.
type Client struct {
	cfg           Config
	logf          func(string, ...any)
	node          *tsnode.Node
	sessions      *fwd.SessionTable[udpSessionKey, *udpSession]
	detectLocalIP func() (netip.Addr, error)

	mu           sync.Mutex
	started      bool
	closed       bool
	bound        []BoundForward
	tcpListeners []net.Listener
	udpListeners []*net.UDPConn

	peerPathOnce sync.Once
	stopCtx      context.Context
	stopCancel   context.CancelFunc
	wg           sync.WaitGroup
	closeOnce    sync.Once
	closeErr     error
}
// New validates cfg and creates an unstarted Client.
func New(cfg Config, opts tsnode.Options) (*Client, error) {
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
		AppName:    "gamescale-client",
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

	return &Client{
		cfg:           cfg,
		logf:          logf,
		node:          node,
		sessions:      fwd.NewSessionTable[udpSessionKey, *udpSession](),
		detectLocalIP: DetectLocalIP,
	}, nil
}

// Node returns the underlying tsnode.Node.
func (c *Client) Node() *tsnode.Node {
	return c.node
}

// BoundForwards returns a copy of the bound local listeners after Start.
func (c *Client) BoundForwards() []BoundForward {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]BoundForward, len(c.bound))
	copy(out, c.bound)
	return out
}

// Start joins the tailnet, then binds local UDP/TCP forward listeners and
// starts forwarding loops and the UDP session reaper.
func (c *Client) Start(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	if c.started {
		c.mu.Unlock()
		return errors.New("client already started")
	}
	c.started = true
	c.mu.Unlock()

	if _, err := c.node.Start(ctx); err != nil {
		_ = c.Close()
		return err
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = c.Close()
		return net.ErrClosed
	}
	c.stopCtx, c.stopCancel = context.WithCancel(context.Background())

	type pendingTCP struct {
		ln net.Listener
		bf BoundForward
	}
	type pendingUDP struct {
		ruleIdx int
		pc      *net.UDPConn
		bf      BoundForward
	}
	var tcpItems []pendingTCP
	var udpItems []pendingUDP

	var autoIP netip.Addr
	if c.cfg.AutoLocalIP {
		for _, rule := range c.cfg.Forwards {
			if rule.LocalAddr.Addr() == loopbackIPv4 {
				detect := c.detectLocalIP
				if detect == nil {
					detect = DetectLocalIP
				}
				ip, err := detect()
				if err != nil {
					c.mu.Unlock()
					_ = c.Close()
					return fmt.Errorf("auto-detect local IP: %w", err)
				}
				autoIP = ip
				break
			}
		}
	}

	for idx, rule := range c.cfg.Forwards {
		localAddr := rule.LocalAddr
		if autoIP.IsValid() && localAddr.Addr() == loopbackIPv4 {
			localAddr = netip.AddrPortFrom(autoIP, localAddr.Port())
		}

		switch rule.Proto {
		case fwd.ProtoTCP:
			ln, err := net.Listen(fwd.TCPNetFor(localAddr.Addr()), localAddr.String())
			if err != nil {
				c.mu.Unlock()
				_ = c.Close()
				return fmt.Errorf("listen local tcp %s: %w", localAddr, err)
			}
			actualAP := ln.Addr().(*net.TCPAddr).AddrPort()
			bf := BoundForward{Proto: rule.Proto, LocalAddr: actualAP, RemotePort: rule.RemotePort}
			c.tcpListeners = append(c.tcpListeners, ln)
			c.bound = append(c.bound, bf)
			tcpItems = append(tcpItems, pendingTCP{ln: ln, bf: bf})

		case fwd.ProtoUDP:
			pc, err := net.ListenUDP(fwd.UDPNetFor(localAddr.Addr()), net.UDPAddrFromAddrPort(localAddr))
			if err != nil {
				c.mu.Unlock()
				_ = c.Close()
				return fmt.Errorf("listen local udp %s: %w", localAddr, err)
			}
			actualAP := pc.LocalAddr().(*net.UDPAddr).AddrPort()
			bf := BoundForward{Proto: rule.Proto, LocalAddr: actualAP, RemotePort: rule.RemotePort}
			c.udpListeners = append(c.udpListeners, pc)
			c.bound = append(c.bound, bf)
			udpItems = append(udpItems, pendingUDP{ruleIdx: idx, pc: pc, bf: bf})
		}
	}
	bound := append([]BoundForward(nil), c.bound...)
	c.mu.Unlock()

	for _, item := range tcpItems {
		c.wg.Add(1)
		go c.serveLocalTCP(item.ln, item.bf)
	}
	for _, item := range udpItems {
		c.wg.Add(1)
		go c.serveLocalUDP(item.ruleIdx, item.pc, item.bf)
	}

	c.sessions.StartReaper(c.stopCtx, &c.wg, c.cfg.UDPTimeout, func(k udpSessionKey, sess *udpSession) {
		c.logf("udp session expired local=%s", sess.localClient)
	})

	c.logf("ready: forwarding %d rule(s) -> %s", len(c.cfg.Forwards), c.cfg.Server)
	for _, bf := range bound {
		c.logf("connect game to %s (%s -> %s:%d)", bf.LocalAddr, bf.Proto, c.cfg.Server, bf.RemotePort)
	}
	return nil
}

func (c *Client) logPeerPathOnce() {
	c.peerPathOnce.Do(func() {
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			c.node.LogPeerPath(c.stopCtx, c.cfg.Server)
		}()
	})
}

func (c *Client) serveLocalTCP(ln net.Listener, bf BoundForward) {
	defer c.wg.Done()
	remoteTarget := net.JoinHostPort(c.cfg.Server, strconv.Itoa(int(bf.RemotePort)))

	for {
		localConn, err := ln.Accept()
		if err != nil {
			if c.stopCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			c.logf("local tcp accept %s err=%v", bf.LocalAddr, err)
			return
		}

		c.wg.Add(1)
		go func(lc net.Conn) {
			defer c.wg.Done()
			dialCtx, cancel := context.WithTimeout(c.stopCtx, 10*time.Second)
			tailConn, err := c.node.TS().Dial(dialCtx, "tcp", remoteTarget)
			cancel()
			if err != nil {
				if c.stopCtx.Err() == nil {
					c.logf("tailnet tcp dial target=%s err=%v", remoteTarget, err)
				}
				_ = lc.Close()
				return
			}
			c.logPeerPathOnce()
			fwd.ProxyStream(c.stopCtx, lc, tailConn)
		}(localConn)
	}
}

func (c *Client) serveLocalUDP(ruleIdx int, localPC *net.UDPConn, bf BoundForward) {
	defer c.wg.Done()
	remoteTarget := net.JoinHostPort(c.cfg.Server, strconv.Itoa(int(bf.RemotePort)))

	buf := make([]byte, fwd.MaxUDPPacketSize)
	for {
		n, localClient, err := localPC.ReadFromUDPAddrPort(buf)
		if err != nil {
			if c.stopCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			c.logf("local udp read %s err=%v", bf.LocalAddr, err)
			return
		}

		key := udpSessionKey{ruleIdx: ruleIdx, localClient: localClient}
		sess, created, err := c.sessions.GetOrCreate(key, func() (*udpSession, error) {
			dialCtx, cancel := context.WithTimeout(c.stopCtx, 10*time.Second)
			defer cancel()
			tailConn, err := c.node.TS().Dial(dialCtx, "udp", remoteTarget)
			if err != nil {
				return nil, err
			}
			return &udpSession{
				key:         key,
				tailConn:    tailConn,
				localPC:     localPC,
				localClient: localClient,
			}, nil
		})
		if err != nil {
			if c.stopCtx.Err() == nil && !errors.Is(err, fwd.ErrTableClosed) {
				c.logf("tailnet udp dial target=%s local=%s err=%v", remoteTarget, localClient, err)
			}
			continue
		}

		if created {
			c.logPeerPathOnce()
			c.wg.Add(1)
			go c.pumpTailnetUDPReturns(sess)
		}

		if _, werr := sess.tailConn.Write(buf[:n]); werr != nil {
			if c.stopCtx.Err() == nil && !errors.Is(werr, net.ErrClosed) {
				c.logf("tailnet udp write target=%s err=%v", remoteTarget, werr)
			}
		}
	}
}

func (c *Client) pumpTailnetUDPReturns(sess *udpSession) {
	defer c.wg.Done()

	replyBuf := make([]byte, fwd.MaxUDPPacketSize)
	for {
		rn, err := sess.tailConn.Read(replyBuf)
		if err != nil {
			return
		}
		c.sessions.Touch(sess.key)
		if _, werr := sess.localPC.WriteToUDPAddrPort(replyBuf[:rn], sess.localClient); werr != nil {
			if c.stopCtx.Err() != nil || errors.Is(werr, net.ErrClosed) {
				return
			}
			c.logf("local udp write reply client=%s err=%v", sess.localClient, werr)
		}
	}
}

// Close shuts down local listeners, UDP sessions, goroutines, and the node.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		cancel := c.stopCancel
		tcpLns := append([]net.Listener(nil), c.tcpListeners...)
		udpLns := append([]*net.UDPConn(nil), c.udpListeners...)
		c.mu.Unlock()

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

		c.sessions.CloseAll()
		c.wg.Wait()

		if err := c.node.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
		c.closeErr = errors.Join(errs...)
	})
	return c.closeErr
}
