package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"gamescale/internal/cli"
	"gamescale/internal/fwd"
	"gamescale/internal/tsnode"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/filter"
)

type syncLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *syncLog) Logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.buf, format+"\n", args...)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func startControl(t *testing.T, authKey string) (string, *testcontrol.Server) {
	t.Helper()
	derpMap := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	control := &testcontrol.Server{
		DERPMap:        derpMap,
		RequireAuthKey: authKey,
		DNSConfig: &tailcfg.DNSConfig{
			Proxied: true,
		},
		MagicDNSDomain: "tail-scale.ts.net",
		AllOnline:      true,
		Logf:           logger.Discard,
	}
	control.HTTPTestServer = httptest.NewServer(control)
	t.Cleanup(control.HTTPTestServer.Close)
	return control.HTTPTestServer.URL, control
}

func startEchoUDP(t *testing.T) (string, *net.UDPConn) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, fwd.MaxUDPPacketSize)
		for {
			n, addr, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDPAddrPort(append([]byte("echo:"), buf[:n]...), addr)
		}
	}()
	return pc.LocalAddr().String(), pc
}

func startEchoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				data, err := io.ReadAll(conn)
				if err != nil {
					return
				}
				_, _ = conn.Write(append([]byte("tcp-echo:"), data...))
			}(c)
		}
	}()
	return ln.Addr().String()
}

func waitForCondition(t *testing.T, timeout time.Duration, fn func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		err := fn()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s: %v", timeout, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestServerForwardingWhoIsAndAsymmetricACL(t *testing.T) {
	const sharedKey = "tskey-auth-poc-shared"
	controlURL, control := startControl(t, sharedKey)

	udpTarget, _ := startEchoUDP(t)
	tcpTarget := startEchoTCP(t)

	var srvLogs syncLog
	srv, err := New(Config{
		CommonFlags: cli.CommonFlags{
			Hostname:   "gs-srv",
			AuthKey:    sharedKey,
			ControlURL: controlURL,
			Ephemeral:  true,
			UDPTimeout: 2 * time.Minute,
		},
		Forwards: []ForwardRule{
			{Proto: fwd.ProtoUDP, TunnelPort: 7777, Target: udpTarget},
			{Proto: fwd.ProtoTCP, TunnelPort: 7778, Target: tcpTarget},
		},
	}, tsnode.Options{Logf: srvLogs.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	if err := srv.Start(ctx); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}

	peerNode, err := tsnode.New(tsnode.Config{
		AppName:    "gamescale-client",
		Hostname:   "gs-peer",
		AuthKey:    sharedKey,
		ControlURL: controlURL,
		Ephemeral:  true,
	}, tsnode.Options{Logf: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	defer peerNode.Close()

	if _, err := peerNode.Start(ctx); err != nil {
		t.Fatalf("peerNode.Start: %v", err)
	}

	srvIP4, srvIP6 := srv.Node().TailscaleIPs()
	cliIP4, cliIP6 := peerNode.TailscaleIPs()

	// Wait until both nodes see each other before freezing automatic MapResponses
	// with AddRawMapResponse.
	waitForCondition(t, 15*time.Second, func() error {
		st, err := peerNode.Status(ctx)
		if err != nil {
			return err
		}
		if len(st.Peer) == 0 {
			return errors.New("peerNode has no peers yet")
		}
		stSrv, err := srv.Node().Status(ctx)
		if err != nil {
			return err
		}
		if len(stSrv.Peer) == 0 {
			return errors.New("server has no peers yet")
		}
		return nil
	})

	// Push an asymmetric 1-way PacketFilter allowing only peerNode -> server.
	// Unsolicited server -> peerNode packets are dropped; UDP replies back to
	// peerNode succeed only because tstun.Wrapper.injectedRead records flow state.
	oneWayRule := []tailcfg.FilterRule{{
		SrcIPs: []string{cliIP4.String(), cliIP6.String()},
		DstPorts: []tailcfg.NetPortRange{
			{IP: srvIP4.String(), Ports: tailcfg.PortRange{First: 0, Last: 65535}},
			{IP: srvIP6.String(), Ports: tailcfg.PortRange{First: 0, Last: 65535}},
		},
		IPProto: []int{int(ipproto.TCP), int(ipproto.UDP)},
	}}
	srvSt, err := srv.Node().Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cliSt, err := peerNode.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []key.NodePublic{srvSt.Self.PublicKey, cliSt.Self.PublicKey} {
		if !control.AddRawMapResponse(k, &tailcfg.MapResponse{PacketFilter: oneWayRule}) {
			t.Fatalf("AddRawMapResponse failed for %v", k)
		}
	}

	// Verify peerNode's packet filter indeed drops unsolicited server -> peerNode UDP.
	waitForCondition(t, 15*time.Second, func() error {
		f := peerNode.TS().Sys().Engine.Get().GetFilter()
		if f == nil {
			return errors.New("no filter on peerNode")
		}
		if got := f.Check(srvIP4, cliIP4, 1234, ipproto.UDP); got != filter.Drop {
			return fmt.Errorf("expected Drop for unsolicited srv->cli UDP, got %v", got)
		}
		return nil
	})

	// Test UDP forwarding & reply symmetry across asymmetric ACL.
	udpConn, err := peerNode.TS().Dial(ctx, "udp", netip.AddrPortFrom(srvIP4, 7777).String())
	if err != nil {
		t.Fatalf("UDP dial: %v", err)
	}
	defer udpConn.Close()

	if _, err := udpConn.Write([]byte("hello-udp")); err != nil {
		t.Fatalf("UDP write: %v", err)
	}
	_ = udpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1024)
	n, err := udpConn.Read(buf)
	if err != nil {
		t.Fatalf("UDP read reply: %v", err)
	}
	if string(buf[:n]) != "echo:hello-udp" {
		t.Fatalf("UDP got %q want echo:hello-udp", string(buf[:n]))
	}

	// Test TCP forwarding & half-close.
	tcpConn, err := peerNode.TS().Dial(ctx, "tcp", netip.AddrPortFrom(srvIP4, 7778).String())
	if err != nil {
		t.Fatalf("TCP dial: %v", err)
	}
	if _, err := tcpConn.Write([]byte("hello-tcp")); err != nil {
		t.Fatalf("TCP write: %v", err)
	}
	if cw, ok := tcpConn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = tcpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	tcpReply, err := io.ReadAll(tcpConn)
	_ = tcpConn.Close()
	if err != nil {
		t.Fatalf("TCP read: %v", err)
	}
	if string(tcpReply) != "tcp-echo:hello-tcp" {
		t.Fatalf("TCP got %q want tcp-echo:hello-tcp", string(tcpReply))
	}

	// Verify WhoIs identity logs were emitted for both UDP and TCP.
	waitForCondition(t, 5*time.Second, func() error {
		logs := srvLogs.String()
		if !strings.Contains(logs, "udp session open rule=udp:7777") {
			return fmt.Errorf("missing udp session open log:\n%s", logs)
		}
		if !strings.Contains(logs, "tcp connect rule=tcp:7778") {
			return fmt.Errorf("missing tcp connect log:\n%s", logs)
		}
		if !strings.Contains(logs, "gs-peer") || !strings.Contains(logs, "user=") {
			return fmt.Errorf("missing WhoIs identity in logs:\n%s", logs)
		}
		return nil
	})
}

func TestServerUDPIdleSessionExpiry(t *testing.T) {
	const sharedKey = "tskey-auth-poc-shared"
	controlURL, _ := startControl(t, sharedKey)
	udpTarget, _ := startEchoUDP(t)

	var srvLogs syncLog
	srv, err := New(Config{
		CommonFlags: cli.CommonFlags{
			Hostname:   "gs-srv-idle",
			AuthKey:    sharedKey,
			ControlURL: controlURL,
			Ephemeral:  true,
			UDPTimeout: 80 * time.Millisecond,
		},
		Forwards: []ForwardRule{
			{Proto: fwd.ProtoUDP, TunnelPort: 7779, Target: udpTarget},
		},
	}, tsnode.Options{Logf: srvLogs.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}

	peerNode, err := tsnode.New(tsnode.Config{
		AppName:    "gamescale-client",
		Hostname:   "gs-peer-idle",
		AuthKey:    sharedKey,
		ControlURL: controlURL,
		Ephemeral:  true,
	}, tsnode.Options{Logf: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	defer peerNode.Close()
	if _, err := peerNode.Start(ctx); err != nil {
		t.Fatal(err)
	}

	srvIP4, _ := srv.Node().TailscaleIPs()
	var udpConn net.Conn
	waitForCondition(t, 15*time.Second, func() error {
		var dialErr error
		udpConn, dialErr = peerNode.TS().Dial(ctx, "udp", netip.AddrPortFrom(srvIP4, 7779).String())
		return dialErr
	})
	defer udpConn.Close()

	if _, err := udpConn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = udpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	if _, err := udpConn.Read(buf); err != nil {
		t.Fatal(err)
	}

	if srv.sessions.Len() != 1 {
		t.Fatalf("expected 1 active UDP session, got %d", srv.sessions.Len())
	}

	waitForCondition(t, 5*time.Second, func() error {
		if srv.sessions.Len() != 0 {
			return fmt.Errorf("session still active (%d)", srv.sessions.Len())
		}
		if !strings.Contains(srvLogs.String(), "udp session expired") {
			return errors.New("waiting for expiry log")
		}
		return nil
	})
}
