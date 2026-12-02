package client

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

func TestClientForwardingRemappingAndAsymmetricACL(t *testing.T) {
	const sharedKey = "tskey-auth-poc-shared"
	controlURL, control := startControl(t, sharedKey)

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	// Simulated tailnet server node with UDP:17777 and TCP:17778 echo listeners.
	simServer, err := tsnode.New(tsnode.Config{
		AppName:    "gamescale-server",
		Hostname:   "sim-server",
		AuthKey:    sharedKey,
		ControlURL: controlURL,
		Ephemeral:  true,
	}, tsnode.Options{Logf: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	defer simServer.Close()
	if _, err := simServer.Start(ctx); err != nil {
		t.Fatal(err)
	}

	simIP4, simIP6 := simServer.TailscaleIPs()
	udpPC, err := simServer.TS().ListenPacket("udp4", netip.AddrPortFrom(simIP4, 17777).String())
	if err != nil {
		t.Fatal(err)
	}
	defer udpPC.Close()
	go func() {
		buf := make([]byte, fwd.MaxUDPPacketSize)
		for {
			n, addr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpPC.WriteTo(append([]byte("sim-udp:"), buf[:n]...), addr)
		}
	}()

	tcpLn, err := simServer.TS().Listen("tcp", ":17778")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				data, err := io.ReadAll(conn)
				if err != nil {
					return
				}
				_, _ = conn.Write(append([]byte("sim-tcp:"), data...))
			}(c)
		}
	}()

	var cliLogs syncLog
	cliTunnel, err := New(Config{
		CommonFlags: cli.CommonFlags{
			Hostname:   "gs-cli",
			AuthKey:    sharedKey,
			ControlURL: controlURL,
			Ephemeral:  true,
			UDPTimeout: 2 * time.Minute,
		},
		Server: "sim-server",
		Forwards: []ForwardRule{
			{Proto: fwd.ProtoUDP, LocalAddr: netip.MustParseAddrPort("127.0.0.1:0"), RemotePort: 17777},
			{Proto: fwd.ProtoTCP, LocalAddr: netip.MustParseAddrPort("127.0.0.1:0"), RemotePort: 17778},
		},
	}, tsnode.Options{Logf: cliLogs.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer cliTunnel.Close()
	if err := cliTunnel.Start(ctx); err != nil {
		t.Fatal(err)
	}

	bound := cliTunnel.BoundForwards()
	if len(bound) != 2 {
		t.Fatalf("expected 2 bound forwards, got %d", len(bound))
	}
	if bound[0].LocalAddr.Port() == 0 || bound[1].LocalAddr.Port() == 0 {
		t.Fatalf("expected non-zero local ports, got %+v", bound)
	}

	cliIP4, cliIP6 := cliTunnel.Node().TailscaleIPs()
	waitForCondition(t, 15*time.Second, func() error {
		st, err := cliTunnel.Node().Status(ctx)
		if err != nil || len(st.Peer) == 0 {
			return errors.New("waiting for sim-server peer")
		}
		stSim, err := simServer.Status(ctx)
		if err != nil || len(stSim.Peer) == 0 {
			return errors.New("waiting for gs-cli peer")
		}
		return nil
	})

	// Push 1-way PacketFilter: gs-cli -> sim-server only.
	oneWay := []tailcfg.FilterRule{{
		SrcIPs: []string{cliIP4.String(), cliIP6.String()},
		DstPorts: []tailcfg.NetPortRange{
			{IP: simIP4.String(), Ports: tailcfg.PortRange{First: 0, Last: 65535}},
			{IP: simIP6.String(), Ports: tailcfg.PortRange{First: 0, Last: 65535}},
		},
		IPProto: []int{int(ipproto.TCP), int(ipproto.UDP)},
	}}
	simSt, _ := simServer.Status(ctx)
	cliSt, _ := cliTunnel.Node().Status(ctx)
	for _, k := range []key.NodePublic{simSt.Self.PublicKey, cliSt.Self.PublicKey} {
		if !control.AddRawMapResponse(k, &tailcfg.MapResponse{PacketFilter: oneWay}) {
			t.Fatalf("AddRawMapResponse failed for %v", k)
		}
	}

	waitForCondition(t, 15*time.Second, func() error {
		f := cliTunnel.Node().TS().Sys().Engine.Get().GetFilter()
		if f == nil {
			return errors.New("no filter on client")
		}
		if got := f.Check(simIP4, cliIP4, 1234, ipproto.UDP); got != filter.Drop {
			return fmt.Errorf("expected Drop for unsolicited sim->cli UDP, got %v", got)
		}
		return nil
	})

	// Send UDP datagram to client's local bound UDP port (port remapped to 17777).
	gameUDP, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(bound[0].LocalAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer gameUDP.Close()

	if _, err := gameUDP.Write([]byte("pkt1")); err != nil {
		t.Fatal(err)
	}
	_ = gameUDP.SetReadDeadline(time.Now().Add(5 * time.Second))
	rbuf := make([]byte, 1024)
	rn, err := gameUDP.Read(rbuf)
	if err != nil {
		t.Fatalf("gameUDP read: %v", err)
	}
	if string(rbuf[:rn]) != "sim-udp:pkt1" {
		t.Fatalf("UDP reply=%q want sim-udp:pkt1", string(rbuf[:rn]))
	}

	// Send TCP stream to client's local bound TCP port (port remapped to 17778).
	gameTCP, err := net.Dial("tcp4", bound[1].LocalAddr.String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gameTCP.Write([]byte("stream1")); err != nil {
		t.Fatal(err)
	}
	if cw, ok := gameTCP.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = gameTCP.SetReadDeadline(time.Now().Add(5 * time.Second))
	tcpReply, err := io.ReadAll(gameTCP)
	_ = gameTCP.Close()
	if err != nil {
		t.Fatalf("gameTCP read: %v", err)
	}
	if string(tcpReply) != "sim-tcp:stream1" {
		t.Fatalf("TCP reply=%q want sim-tcp:stream1", string(tcpReply))
	}

	waitForCondition(t, 5*time.Second, func() error {
		logs := cliLogs.String()
		if !strings.Contains(logs, "ready: forwarding 2 rule(s) -> sim-server") {
			return fmt.Errorf("missing ready log:\n%s", logs)
		}
		if !strings.Contains(logs, fmt.Sprintf("connect game to %s (udp -> sim-server:17777)", bound[0].LocalAddr)) {
			return fmt.Errorf("missing UDP connect log:\n%s", logs)
		}
		if !strings.Contains(logs, fmt.Sprintf("connect game to %s (tcp -> sim-server:17778)", bound[1].LocalAddr)) {
			return fmt.Errorf("missing TCP connect log:\n%s", logs)
		}
		if !strings.Contains(logs, "peer path target=sim-server") {
			return fmt.Errorf("missing peer path log:\n%s", logs)
		}
		return nil
	})
}

func TestClientUDPIdleSessionExpiry(t *testing.T) {
	const sharedKey = "tskey-auth-poc-shared"
	controlURL, _ := startControl(t, sharedKey)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	simServer, err := tsnode.New(tsnode.Config{
		AppName:    "gamescale-server",
		Hostname:   "sim-srv-idle",
		AuthKey:    sharedKey,
		ControlURL: controlURL,
		Ephemeral:  true,
	}, tsnode.Options{Logf: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	defer simServer.Close()
	if _, err := simServer.Start(ctx); err != nil {
		t.Fatal(err)
	}

	simIP4, _ := simServer.TailscaleIPs()
	udpPC, err := simServer.TS().ListenPacket("udp4", netip.AddrPortFrom(simIP4, 17779).String())
	if err != nil {
		t.Fatal(err)
	}
	defer udpPC.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpPC.WriteTo(buf[:n], addr)
		}
	}()

	var cliLogs syncLog
	cliTunnel, err := New(Config{
		CommonFlags: cli.CommonFlags{
			Hostname:   "gs-cli-idle",
			AuthKey:    sharedKey,
			ControlURL: controlURL,
			Ephemeral:  true,
			UDPTimeout: 80 * time.Millisecond,
		},
		Server: "sim-srv-idle",
		Forwards: []ForwardRule{
			{Proto: fwd.ProtoUDP, LocalAddr: netip.MustParseAddrPort("127.0.0.1:0"), RemotePort: 17779},
		},
	}, tsnode.Options{Logf: cliLogs.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer cliTunnel.Close()
	if err := cliTunnel.Start(ctx); err != nil {
		t.Fatal(err)
	}

	waitForCondition(t, 15*time.Second, func() error {
		st, err := cliTunnel.Node().Status(ctx)
		if err != nil || len(st.Peer) == 0 {
			return errors.New("waiting for sim-srv-idle peer")
		}
		return nil
	})

	bound := cliTunnel.BoundForwards()
	gameUDP, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(bound[0].LocalAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer gameUDP.Close()

	if _, err := gameUDP.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = gameUDP.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	if _, err := gameUDP.Read(buf); err != nil {
		t.Fatal(err)
	}

	if cliTunnel.sessions.Len() != 1 {
		t.Fatalf("expected 1 active session, got %d", cliTunnel.sessions.Len())
	}

	waitForCondition(t, 5*time.Second, func() error {
		if cliTunnel.sessions.Len() != 0 {
			return fmt.Errorf("session still active (%d)", cliTunnel.sessions.Len())
		}
		if !strings.Contains(cliLogs.String(), "udp session expired") {
			return errors.New("waiting for expiry log")
		}
		return nil
	})
}

func TestClientAutoLocalIPBindingAndError(t *testing.T) {
	const sharedKey = "tskey-auth-autolocal-shared"
	controlURL, _ := startControl(t, sharedKey)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	t.Run("replaces 127.0.0.1 rules with detected IP and logs ip:port", func(t *testing.T) {
		var cliLogs syncLog
		cliTunnel, err := New(Config{
			CommonFlags: cli.CommonFlags{
				Hostname:   "gs-cli-auto",
				AuthKey:    sharedKey,
				ControlURL: controlURL,
				Ephemeral:  true,
				UDPTimeout: 2 * time.Minute,
			},
			Server:      "sim-server",
			AutoLocalIP: true,
			Forwards: []ForwardRule{
				{Proto: fwd.ProtoUDP, LocalAddr: netip.MustParseAddrPort("127.0.0.1:0"), RemotePort: 17777},
				{Proto: fwd.ProtoTCP, LocalAddr: netip.MustParseAddrPort("127.0.0.3:0"), RemotePort: 17778},
			},
		}, tsnode.Options{Logf: cliLogs.Logf})
		if err != nil {
			t.Fatal(err)
		}
		defer cliTunnel.Close()

		detectedIP := netip.MustParseAddr("127.0.0.2")
		cliTunnel.detectLocalIP = func() (netip.Addr, error) {
			return detectedIP, nil
		}

		if err := cliTunnel.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}

		bound := cliTunnel.BoundForwards()
		if len(bound) != 2 {
			t.Fatalf("bound len=%d want 2", len(bound))
		}
		if bound[0].LocalAddr.Addr() != detectedIP {
			t.Fatalf("bound[0] addr=%s want %s", bound[0].LocalAddr.Addr(), detectedIP)
		}
		if bound[1].LocalAddr.Addr() != netip.MustParseAddr("127.0.0.3") {
			t.Fatalf("bound[1] explicit non-127.0.0.1 addr=%s want 127.0.0.3", bound[1].LocalAddr.Addr())
		}

		logs := cliLogs.String()
		wantUDP := fmt.Sprintf("connect game to %s (udp -> sim-server:17777)", bound[0].LocalAddr)
		if !strings.Contains(logs, wantUDP) {
			t.Fatalf("missing log %q in:\n%s", wantUDP, logs)
		}
		wantTCP := fmt.Sprintf("connect game to %s (tcp -> sim-server:17778)", bound[1].LocalAddr)
		if !strings.Contains(logs, wantTCP) {
			t.Fatalf("missing log %q in:\n%s", wantTCP, logs)
		}
	})

	t.Run("fails Start when auto local IP detection fails", func(t *testing.T) {
		cliTunnel, err := New(Config{
			CommonFlags: cli.CommonFlags{
				Hostname:   "gs-cli-auto-err",
				AuthKey:    sharedKey,
				ControlURL: controlURL,
				Ephemeral:  true,
				UDPTimeout: 2 * time.Minute,
			},
			Server:      "sim-server",
			AutoLocalIP: true,
			Forwards: []ForwardRule{
				{Proto: fwd.ProtoUDP, LocalAddr: netip.MustParseAddrPort("127.0.0.1:0"), RemotePort: 17777},
			},
		}, tsnode.Options{Logf: logger.Discard})
		if err != nil {
			t.Fatal(err)
		}
		defer cliTunnel.Close()

		cliTunnel.detectLocalIP = func() (netip.Addr, error) {
			return netip.Addr{}, errors.New("no route")
		}

		if err := cliTunnel.Start(ctx); err == nil {
			t.Fatal("expected Start error when detectLocalIP fails")
		}
	})
}
