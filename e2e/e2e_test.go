package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gamescale/client/enrollment"
	"gamescale/control/api"
	"gamescale/control/auth"
	"gamescale/control/store"
	"gamescale/control/tsapi"
	"gamescale/internal/testutil/fakegoogle"
	"gamescale/internal/testutil/faketsapi"
	"gamescale/internal/testutil/fiberhttp"
	"gamescale/client"
	"gamescale/internal/cli"
	"gamescale/internal/fwd"
	"gamescale/internal/tsnode"
	"gamescale/server"

	"github.com/gofiber/fiber/v3"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/filter"
)

type syncWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *syncWriter) Logf(format string, args ...any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	fmt.Fprintf(&w.buf, format+"\n", args...)
}

func (w *syncWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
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

func startEchoUDP(t *testing.T) string {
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
			_, _ = pc.WriteToUDPAddrPort(append([]byte("udp-ok:"), buf[:n]...), addr)
		}
	}()
	return pc.LocalAddr().String()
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
				_, _ = conn.Write(append([]byte("tcp-ok:"), data...))
			}(c)
		}
	}()
	return ln.Addr().String()
}

func waitFor(t *testing.T, timeout time.Duration, fn func() error) {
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

func reservePort(t *testing.T, proto string) uint16 {
	t.Helper()
	switch proto {
	case "udp":
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
		_ = pc.Close()
		return port
	case "tcp":
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := uint16(ln.Addr().(*net.TCPAddr).Port)
		_ = ln.Close()
		return port
	default:
		t.Fatalf("unsupported proto %q", proto)
		return 0
	}
}

func TestClientServerEndToEnd(t *testing.T) {
	const sharedKey = "tskey-auth-poc-shared"
	controlURL, control := startControl(t, sharedKey)

	udpTarget := startEchoUDP(t)
	tcpTarget := startEchoTCP(t)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	var srvLogs syncWriter
	srv, err := server.New(server.Config{
		CommonFlags: cli.CommonFlags{
			Hostname:   "gamescale-server",
			AuthKey:    sharedKey,
			ControlURL: controlURL,
			Ephemeral:  true,
			UDPTimeout: 2 * time.Minute,
		},
		Forwards: []server.ForwardRule{
			{Proto: fwd.ProtoUDP, TunnelPort: 7777, Target: udpTarget},
			{Proto: fwd.ProtoTCP, TunnelPort: 7778, Target: tcpTarget},
		},
	}, tsnode.Options{Logf: srvLogs.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}

	var cliLogs syncWriter
	cliTunnel, err := client.New(client.Config{
		CommonFlags: cli.CommonFlags{
			Hostname:   "gamescale-client",
			AuthKey:    sharedKey,
			ControlURL: controlURL,
			Ephemeral:  true,
			UDPTimeout: 2 * time.Minute,
		},
		Server: "gamescale-server",
		Forwards: []client.ForwardRule{
			{Proto: fwd.ProtoUDP, LocalAddr: netip.MustParseAddrPort("127.0.0.1:0"), RemotePort: 7777},
			{Proto: fwd.ProtoTCP, LocalAddr: netip.MustParseAddrPort("127.0.0.1:0"), RemotePort: 7778},
		},
	}, tsnode.Options{Logf: cliLogs.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer cliTunnel.Close()
	if err := cliTunnel.Start(ctx); err != nil {
		t.Fatalf("cliTunnel.Start: %v", err)
	}

	// Wait for peer discovery and MagicDNS readiness before locking MapResponses.
	waitFor(t, 15*time.Second, func() error {
		stCli, err := cliTunnel.Node().Status(ctx)
		if err != nil || len(stCli.Peer) == 0 {
			return errors.New("waiting for server peer on client")
		}
		stSrv, err := srv.Node().Status(ctx)
		if err != nil || len(stSrv.Peer) == 0 {
			return errors.New("waiting for client peer on server")
		}
		ips, err := cliTunnel.Node().TS().LookupIP(ctx, "ip4", "gamescale-server")
		if err != nil || len(ips) == 0 {
			return fmt.Errorf("MagicDNS lookup gamescale-server: %v", err)
		}
		return nil
	})

	// Enforce 1-way PacketFilter: client -> server allowed; server -> client blocked.
	srvIP4, srvIP6 := srv.Node().TailscaleIPs()
	cliIP4, cliIP6 := cliTunnel.Node().TailscaleIPs()
	oneWay := []tailcfg.FilterRule{{
		SrcIPs: []string{cliIP4.String(), cliIP6.String()},
		DstPorts: []tailcfg.NetPortRange{
			{IP: srvIP4.String(), Ports: tailcfg.PortRange{First: 0, Last: 65535}},
			{IP: srvIP6.String(), Ports: tailcfg.PortRange{First: 0, Last: 65535}},
		},
		IPProto: []int{int(ipproto.TCP), int(ipproto.UDP)},
	}}
	srvSt, _ := srv.Node().Status(ctx)
	cliSt, _ := cliTunnel.Node().Status(ctx)
	for _, k := range []key.NodePublic{srvSt.Self.PublicKey, cliSt.Self.PublicKey} {
		if !control.AddRawMapResponse(k, &tailcfg.MapResponse{PacketFilter: oneWay}) {
			t.Fatalf("AddRawMapResponse failed for %v", k)
		}
	}

	waitFor(t, 15*time.Second, func() error {
		f := cliTunnel.Node().TS().Sys().Engine.Get().GetFilter()
		if f == nil {
			return errors.New("no filter on client")
		}
		if got := f.Check(srvIP4, cliIP4, 1234, ipproto.UDP); got != filter.Drop {
			return fmt.Errorf("expected Drop for unsolicited server->client UDP, got %v", got)
		}
		return nil
	})

	bound := cliTunnel.BoundForwards()
	if len(bound) != 2 {
		t.Fatalf("expected 2 bound forwards, got %d", len(bound))
	}

	// UDP round-trip across client -> tailnet -> server -> UDP echo -> back.
	gameUDP, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(bound[0].LocalAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer gameUDP.Close()

	for _, payload := range []string{"frame-1", "frame-2"} {
		if _, err := gameUDP.Write([]byte(payload)); err != nil {
			t.Fatal(err)
		}
		_ = gameUDP.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 1024)
		n, err := gameUDP.Read(buf)
		if err != nil {
			t.Fatalf("UDP read for %q: %v", payload, err)
		}
		want := "udp-ok:" + payload
		if string(buf[:n]) != want {
			t.Fatalf("UDP got %q want %q", string(buf[:n]), want)
		}
	}

	// TCP round-trip + half-close.
	gameTCP, err := net.Dial("tcp4", bound[1].LocalAddr.String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gameTCP.Write([]byte("auth-stream")); err != nil {
		t.Fatal(err)
	}
	if cw, ok := gameTCP.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = gameTCP.SetReadDeadline(time.Now().Add(5 * time.Second))
	tcpReply, err := io.ReadAll(gameTCP)
	_ = gameTCP.Close()
	if err != nil {
		t.Fatalf("TCP read: %v", err)
	}
	if string(tcpReply) != "tcp-ok:auth-stream" {
		t.Fatalf("TCP got %q want tcp-ok:auth-stream", string(tcpReply))
	}

	// Verify server WhoIs logs contain peer=, node=, user= for both protocols.
	waitFor(t, 5*time.Second, func() error {
		logs := srvLogs.String()
		for _, sub := range []string{
			"udp session open rule=udp:7777",
			"tcp connect rule=tcp:7778",
			"peer=",
			"node=gamescale-client",
			"user=",
		} {
			if !strings.Contains(logs, sub) {
				return fmt.Errorf("missing %q in server logs:\n%s", sub, logs)
			}
		}
		return nil
	})
}

func TestCompiledBinariesEndToEnd(t *testing.T) {
	const sharedKey = "tskey-auth-poc-shared"
	controlURL, control := startControl(t, sharedKey)

	udpTarget := startEchoUDP(t)
	tcpTarget := startEchoTCP(t)

	binDir := t.TempDir()
	srvBin := filepath.Join(binDir, "gamescale-server")
	cliBin := filepath.Join(binDir, "gamescale-client")

	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}

	buildCmd := exec.Command("go", "build", "-trimpath", "-o", binDir+"/", "./server/cmd/gamescale-server", "./client/cmd/gamescale-client")
	buildCmd.Dir = repoRoot
	if raw, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build binaries failed: %v\n%s", err, raw)
	}

	cleanEnv := func() []string {
		var env []string
		for _, kv := range os.Environ() {
			k, _, _ := strings.Cut(kv, "=")
			if strings.HasPrefix(k, "TS_") || strings.HasPrefix(k, "GAMESCALE_") {
				continue
			}
			env = append(env, kv)
		}
		return env
	}

	srvDir := filepath.Join(binDir, "srv")
	if err := os.MkdirAll(srvDir, 0o755); err != nil {
		t.Fatal(err)
	}
	srvDotEnv := fmt.Sprintf("TS_AUTHKEY=%s\nTS_CONTROL_URL=%s\nGAMESCALE_EPHEMERAL=true\n", sharedKey, controlURL)
	if err := os.WriteFile(filepath.Join(srvDir, ".env"), []byte(srvDotEnv), 0o600); err != nil {
		t.Fatal(err)
	}

	var srvOut syncWriter
	srvCmd := exec.Command(srvBin,
		"--name", "arena",
		"--forward", "udp:17777="+udpTarget,
		"--forward", "tcp:17778="+tcpTarget,
	)
	srvCmd.Dir = srvDir
	srvCmd.Env = cleanEnv()
	srvCmd.Stdout = &srvOut
	srvCmd.Stderr = &srvOut
	if err := srvCmd.Start(); err != nil {
		t.Fatalf("start server binary: %v", err)
	}
	srvDone := make(chan struct{})
	var srvWaitErr error
	go func() {
		srvWaitErr = srvCmd.Wait()
		close(srvDone)
	}()
	t.Cleanup(func() {
		select {
		case <-srvDone:
		default:
			_ = srvCmd.Process.Kill()
			<-srvDone
		}
	})

	waitFor(t, 20*time.Second, func() error {
		out := srvOut.String()
		if !strings.Contains(out, "ready: server hostname=gamescale-server-arena") || !strings.Contains(out, "listening:") {
			return fmt.Errorf("waiting for server ready/listening:\n%s", out)
		}
		return nil
	})

	localUDPPort := reservePort(t, "udp")
	localTCPPort := reservePort(t, "tcp")

	cliDir := filepath.Join(binDir, "cli")
	if err := os.MkdirAll(cliDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cliDotEnv := fmt.Sprintf(
		"TS_AUTH_KEY=%s\nGAMESCALE_SERVER=gamescale-server-arena\nGAMESCALE_EPHEMERAL=true\nGAMESCALE_FORWARD=udp:127.0.0.1:%d=17777,tcp:127.0.0.1:%d=17778\n",
		sharedKey, localUDPPort, localTCPPort,
	)
	if err := os.WriteFile(filepath.Join(cliDir, ".env"), []byte(cliDotEnv), 0o600); err != nil {
		t.Fatal(err)
	}

	var cliOut syncWriter
	cliCmd := exec.Command(cliBin,
		"--control-url", controlURL,
	)
	cliCmd.Dir = cliDir
	cliCmd.Env = cleanEnv()
	cliCmd.Stdout = &cliOut
	cliCmd.Stderr = &cliOut
	if err := cliCmd.Start(); err != nil {
		t.Fatalf("start client binary: %v", err)
	}
	cliDone := make(chan struct{})
	var cliWaitErr error
	go func() {
		cliWaitErr = cliCmd.Wait()
		close(cliDone)
	}()
	t.Cleanup(func() {
		select {
		case <-cliDone:
		default:
			_ = cliCmd.Process.Kill()
			<-cliDone
		}
	})

	waitFor(t, 20*time.Second, func() error {
		if control.NumNodes() < 2 {
			return fmt.Errorf("control NumNodes=%d want >=2", control.NumNodes())
		}
		out := cliOut.String()
		if !strings.Contains(out, "ready:") {
			return fmt.Errorf("waiting for client ready:\n%s", out)
		}
		return nil
	})

	// Retry UDP echo probe until MagicDNS / peer map propagation settles.
	udpAddr := fmt.Sprintf("127.0.0.1:%d", localUDPPort)
	waitFor(t, 15*time.Second, func() error {
		conn, err := net.Dial("udp4", udpAddr)
		if err != nil {
			return err
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("bin-udp")); err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 256)
		n, err := conn.Read(buf)
		if err != nil {
			return err
		}
		if string(buf[:n]) != "udp-ok:bin-udp" {
			return fmt.Errorf("unexpected UDP echo %q", string(buf[:n]))
		}
		return nil
	})

	// TCP echo round-trip through client binary.
	tcpAddr := fmt.Sprintf("127.0.0.1:%d", localTCPPort)
	tcpConn, err := net.DialTimeout("tcp4", tcpAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial client binary TCP %s: %v", tcpAddr, err)
	}
	if _, err := tcpConn.Write([]byte("bin-tcp")); err != nil {
		t.Fatal(err)
	}
	if cw, ok := tcpConn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = tcpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	tcpReply, err := io.ReadAll(tcpConn)
	_ = tcpConn.Close()
	if err != nil {
		t.Fatalf("read TCP reply: %v", err)
	}
	if string(tcpReply) != "tcp-ok:bin-tcp" {
		t.Fatalf("TCP reply=%q want tcp-ok:bin-tcp", string(tcpReply))
	}

	var clientHostname string
	for _, n := range control.AllNodes() {
		hi := n.Hostinfo
		switch hi.Hostname() {
		case "gamescale-server-arena":
			if got, want := hi.IPNVersion(), cli.FormatIPNVersion("server", cli.Version); got != want {
				t.Fatalf("server IPNVersion=%q want %q", got, want)
			}
			if got := hi.App(); got != "gamescale-server" {
				t.Fatalf("server App=%q want gamescale-server", got)
			}
		default:
			clientHostname = hi.Hostname()
			if clientHostname == "" || !strings.HasPrefix(clientHostname, "gamescale-client-") {
				t.Fatalf("expected unique auto-generated client hostname, got %q", clientHostname)
			}
			if got, want := hi.IPNVersion(), cli.FormatIPNVersion("client", cli.Version); got != want {
				t.Fatalf("client IPNVersion=%q want %q", got, want)
			}
			if got := hi.App(); got != "gamescale-client" {
				t.Fatalf("client App=%q want gamescale-client", got)
			}
		}
	}
	if clientHostname == "" {
		t.Fatal("did not find client node in testcontrol")
	}

	// Verify server WhoIs logs.
	waitFor(t, 5*time.Second, func() error {
		out := srvOut.String()
		for _, sub := range []string{
			"udp session open rule=udp:17777",
			"tcp connect rule=tcp:17778",
			"peer=",
			"node=" + clientHostname,
			"user=",
		} {
			if !strings.Contains(out, sub) {
				return fmt.Errorf("missing %q in server output:\n%s", sub, out)
			}
		}
		return nil
	})

	// Clean SIGINT shutdown asserting exit code 0 on both processes.
	if err := cliCmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatalf("signal client SIGINT: %v", err)
	}
	select {
	case <-cliDone:
		if cliWaitErr != nil {
			t.Fatalf("client exited with error on SIGINT: %v\noutput:\n%s", cliWaitErr, cliOut.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("client did not exit cleanly on SIGINT:\n%s", cliOut.String())
	}

	if err := srvCmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatalf("signal server SIGINT: %v", err)
	}
	select {
	case <-srvDone:
		if srvWaitErr != nil {
			t.Fatalf("server exited with error on SIGINT: %v\noutput:\n%s", srvWaitErr, srvOut.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("server did not exit cleanly on SIGINT:\n%s", srvOut.String())
	}
}

func TestManagedEnrollment(t *testing.T) {
	const sharedKey = "tskey-auth-managed-shared"
	derpMap := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	control := &testcontrol.Server{
		DERPMap:            derpMap,
		RequireAuthKey:     sharedKey,
		RequireMachineAuth: true,
		DNSConfig: &tailcfg.DNSConfig{
			Proxied: true,
		},
		MagicDNSDomain: "tail-scale.ts.net",
		AllOnline:      true,
		Logf:           logger.Discard,
	}
	control.HTTPTestServer = httptest.NewServer(control)
	t.Cleanup(control.HTTPTestServer.Close)
	controlURL := control.HTTPTestServer.URL

	fakeGoogle, err := fakegoogle.NewServer("client-id-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fakeGoogle.Close)

	fakeTS := faketsapi.NewServer()
	fakeTS.BindTestControl(control, controlURL, sharedKey)
	t.Cleanup(fakeTS.Close)

	var mk [32]byte
	_, _ = rand.Read(mk[:])
	jwtSecret := []byte("01234567890123456789012345678901")

	dbPath := filepath.Join(t.TempDir(), "control.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	tsClient := tsapi.New(fakeTS.URL())
	tsClient.Configure("cid", "csec", "aid", "asec", "test.ts.net")

	ctrlServerURL := fiberhttp.Serve(t, func(baseURL string) *fiber.App {
		gAuth, err := auth.NewGoogleAuth(context.Background(), "client-id-test", "client-secret-test", fakeGoogle.URL(), baseURL)
		if err != nil {
			t.Fatal(err)
		}
		return api.NewRouter(api.Config{
			PublicURL:            baseURL,
			MasterKey:            mk,
			JWTSecret:            jwtSecret,
			BootstrapAdminEmails: []string{"admin@test.com"},
			TSAPIBaseURL:         fakeTS.URL(),
		}, st, tsClient, gAuth).App()
	})

	admin, _ := st.UpsertUser("admin-sub", "admin@test.com", "Admin", []string{"admin@test.com"})
	adminToken, _ := auth.SignToken(jwtSecret, admin.ID, "admin", 24*time.Hour)

	player, _ := st.UpsertUser("player-sub", "player@test.com", "Player", nil)
	playerToken, _ := auth.SignToken(jwtSecret, player.ID, "player", 24*time.Hour)

	udpTarget := startEchoUDP(t)
	tcpTarget := startEchoTCP(t)

	// Start server
	srvCfg := server.Config{
		CommonFlags: cli.CommonFlags{
			Hostname:   "gamescale-server-arena",
			AuthKey:    sharedKey,
			ControlURL: controlURL,
			Ephemeral:  true,
			UDPTimeout: 2 * time.Minute,
		},
		Forwards: []server.ForwardRule{
			{Proto: fwd.ProtoUDP, TunnelPort: 17777, Target: udpTarget},
			{Proto: fwd.ProtoTCP, TunnelPort: 17778, Target: tcpTarget},
		},
	}

	srv, err := server.New(srvCfg, tsnode.Options{})
	if err != nil {
		t.Fatalf("server init: %v", err)
	}
	srvCtx, srvCancel := context.WithCancel(context.Background())
	t.Cleanup(srvCancel)
	go func() {
		_ = srv.Start(srvCtx)
	}()
	t.Cleanup(func() { _ = srv.Close() })

	// Approve server on testcontrol
	var serverNodeKey key.NodePublic
	var serverStableID tailcfg.StableNodeID
	waitFor(t, 20*time.Second, func() error {
		for _, n := range control.AllNodes() {
			if n.Hostinfo.Valid() && n.Hostinfo.Hostname() == "gamescale-server-arena" {
				serverNodeKey = n.Key
				serverStableID = n.StableID
				control.CompleteDeviceApproval(controlURL, controlURL+"/admin", &serverNodeKey)
				return nil
			}
		}
		return errors.New("waiting for server node in testcontrol")
	})

	// Register game server in control plane
	srvID := store.NewID()
	srvToken := "token-srv-secret"
	h := sha256.Sum256([]byte(srvToken))
	srvTokenHash := hex.EncodeToString(h[:])
	_ = st.CreateGameServer(store.GameServer{
		ID:               srvID,
		Name:             "arena",
		Hostname:         "gamescale-server-arena",
		Region:           "us-east",
		ForwardsJSON:     `["udp:17777=17777","tcp:17778=17778"]`,
		ServiceTokenHash: srvTokenHash,
		Status:           "provisioning",
		CreatedBy:        admin.ID,
		CreatedAt:        time.Now(),
	})

	// Call register endpoint
	regBody, _ := json.Marshal(map[string]string{
		"nodeKey":  serverNodeKey.String(),
		"stableId": string(serverStableID),
	})
	regReq, _ := http.NewRequest("POST", ctrlServerURL+"/api/v1/internal/servers/"+srvID+"/register", bytes.NewReader(regBody))
	regReq.Header.Set("Authorization", "Bearer "+srvToken)
	regReq.Header.Set("Content-Type", "application/json")
	regResp, err := http.DefaultClient.Do(regReq)
	if err != nil || regResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(regResp.Body)
		t.Fatalf("register server failed: err=%v status=%d body=%s", err, regResp.StatusCode, string(b))
	}
	_ = regResp.Body.Close()

	// Set up client
	cliStateDir := t.TempDir()
	_ = enrollment.SaveState(cliStateDir, &enrollment.ClientState{
		ControlURL: ctrlServerURL,
		Token:      playerToken,
	})

	localUDPPort := reservePort(t, "udp")
	localTCPPort := reservePort(t, "tcp")
	var fwds client.ForwardList
	_ = fwds.Set(fmt.Sprintf("udp:127.0.0.1:%d=17777", localUDPPort))
	_ = fwds.Set(fmt.Sprintf("tcp:127.0.0.1:%d=17778", localTCPPort))

	common := cli.CommonFlags{
		ControlAPI: ctrlServerURL,
		ControlURL: controlURL,
		Name:       "player1",
		StateDir:   cliStateDir,
		UDPTimeout: 2 * time.Minute,
	}
	serverTarget := "arena"

	enrollOpts, err := client.RunEnrollment(context.Background(), &common, &serverTarget, &fwds, nil, nil)
	if err != nil {
		t.Fatalf("run enrollment: %v", err)
	}

	cliCfg := client.Config{
		CommonFlags: common,
		Server:      serverTarget,
		Forwards:    fwds,
	}

	cliTunnel, err := client.New(cliCfg, *enrollOpts)
	if err != nil {
		t.Fatalf("client init: %v", err)
	}
	t.Cleanup(func() { _ = cliTunnel.Close() })

	cliCtx, cliCancel := context.WithCancel(context.Background())
	t.Cleanup(cliCancel)
	cliDone := make(chan error, 1)
	go func() {
		cliDone <- cliTunnel.Start(cliCtx)
	}()

	// Wait for enrollment to reach claimed status
	var pendingEnrollmentID string
	waitFor(t, 20*time.Second, func() error {
		list, err := st.ListPendingEnrollments()
		if err != nil || len(list) == 0 {
			return errors.New("waiting for claimed enrollment")
		}
		pendingEnrollmentID = list[0].ID
		return nil
	})

	// Verify client is not finished starting yet (select cliDone has nothing)
	select {
	case err := <-cliDone:
		t.Fatalf("client finished before approval: %v", err)
	default:
	}

	// Admin approves enrollment
	appReq, _ := http.NewRequest("POST", ctrlServerURL+"/api/v1/admin/enrollments/"+pendingEnrollmentID+"/approve", nil)
	appReq.Header.Set("Authorization", "Bearer "+adminToken)
	appResp, err := http.DefaultClient.Do(appReq)
	if err != nil || appResp.StatusCode != http.StatusOK {
		t.Fatalf("approve failed: err=%v, code=%d", err, appResp.StatusCode)
	}
	_ = appResp.Body.Close()

	// Client should now complete startup and reach Running
	waitFor(t, 25*time.Second, func() error {
		if len(cliTunnel.BoundForwards()) < 2 {
			return errors.New("waiting for client bound forwards")
		}
		return nil
	})

	// UDP echo probe
	udpAddr := fmt.Sprintf("127.0.0.1:%d", localUDPPort)
	waitFor(t, 15*time.Second, func() error {
		conn, err := net.Dial("udp4", udpAddr)
		if err != nil {
			return err
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("managed-udp")); err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 256)
		n, err := conn.Read(buf)
		if err != nil {
			return err
		}
		if string(buf[:n]) != "udp-ok:managed-udp" {
			return fmt.Errorf("unexpected UDP echo %q", string(buf[:n]))
		}
		return nil
	})

	// TCP echo probe
	tcpAddr := fmt.Sprintf("127.0.0.1:%d", localTCPPort)
	tcpConn, err := net.DialTimeout("tcp4", tcpAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial client TCP %s: %v", tcpAddr, err)
	}
	if _, err := tcpConn.Write([]byte("managed-tcp")); err != nil {
		t.Fatal(err)
	}
	if cw, ok := tcpConn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = tcpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	tcpReply, err := io.ReadAll(tcpConn)
	_ = tcpConn.Close()
	if err != nil {
		t.Fatalf("read TCP reply: %v", err)
	}
	if string(tcpReply) != "tcp-ok:managed-tcp" {
		t.Fatalf("TCP reply=%q want tcp-ok:managed-tcp", string(tcpReply))
	}
}

func TestIdentityEnforcement(t *testing.T) {
	const sharedKey = "tskey-auth-identity-shared"
	derpMap := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	control := &testcontrol.Server{
		DERPMap:            derpMap,
		RequireAuthKey:     sharedKey,
		RequireMachineAuth: true,
		DNSConfig: &tailcfg.DNSConfig{
			Proxied: true,
		},
		MagicDNSDomain: "tail-scale.ts.net",
		AllOnline:      true,
		Logf:           logger.Discard,
	}
	control.HTTPTestServer = httptest.NewServer(control)
	t.Cleanup(control.HTTPTestServer.Close)
	controlURL := control.HTTPTestServer.URL

	fakeGoogle, err := fakegoogle.NewServer("client-id-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fakeGoogle.Close)

	fakeTS := faketsapi.NewServer()
	fakeTS.BindTestControl(control, controlURL, sharedKey)
	t.Cleanup(fakeTS.Close)

	var mk [32]byte
	_, _ = rand.Read(mk[:])
	jwtSecret := []byte("01234567890123456789012345678901")

	dbPath := filepath.Join(t.TempDir(), "control.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	tsClient := tsapi.New(fakeTS.URL())
	tsClient.Configure("cid", "csec", "aid", "asec", "test.ts.net")

	ctrlServerURL := fiberhttp.Serve(t, func(baseURL string) *fiber.App {
		gAuth, err := auth.NewGoogleAuth(context.Background(), "client-id-test", "client-secret-test", fakeGoogle.URL(), baseURL)
		if err != nil {
			t.Fatal(err)
		}
		return api.NewRouter(api.Config{
			PublicURL:            baseURL,
			MasterKey:            mk,
			JWTSecret:            jwtSecret,
			BootstrapAdminEmails: []string{"admin@test.com"},
			TSAPIBaseURL:         fakeTS.URL(),
		}, st, tsClient, gAuth).App()
	})

	admin, _ := st.UpsertUser("admin-sub", "admin@test.com", "Admin", []string{"admin@test.com"})
	adminToken, _ := auth.SignToken(jwtSecret, admin.ID, "admin", 24*time.Hour)

	player, _ := st.UpsertUser("player-sub", "player@test.com", "Player", nil)
	playerToken, _ := auth.SignToken(jwtSecret, player.ID, "player", 24*time.Hour)

	udpTarget := startEchoUDP(t)
	tcpTarget := startEchoTCP(t)

	srvID := store.NewID()
	srvToken := "token-srv-enforce"
	h := sha256.Sum256([]byte(srvToken))
	srvTokenHash := hex.EncodeToString(h[:])
	_ = st.CreateGameServer(store.GameServer{
		ID:               srvID,
		Name:             "arena",
		Hostname:         "gamescale-server-arena",
		Region:           "us-east",
		ForwardsJSON:     `["udp:17777=17777","tcp:17778=17778"]`,
		ServiceTokenHash: srvTokenHash,
		Status:           "provisioning",
		CreatedBy:        admin.ID,
		CreatedAt:        time.Now(),
	})

	var srvLog syncWriter
	srvCfg := server.Config{
		CommonFlags: cli.CommonFlags{
			Hostname:   "gamescale-server-arena",
			ControlAPI: ctrlServerURL,
			AuthKey:    sharedKey,
			ControlURL: controlURL,
			Ephemeral:  true,
			UDPTimeout: 2 * time.Minute,
			Verbose:    true,
		},
		ServerID:    srvID,
		ServerToken: srvToken,
		Forwards: []server.ForwardRule{
			{Proto: fwd.ProtoUDP, TunnelPort: 17777, Target: udpTarget},
			{Proto: fwd.ProtoTCP, TunnelPort: 17778, Target: tcpTarget},
		},
	}

	srv, err := server.New(srvCfg, tsnode.Options{Logf: srvLog.Logf})
	if err != nil {
		t.Fatalf("server init: %v", err)
	}
	srvCtx, srvCancel := context.WithCancel(context.Background())
	t.Cleanup(srvCancel)
	go func() {
		_ = srv.Start(srvCtx)
	}()
	t.Cleanup(func() { _ = srv.Close() })

	var serverNodeKey key.NodePublic
	var serverNodeID tailcfg.NodeID
	var serverStableID tailcfg.StableNodeID
	waitFor(t, 20*time.Second, func() error {
		for _, n := range control.AllNodes() {
			if n.Hostinfo.Valid() && n.Hostinfo.Hostname() == "gamescale-server-arena" {
				serverNodeKey = n.Key
				serverNodeID = n.ID
				serverStableID = n.StableID
				control.CompleteDeviceApproval(controlURL, controlURL+"/admin", &serverNodeKey)
				return nil
			}
		}
		return errors.New("waiting for server node in testcontrol")
	})

	regBody, _ := json.Marshal(map[string]string{
		"nodeKey":  serverNodeKey.String(),
		"stableId": string(serverStableID),
	})
	regReq, _ := http.NewRequest("POST", ctrlServerURL+"/api/v1/internal/servers/"+srvID+"/register", bytes.NewReader(regBody))
	regReq.Header.Set("Authorization", "Bearer "+srvToken)
	regReq.Header.Set("Content-Type", "application/json")
	regResp, err := http.DefaultClient.Do(regReq)
	if err != nil || regResp.StatusCode != http.StatusOK {
		t.Fatalf("register server failed: err=%v status=%d", err, regResp.StatusCode)
	}
	_ = regResp.Body.Close()

	cliStateDir := t.TempDir()
	_ = enrollment.SaveState(cliStateDir, &enrollment.ClientState{
		ControlURL: ctrlServerURL,
		Token:      playerToken,
	})

	localUDPPort := reservePort(t, "udp")
	localTCPPort := reservePort(t, "tcp")
	var fwds client.ForwardList
	_ = fwds.Set(fmt.Sprintf("udp:127.0.0.1:%d=17777", localUDPPort))
	_ = fwds.Set(fmt.Sprintf("tcp:127.0.0.1:%d=17778", localTCPPort))

	common := cli.CommonFlags{
		ControlAPI: ctrlServerURL,
		ControlURL: controlURL,
		Name:       "player1",
		StateDir:   cliStateDir,
		UDPTimeout: 2 * time.Minute,
	}
	serverTarget := "arena"

	enrollOpts, err := client.RunEnrollment(context.Background(), &common, &serverTarget, &fwds, nil, nil)
	if err != nil {
		t.Fatalf("run enrollment: %v", err)
	}

	cliCfg := client.Config{
		CommonFlags: common,
		Server:      serverTarget,
		Forwards:    fwds,
	}

	cliTunnel, err := client.New(cliCfg, *enrollOpts)
	if err != nil {
		t.Fatalf("client init: %v", err)
	}
	t.Cleanup(func() { _ = cliTunnel.Close() })

	cliCtx, cliCancel := context.WithCancel(context.Background())
	t.Cleanup(cliCancel)
	go func() {
		_ = cliTunnel.Start(cliCtx)
	}()

	var pendingEnrollmentID string
	waitFor(t, 20*time.Second, func() error {
		list, err := st.ListPendingEnrollments()
		if err != nil || len(list) == 0 {
			return errors.New("waiting for claimed enrollment")
		}
		pendingEnrollmentID = list[0].ID
		return nil
	})

	appReq, _ := http.NewRequest("POST", ctrlServerURL+"/api/v1/admin/enrollments/"+pendingEnrollmentID+"/approve", nil)
	appReq.Header.Set("Authorization", "Bearer "+adminToken)
	appResp, err := http.DefaultClient.Do(appReq)
	if err != nil || appResp.StatusCode != http.StatusOK {
		t.Fatalf("approve failed: err=%v, code=%d", err, appResp.StatusCode)
	}
	_ = appResp.Body.Close()

	waitFor(t, 25*time.Second, func() error {
		if len(cliTunnel.BoundForwards()) < 2 {
			return errors.New("waiting for client bound forwards")
		}
		return nil
	})

	// Establish long-lived TCP conn
	tcpAddr := fmt.Sprintf("127.0.0.1:%d", localTCPPort)
	tcpConn, err := net.DialTimeout("tcp4", tcpAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial client TCP: %v", err)
	}
	defer tcpConn.Close()

	// Send initial message
	if _, err := tcpConn.Write([]byte("ping-tcp")); err != nil {
		t.Fatalf("write tcp: %v", err)
	}

	// Verify server logged identity
	waitFor(t, 10*time.Second, func() error {
		logs := srvLog.String()
		if !strings.Contains(logs, "email=player@test.com") {
			return fmt.Errorf("waiting for identity log with email: %s", logs)
		}
		return nil
	})

	// Find client node in testcontrol
	var clientNodeID tailcfg.NodeID
	var clientNodeKey key.NodePublic
	for _, n := range control.AllNodes() {
		if n.Hostinfo.Valid() && strings.HasPrefix(n.Hostinfo.Hostname(), "gamescale-client") {
			clientNodeID = n.ID
			clientNodeKey = n.Key
			break
		}
	}
	if clientNodeID == 0 {
		t.Fatal("could not find client node ID")
	}

	// Admin revokes device via control API
	devicesList, err := st.ListUserDevices(player.ID)
	if err != nil || len(devicesList) == 0 {
		t.Fatalf("list user devices: %v", err)
	}
	revReq, _ := http.NewRequest("POST", ctrlServerURL+"/api/v1/admin/devices/"+devicesList[0].ID+"/revoke", nil)
	revReq.Header.Set("Authorization", "Bearer "+adminToken)
	revResp, err := http.DefaultClient.Do(revReq)
	if err != nil || revResp.StatusCode != http.StatusOK {
		t.Fatalf("revoke failed: err=%v, code=%d", err, revResp.StatusCode)
	}
	_ = revResp.Body.Close()

	// Simulate control plane peer removal via AddRawMapResponse
	control.AddRawMapResponse(clientNodeKey, &tailcfg.MapResponse{
		PeersRemoved: []tailcfg.NodeID{serverNodeID},
	})
	enqueued := control.AddRawMapResponse(serverNodeKey, &tailcfg.MapResponse{
		PeersRemoved: []tailcfg.NodeID{clientNodeID},
	})
	if !enqueued {
		t.Fatal("failed to enqueue AddRawMapResponse to server")
	}
	// Verify server logs show "peer removed" and connection was closed by server
	waitFor(t, 5*time.Second, func() error {
		logs := srvLog.String()
		if !strings.Contains(logs, "peer removed") {
			return fmt.Errorf("missing peer removed in logs: %s", logs)
		}
		if !strings.Contains(logs, "closePeerTCPConns") {
			return fmt.Errorf("missing closePeerTCPConns in logs: %s", logs)
		}
		return nil
	})

	// Verify new UDP packets get no response
	udpAddr := fmt.Sprintf("127.0.0.1:%d", localUDPPort)
	uConn, err := net.Dial("udp4", udpAddr)
	if err == nil {
		defer uConn.Close()
		_, _ = uConn.Write([]byte("test-after-revoke"))
		_ = uConn.SetReadDeadline(time.Now().Add(1 * time.Second))
		uBuf := make([]byte, 64)
		_, uErr := uConn.Read(uBuf)
		if uErr == nil {
			t.Fatal("expected UDP read to fail/timeout after peer revocation, but got response")
		}
	}
}
