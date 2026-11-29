package tsnode

import (
	"context"
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

func startTestControl(t *testing.T, authKey string) (string, *testcontrol.Server) {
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

func TestNodeSharedAuthKeyAndWhoIs(t *testing.T) {
	const sharedKey = "tskey-auth-poc-shared"
	controlURL, _ := startTestControl(t, sharedKey)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	srvNode, err := New(Config{
		AppName:    "gamescale-server",
		Hostname:   "node-srv",
		AuthKey:    sharedKey,
		ControlURL: controlURL,
		Ephemeral:  true,
	}, Options{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer srvNode.Close()

	cliNode, err := New(Config{
		AppName:    "gamescale-client",
		Hostname:   "node-cli",
		AuthKey:    sharedKey,
		ControlURL: controlURL,
		Ephemeral:  true,
	}, Options{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer cliNode.Close()

	if _, err := srvNode.Start(ctx); err != nil {
		t.Fatalf("srvNode.Start: %v", err)
	}
	if _, err := cliNode.Start(ctx); err != nil {
		t.Fatalf("cliNode.Start: %v", err)
	}

	// Listen on srvNode and dial from cliNode so srvNode sees cliNode's peer traffic.
	ln, err := srvNode.TS().Listen("tcp", ":7778")
	if err != nil {
		t.Fatalf("srvNode.Listen: %v", err)
	}
	defer ln.Close()

	acceptCh := make(chan PeerIdentity, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		addr, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
		acceptCh <- srvNode.WhoIs(ctx, "tcp", addr)
	}()

	// Wait briefly if MagicDNS needs a poll cycle to see node-srv.
	var c net.Conn
	deadline := time.Now().Add(15 * time.Second)
	for {
		c, err = cliNode.TS().Dial(ctx, "tcp", "node-srv:7778")
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("cliNode.Dial: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = c.Close()

	id := <-acceptCh
	if !id.Found || id.Err != nil {
		t.Fatalf("expected WhoIs match, got %+v", id)
	}
	if !strings.Contains(id.NodeName, "node-cli") {
		t.Fatalf("NodeName=%q want containing node-cli", id.NodeName)
	}
	if id.StableID == "" {
		t.Fatalf("expected non-empty StableID")
	}
	if id.User == "" {
		t.Fatalf("expected non-empty User")
	}

	cliNode.LogPeerPath(ctx, "node-srv")

	// Close before Start test on a fresh node.
	unstarted, err := New(Config{
		AppName:    "gamescale-client",
		Hostname:   "unstarted",
		AuthKey:    sharedKey,
		ControlURL: controlURL,
		Ephemeral:  true,
	}, Options{Logf: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := unstarted.Close(); err != nil {
		t.Fatalf("Close before Start: %v", err)
	}
	if _, err := unstarted.Start(ctx); err == nil {
		t.Fatal("expected Start after Close to fail")
	}
}

func TestNodeWrongAuthKeyFails(t *testing.T) {
	controlURL, _ := startTestControl(t, "tskey-expected")

	badNode, err := New(Config{
		AppName:    "gamescale-client",
		Hostname:   "bad-auth",
		AuthKey:    "tskey-wrong",
		ControlURL: controlURL,
		Ephemeral:  true,
	}, Options{Logf: func(s string, a ...any) {
		_ = fmt.Sprintf(s, a...)
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer badNode.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if _, err := badNode.Start(ctx); err == nil {
		t.Fatal("expected Start with wrong authkey to fail")
	}
}
