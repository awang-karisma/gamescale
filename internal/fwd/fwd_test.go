package fwd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProtoAndPortParsing(t *testing.T) {
	for _, tc := range []struct {
		in      string
		want    Proto
		wantErr bool
	}{
		{"udp", ProtoUDP, false},
		{"UDP", ProtoUDP, false},
		{"tcp", ProtoTCP, false},
		{" TCP ", ProtoTCP, false},
		{"sctp", "", true},
		{"", "", true},
	} {
		got, err := ParseProto(tc.in)
		if (err != nil) != tc.wantErr {
			t.Fatalf("ParseProto(%q) err=%v wantErr=%v", tc.in, err, tc.wantErr)
		}
		if got != tc.want {
			t.Fatalf("ParseProto(%q)=%q want %q", tc.in, got, tc.want)
		}
	}

	for _, tc := range []struct {
		in      string
		want    uint16
		wantErr bool
	}{
		{"1", 1, false},
		{"7777", 7777, false},
		{"65535", 65535, false},
		{"0", 0, true},
		{"65536", 0, true},
		{"-1", 0, true},
		{"abc", 0, true},
		{"", 0, true},
	} {
		got, err := ParsePort(tc.in)
		if (err != nil) != tc.wantErr {
			t.Fatalf("ParsePort(%q) err=%v wantErr=%v", tc.in, err, tc.wantErr)
		}
		if got != tc.want {
			t.Fatalf("ParsePort(%q)=%d want %d", tc.in, got, tc.want)
		}
	}

	v4 := netip.MustParseAddr("127.0.0.1")
	v6 := netip.MustParseAddr("::1")
	if got := TCPNetFor(v4); got != "tcp4" {
		t.Fatalf("TCPNetFor(v4)=%q", got)
	}
	if got := TCPNetFor(v6); got != "tcp6" {
		t.Fatalf("TCPNetFor(v6)=%q", got)
	}
	if got := UDPNetFor(v4); got != "udp4" {
		t.Fatalf("UDPNetFor(v4)=%q", got)
	}
	if got := UDPNetFor(v6); got != "udp6" {
		t.Fatalf("UDPNetFor(v6)=%q", got)
	}
}

func TestProxyStreamHalfCloseLoopbackTCP(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Backend reads until client EOF (half-close), then replies and closes.
	backendDone := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			backendDone <- err
			return
		}
		defer conn.Close()
		data, err := io.ReadAll(conn)
		if err != nil {
			backendDone <- err
			return
		}
		reply := append([]byte("ack:"), data...)
		_, err = conn.Write(reply)
		backendDone <- err
	}()

	proxyClientSide, proxyPipeEnd := net.Pipe()
	backendConn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	// Replace proxyClientSide with a loopback TCP pair so both sides support CloseWrite.
	_ = proxyClientSide.Close()
	_ = proxyPipeEnd.Close()

	lnProxy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnProxy.Close()

	proxyDone := make(chan struct{})
	go func() {
		defer close(proxyDone)
		accepted, err := lnProxy.Accept()
		if err != nil {
			return
		}
		ProxyStream(context.Background(), accepted, backendConn)
	}()

	clientConn, err := net.Dial("tcp4", lnProxy.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()

	if _, err := clientConn.Write([]byte("ping-half-close")); err != nil {
		t.Fatal(err)
	}
	if err := clientConn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}

	got, err := io.ReadAll(clientConn)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("ack:ping-half-close")) {
		t.Fatalf("got %q, want %q", got, "ack:ping-half-close")
	}
	if err := <-backendDone; err != nil {
		t.Fatalf("backend error: %v", err)
	}
	<-proxyDone
}

func TestProxyStreamPipeAndCancel(t *testing.T) {
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ProxyStream(ctx, a2, b1)
	}()

	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 5)
		if _, err := io.ReadFull(b2, buf); err != nil {
			errCh <- err
			return
		}
		_, err := b2.Write(buf)
		errCh <- err
	}()

	if _, err := a1.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 5)
	if _, err := io.ReadFull(a1, reply); err != nil {
		t.Fatal(err)
	}
	if string(reply) != "hello" {
		t.Fatalf("got %q want hello", reply)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ProxyStream did not exit on context cancel")
	}
	_ = a1.Close()
	_ = b2.Close()
}

type mockCloser struct {
	closed atomic.Int32
	id     int
}

func (m *mockCloser) Close() error {
	m.closed.Add(1)
	return nil
}

func TestSessionTableConcurrencyAndReap(t *testing.T) {
	tbl := NewSessionTable[string, *mockCloser]()

	var createCalls atomic.Int32
	var wg sync.WaitGroup
	results := make([]*mockCloser, 16)
	var createdCount atomic.Int32

	gate := make(chan struct{})
	for i := range 16 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-gate
			val, created, err := tbl.GetOrCreate("k1", func() (*mockCloser, error) {
				id := int(createCalls.Add(1))
				time.Sleep(5 * time.Millisecond)
				return &mockCloser{id: id}, nil
			})
			if err != nil {
				t.Errorf("GetOrCreate error: %v", err)
				return
			}
			results[idx] = val
			if created {
				createdCount.Add(1)
			}
		}(i)
	}
	close(gate)
	wg.Wait()

	if createdCount.Load() != 1 {
		t.Fatalf("expected exactly 1 creator win, got %d", createdCount.Load())
	}
	winner := results[0]
	for i, r := range results {
		if r != winner {
			t.Fatalf("result[%d]=%p != winner=%p", i, r, winner)
		}
	}
	if winner.closed.Load() != 0 {
		t.Fatalf("winner should not be closed, closed=%d", winner.closed.Load())
	}
	if tbl.Len() != 1 {
		t.Fatalf("Len()=%d want 1", tbl.Len())
	}

	// Failing create should return error and not populate table.
	wantErr := errors.New("boom")
	_, _, err := tbl.GetOrCreate("k-fail", func() (*mockCloser, error) {
		return nil, wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("got err=%v want %v", err, wantErr)
	}
	if tbl.Len() != 1 {
		t.Fatalf("Len()=%d want 1", tbl.Len())
	}

	// Idle reaping test.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var reaperWG sync.WaitGroup
	expiredCh := make(chan string, 2)
	tbl.StartReaper(ctx, &reaperWG, 80*time.Millisecond, func(k string, v *mockCloser) {
		expiredCh <- k
	})

	select {
	case k := <-expiredCh:
		if k != "k1" {
			t.Fatalf("expired key=%q want k1", k)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for idle session reap")
	}
	if winner.closed.Load() != 1 {
		t.Fatalf("winner closed=%d want 1", winner.closed.Load())
	}
	if tbl.Len() != 0 {
		t.Fatalf("Len()=%d want 0 after reap", tbl.Len())
	}

	// CloseAll test.
	s2, _, err := tbl.GetOrCreate("k2", func() (*mockCloser, error) {
		return &mockCloser{id: 99}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	tbl.CloseAll()
	if s2.closed.Load() != 1 || tbl.Len() != 0 {
		t.Fatalf("CloseAll did not clean up: closed=%d len=%d", s2.closed.Load(), tbl.Len())
	}
	if _, _, err := tbl.GetOrCreate("k3", func() (*mockCloser, error) {
		return &mockCloser{}, nil
	}); !errors.Is(err, ErrTableClosed) {
		t.Fatalf("expected ErrTableClosed, got %v", err)
	}

	cancel()
	reaperWG.Wait()
}
