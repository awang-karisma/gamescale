package server

import (
	"net"
	"sync/atomic"
	"testing"

	"gamescale/internal/fwd"
	"tailscale.com/tailcfg"
)

type dummyConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *dummyConn) Close() error {
	c.closed.Store(true)
	return nil
}

func TestTrackAndClosePeerTCPConns(t *testing.T) {
	s := &Server{}
	nodeID := tailcfg.NodeID(42)

	conn1 := &dummyConn{}
	conn2 := &dummyConn{}

	s.trackTCPConn(nodeID, conn1)
	s.trackTCPConn(nodeID, conn2)

	// Untrack conn2
	s.untrackTCPConn(nodeID, conn2)

	// Close peer conns
	s.closePeerTCPConns(nodeID)

	if !conn1.closed.Load() {
		t.Fatal("expected conn1 to be closed")
	}
	if conn2.closed.Load() {
		t.Fatal("expected conn2 not to be closed by closePeerTCPConns after untrack")
	}
}

func TestSessionTableCloseWhere(t *testing.T) {
	st := fwd.NewSessionTable[string, *dummyConn]()

	c1 := &dummyConn{}
	c2 := &dummyConn{}

	_, _, _ = st.GetOrCreate("peer-1", func() (*dummyConn, error) { return c1, nil })
	_, _, _ = st.GetOrCreate("peer-2", func() (*dummyConn, error) { return c2, nil })

	if st.Len() != 2 {
		t.Fatalf("table len=%d want 2", st.Len())
	}

	// Close sessions matching peer-1
	st.CloseWhere(func(k string, v *dummyConn) bool {
		return k == "peer-1"
	})

	if !c1.closed.Load() {
		t.Fatal("expected c1 to be closed")
	}
	if c2.closed.Load() {
		t.Fatal("expected c2 not to be closed")
	}
	if st.Len() != 1 {
		t.Fatalf("table len=%d want 1", st.Len())
	}
}
