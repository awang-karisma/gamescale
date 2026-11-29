package fwd

import (
	"context"
	"io"
	"net"
	"sync"
)

type closeWriter interface {
	CloseWrite() error
}

// ProxyStream copies bytes bidirectionally between a and b, propagating EOF
// via CloseWrite when supported and closing both connections once both sides
// finish or ctx is cancelled.
func ProxyStream(ctx context.Context, a, b net.Conn) {
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = a.Close()
			_ = b.Close()
		})
	}

	stopWatch := context.AfterFunc(ctx, closeBoth)
	defer stopWatch()
	defer closeBoth()

	var wg sync.WaitGroup
	wg.Add(2)

	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		if _, err := io.Copy(dst, src); err == nil {
			if cw, ok := dst.(closeWriter); ok {
				_ = cw.CloseWrite()
				return
			}
			// Connection lacks half-close (e.g. net.Pipe): avoid hanging if the
			// peer waits for EOF before returning.
			return
		}
		closeBoth()
	}

	go copyHalf(b, a)
	go copyHalf(a, b)
	wg.Wait()
}
