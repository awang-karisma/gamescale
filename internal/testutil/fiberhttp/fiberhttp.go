package fiberhttp

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
)

// Serve starts a Fiber app on a loopback listener and returns its base URL.
func Serve(t testing.TB, build func(baseURL string) *fiber.App) string {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	baseURL := "http://" + listener.Addr().String()
	app := build(baseURL)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- app.Listener(listener, fiber.ListenConfig{
			GracefulContext:       ctx,
			ShutdownTimeout:       5 * time.Second,
			DisableStartupMessage: true,
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve Fiber app: %v", err)
		}
	})
	return baseURL
}
