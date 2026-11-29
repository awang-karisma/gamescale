package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"gamescale/server/controlapi"
)

func TestIdentityResolver(t *testing.T) {
	var requestCount atomic.Int32
	var notFound atomic.Bool

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		if notFound.Load() {
			http.Error(w, `{"error":"not_found"}`, http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(controlapi.DeviceLookup{
			Allowed:     true,
			UserID:      "u123",
			Email:       "alice@example.com",
			DisplayName: "Alice",
		})
	}))
	defer ts.Close()

	client := controlapi.New(ts.URL, "token")
	resolver := NewIdentityResolver(client, 100*time.Millisecond)

	ctx := context.Background()

	// 1. Initial lookup -> hit server
	lookup, err := resolver.Resolve(ctx, "stable-1")
	if err != nil || !lookup.Allowed || lookup.Email != "alice@example.com" {
		t.Fatalf("first lookup: %v, %+v", err, lookup)
	}
	if count := requestCount.Load(); count != 1 {
		t.Fatalf("request count=%d want 1", count)
	}

	// 2. Cache hit within TTL
	lookup2, err := resolver.Resolve(ctx, "stable-1")
	if err != nil || !lookup2.Allowed {
		t.Fatalf("cached lookup: %v, %+v", err, lookup2)
	}
	if count := requestCount.Load(); count != 1 {
		t.Fatalf("request count=%d want 1 (should be cached)", count)
	}

	// 3. Cache expiry
	time.Sleep(120 * time.Millisecond)
	lookup3, err := resolver.Resolve(ctx, "stable-1")
	if err != nil || !lookup3.Allowed {
		t.Fatalf("expired lookup: %v, %+v", err, lookup3)
	}
	if count := requestCount.Load(); count != 2 {
		t.Fatalf("request count=%d want 2 (after TTL expired)", count)
	}

	// 4. 404 Not Found returns Allowed: false
	notFound.Store(true)
	time.Sleep(120 * time.Millisecond)
	lookup4, err := resolver.Resolve(ctx, "stable-1")
	if err != nil {
		t.Fatalf("not found should not return error, got %v", err)
	}
	if lookup4.Allowed {
		t.Fatalf("expected allowed=false for 404, got %+v", lookup4)
	}
}

func TestIdentityResolverFailClosed(t *testing.T) {
	// Server returns 500 error
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"internal"}`, http.StatusInternalServerError)
	}))
	defer ts.Close()

	client := controlapi.New(ts.URL, "token")
	resolver := NewIdentityResolver(client, 100*time.Millisecond)

	_, err := resolver.Resolve(context.Background(), "stable-err")
	if err == nil {
		t.Fatal("expected error on 500 failure (fail closed), got nil")
	}
}
