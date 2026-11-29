package fwd

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// ErrTableClosed is returned by SessionTable.GetOrCreate after CloseAll.
var ErrTableClosed = errors.New("session table closed")

type sessionEntry[V io.Closer] struct {
	val      V
	lastSeen atomic.Int64
}

func (e *sessionEntry[V]) Touch() {
	e.lastSeen.Store(time.Now().UnixNano())
}

// SessionTable tracks active keyed sessions and reaps idle entries.
type SessionTable[K comparable, V io.Closer] struct {
	mu      sync.Mutex
	closed  bool
	entries map[K]*sessionEntry[V]
}

// NewSessionTable creates an empty SessionTable.
func NewSessionTable[K comparable, V io.Closer]() *SessionTable[K, V] {
	return &SessionTable[K, V]{
		entries: make(map[K]*sessionEntry[V]),
	}
}

// Get returns the active value for key and refreshes its last-seen timestamp.
func (t *SessionTable[K, V]) Get(key K) (V, bool) {
	t.mu.Lock()
	entry, ok := t.entries[key]
	if ok {
		entry.Touch()
	}
	t.mu.Unlock()
	if !ok {
		var zero V
		return zero, false
	}
	return entry.val, true
}

// GetOrCreate returns an existing entry or creates one using double-checked
// locking. If creation races with another caller or CloseAll, the losing
// value is closed immediately so sockets never leak.
func (t *SessionTable[K, V]) GetOrCreate(key K, create func() (V, error)) (V, bool, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		var zero V
		return zero, false, ErrTableClosed
	}
	if entry, ok := t.entries[key]; ok {
		entry.Touch()
		val := entry.val
		t.mu.Unlock()
		return val, false, nil
	}
	t.mu.Unlock()

	createdVal, err := create()
	if err != nil {
		var zero V
		return zero, false, err
	}

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		_ = createdVal.Close()
		var zero V
		return zero, false, ErrTableClosed
	}
	if existing, ok := t.entries[key]; ok {
		existing.Touch()
		val := existing.val
		t.mu.Unlock()
		_ = createdVal.Close()
		return val, false, nil
	}
	entry := &sessionEntry[V]{val: createdVal}
	entry.Touch()
	t.entries[key] = entry
	t.mu.Unlock()
	return createdVal, true, nil
}

// Touch updates the last-seen timestamp of key if it exists.
func (t *SessionTable[K, V]) Touch(key K) {
	t.mu.Lock()
	if entry, ok := t.entries[key]; ok {
		entry.Touch()
	}
	t.mu.Unlock()
}

// Len returns the current number of entries in the table.
func (t *SessionTable[K, V]) Len() int {
	t.mu.Lock()
	n := len(t.entries)
	t.mu.Unlock()
	return n
}

// StartReaper spawns a background goroutine that periodically deletes and
// closes entries idle longer than timeout until ctx is cancelled.
func (t *SessionTable[K, V]) StartReaper(ctx context.Context, wg *sync.WaitGroup, timeout time.Duration, onExpire func(K, V)) {
	if timeout <= 0 {
		return
	}
	interval := max(time.Second, min(timeout/4, 15*time.Second))
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				t.reapOnce(now.Add(-timeout).UnixNano(), onExpire)
			}
		}
	}()
}

func (t *SessionTable[K, V]) reapOnce(cutoffNano int64, onExpire func(K, V)) {
	type expiredItem struct {
		key K
		val V
	}
	var expired []expiredItem

	t.mu.Lock()
	for k, entry := range t.entries {
		if entry.lastSeen.Load() <= cutoffNano {
			expired = append(expired, expiredItem{key: k, val: entry.val})
			delete(t.entries, k)
		}
	}
	t.mu.Unlock()

	for _, item := range expired {
		_ = item.val.Close()
		if onExpire != nil {
			onExpire(item.key, item.val)
		}
	}
}
// CloseWhere iterates entries under write lock, removes and closes matching ones.
func (t *SessionTable[K, V]) CloseWhere(pred func(K, V) bool) {
	t.mu.Lock()
	var toClose []V
	for k, entry := range t.entries {
		if pred(k, entry.val) {
			toClose = append(toClose, entry.val)
			delete(t.entries, k)
		}
	}
	t.mu.Unlock()

	for _, val := range toClose {
		_ = val.Close()
	}
}


// CloseAll closes and removes all entries from the table and marks it closed.
func (t *SessionTable[K, V]) CloseAll() {
	t.mu.Lock()
	t.closed = true
	vals := make([]V, 0, len(t.entries))
	for _, entry := range t.entries {
		vals = append(vals, entry.val)
	}
	clear(t.entries)
	t.mu.Unlock()

	for _, val := range vals {
		_ = val.Close()
	}
}
