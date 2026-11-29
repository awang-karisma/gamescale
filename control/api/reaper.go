package api

import (
	"context"
	"log"
	"time"

	"gamescale/control/store"
	"gamescale/control/tsapi"
)

type Reaper struct {
	store    *store.Store
	tsClient *tsapi.Client
	keyTTL   time.Duration
	claimTTL time.Duration
	stopCh   chan struct{}
}

func NewReaper(st *store.Store, tsClient *tsapi.Client, keyTTL, claimTTL time.Duration) *Reaper {
	if keyTTL == 0 {
		keyTTL = 15 * time.Minute
	}
	if claimTTL == 0 {
		claimTTL = 7 * 24 * time.Hour
	}
	return &Reaper{
		store:    st,
		tsClient: tsClient,
		keyTTL:   keyTTL,
		claimTTL: claimTTL,
		stopCh:   make(chan struct{}),
	}
}

func (r *Reaper) ReapOnce(ctx context.Context) error {
	expiredDeviceIDs, err := r.store.ExpireStaleEnrollments(r.keyTTL, r.claimTTL)
	if err != nil {
		return err
	}

	for _, devID := range expiredDeviceIDs {
		if r.tsClient.Configured() {
			_ = r.tsClient.DeleteDevice(ctx, devID)
		}
	}
	return nil
}

func (r *Reaper) Start(ctx context.Context, interval time.Duration) {
	if interval == 0 {
		interval = 60 * time.Second
	}
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-r.stopCh:
				return
			case <-ticker.C:
				if err := r.ReapOnce(ctx); err != nil {
					log.Printf("reaper run error: %v", err)
				}
			}
		}
	}()
}

func (r *Reaper) Stop() {
	close(r.stopCh)
}
