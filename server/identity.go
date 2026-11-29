package server

import (
	"context"
	"sync"
	"time"

	"gamescale/server/controlapi"
	"golang.org/x/sync/singleflight"
)

type cachedResult struct {
	result  *controlapi.DeviceLookup
	err     error
	expires time.Time
}

type IdentityResolver struct {
	client *controlapi.ServerClient
	cache  sync.Map // stableID string -> cachedResult
	group  singleflight.Group
	ttl    time.Duration
}

func NewIdentityResolver(client *controlapi.ServerClient, ttl time.Duration) *IdentityResolver {
	if ttl == 0 {
		ttl = 30 * time.Second
	}
	return &IdentityResolver{
		client: client,
		ttl:    ttl,
	}
}

func (r *IdentityResolver) Resolve(ctx context.Context, stableID string) (*controlapi.DeviceLookup, error) {
	now := time.Now()
	if raw, ok := r.cache.Load(stableID); ok {
		entry := raw.(cachedResult)
		if now.Before(entry.expires) {
			return entry.result, entry.err
		}
	}

	val, err, _ := r.group.Do(stableID, func() (any, error) {
		if raw, ok := r.cache.Load(stableID); ok {
			entry := raw.(cachedResult)
			if time.Now().Before(entry.expires) {
				return entry.result, entry.err
			}
		}

		res, lookupErr := r.client.LookupDevice(ctx, stableID)
		if lookupErr != nil {
			return nil, lookupErr
		}

		r.cache.Store(stableID, cachedResult{
			result:  res,
			err:     nil,
			expires: time.Now().Add(r.ttl),
		})
		return res, nil
	})

	if err != nil {
		return nil, err
	}
	return val.(*controlapi.DeviceLookup), nil
}
