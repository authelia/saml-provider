// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMemoryReplayStoreRefusesSecondUse(t *testing.T) {
	replayTestClock(t)

	store := newTestReplayStore(8)
	expires := testNow().Add(time.Minute)

	require.NoError(t, store.Consume(context.Background(), "kind:a", expires))
	assert.True(t, errors.Is(store.Consume(context.Background(), "kind:a", expires), ErrReplayed))
	assert.True(t, errors.Is(store.Consume(context.Background(), "kind:a", expires.Add(time.Hour)), ErrReplayed))
	require.NoError(t, store.Consume(context.Background(), "kind:b", expires))
	require.NoError(t, store.Consume(context.Background(), "other:a", expires))
	assert.Equal(t, store.Len(), 3)
}

func TestMemoryReplayStoreForgetsExpiredKeys(t *testing.T) {
	advance := replayTestClock(t)

	store := newTestReplayStore(8)

	require.NoError(t, store.Consume(context.Background(), "kind:short", testNow().Add(time.Minute)))
	require.NoError(t, store.Consume(context.Background(), "kind:long", testNow().Add(time.Hour)))

	advance(time.Minute - time.Nanosecond)
	assert.True(t, errors.Is(store.Consume(context.Background(), "kind:short", testNow().Add(time.Minute)), ErrReplayed))

	advance(time.Nanosecond)
	require.NoError(t, store.Consume(context.Background(), "kind:short", testNow().Add(time.Minute)))
	assert.True(t, errors.Is(store.Consume(context.Background(), "kind:long", testNow().Add(time.Hour)), ErrReplayed))
	assert.Equal(t, store.Len(), 2)

	advance(2 * time.Hour)
	require.NoError(t, store.Consume(context.Background(), "kind:other", testNow().Add(time.Minute)))
	assert.Equal(t, store.Len(), 1)
}

func TestMemoryReplayStoreDoesNotRecordExpiredKey(t *testing.T) {
	replayTestClock(t)

	store := newTestReplayStore(8)

	require.NoError(t, store.Consume(context.Background(), "kind:a", testNow()))
	require.NoError(t, store.Consume(context.Background(), "kind:a", testNow().Add(-time.Minute)))
	assert.Equal(t, store.Len(), 0)
}

func TestMemoryReplayStoreIsBounded(t *testing.T) {
	advance := replayTestClock(t)

	store := newTestReplayStore(100)
	expires := testNow().Add(time.Minute)

	long := strings.Repeat("x", 64*1024)

	var full int

	for i := range 10000 {
		switch err := store.Consume(context.Background(), fmt.Sprintf("kind:%s%d", long, i), expires); {
		case errors.Is(err, ErrReplayStoreFull):
			full++
		default:
			require.NoError(t, err)
		}
	}

	assert.Equal(t, full, 9900)
	assert.Equal(t, store.Len(), 100)
	assert.True(t, len(store.queue) == 100 && cap(store.queue) < 1000)

	assert.True(t, errors.Is(store.Consume(context.Background(), "kind:"+long+"0", expires), ErrReplayed))
	assert.False(t, errors.Is(ErrReplayStoreFull, ErrReplayed))

	advance(time.Minute)
	require.NoError(t, store.Consume(context.Background(), "kind:new", testNow().Add(time.Minute)))
	assert.Equal(t, store.Len(), 1)
}

func TestMemoryReplayStorePrincipalLimit(t *testing.T) {
	advance := replayTestClock(t)
	ctx := context.Background()

	store := newTestReplayStore(8)
	store.PrincipalLimit = 2

	short, long := testNow().Add(time.Minute), testNow().Add(time.Hour)

	require.NoError(t, store.ConsumeForPrincipal(ctx, "a", "kind:1", short))
	require.NoError(t, store.ConsumeForPrincipal(ctx, "a", "kind:2", long))
	assert.ErrorIs(t, store.ConsumeForPrincipal(ctx, "a", "kind:3", long), ErrReplayPrincipalLimit)
	assert.ErrorIs(t, store.ConsumeForPrincipal(ctx, "a", "kind:1", long), ErrReplayed)
	assert.ErrorIs(t, store.ConsumeForPrincipal(ctx, "b", "kind:1", long), ErrReplayed)
	assert.ErrorIs(t, store.Consume(ctx, "kind:1", long), ErrReplayed)
	assert.Equal(t, store.Len(), 2)

	require.NoError(t, store.ConsumeForPrincipal(ctx, "b", "kind:3", short))
	require.NoError(t, store.Consume(ctx, "kind:4", short))

	advance(time.Minute)
	require.NoError(t, store.ConsumeForPrincipal(ctx, "a", "kind:5", long))
	assert.ErrorIs(t, store.ConsumeForPrincipal(ctx, "a", "kind:6", long), ErrReplayPrincipalLimit)
	assert.Len(t, store.shares, 1)

	advance(time.Hour)
	require.NoError(t, store.Consume(ctx, "kind:7", testNow().Add(time.Minute)))
	assert.Empty(t, store.shares)
}

func TestMemoryReplayStorePrincipalLimitDefaultAndOff(t *testing.T) {
	replayTestClock(t)

	for limit, accepted := range map[int]int{0: DefaultMemoryReplayStorePrincipalLimit, -1: 1000} {
		store := newTestReplayStore(1000)
		store.PrincipalLimit = limit

		for i := range 1000 {
			err := store.ConsumeForPrincipal(context.Background(), "a", fmt.Sprintf("kind:%d", i), testNow().Add(time.Minute))
			if i < accepted {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrReplayPrincipalLimit)
			}
		}
	}
}

func TestMemoryReplayStoreServiceProviderLimit(t *testing.T) {
	advance := replayTestClock(t)
	ctx := context.Background()

	store := newTestReplayStore(8)
	store.PrincipalLimit = 1

	short, long := testNow().Add(time.Minute), testNow().Add(time.Hour)

	require.NoError(t, store.ConsumeForServiceProvider(ctx, "a", "kind:1", short))
	require.NoError(t, store.ConsumeForServiceProvider(ctx, "a", "kind:2", long))
	assert.ErrorIs(t, store.ConsumeForServiceProvider(ctx, "a", "kind:3", long), ErrReplayServiceProviderLimit)
	assert.ErrorIs(t, store.ConsumeForServiceProvider(ctx, "a", "kind:1", long), ErrReplayed)
	assert.ErrorIs(t, store.ConsumeForServiceProvider(ctx, "b", "kind:1", long), ErrReplayed)

	require.NoError(t, store.ConsumeForServiceProvider(ctx, "b", "kind:3", short))
	require.NoError(t, store.ConsumeForPrincipal(ctx, "a", "kind:4", short), "a principal has a share of its own")
	assert.ErrorIs(t, store.ConsumeForPrincipal(ctx, "a", "kind:5", short), ErrReplayPrincipalLimit)

	advance(time.Minute)
	require.NoError(t, store.ConsumeForServiceProvider(ctx, "a", "kind:6", long))
	assert.ErrorIs(t, store.ConsumeForServiceProvider(ctx, "a", "kind:7", long), ErrReplayServiceProviderLimit)
	assert.Len(t, store.shares, 1)

	advance(time.Hour)
	require.NoError(t, store.Consume(ctx, "kind:8", testNow().Add(time.Minute)))
	assert.Empty(t, store.shares)
}

func TestMemoryReplayStoreServiceProviderLimitDefaultAndOff(t *testing.T) {
	replayTestClock(t)

	for name, tc := range map[string]struct{ capacity, limit, accepted int }{
		"default":            {100, 0, 25},
		"default of a small": {2, 0, 1},
		"set":                {100, 40, 40},
		"off":                {100, -1, 100},
	} {
		t.Run(name, func(t *testing.T) {
			store := newTestReplayStore(tc.capacity)
			store.ServiceProviderLimit = tc.limit

			accepted := 0

			for i := range 200 {
				if store.ConsumeForServiceProvider(context.Background(), "a", fmt.Sprintf("kind:%d", i), testNow().Add(time.Minute)) == nil {
					accepted++
				}
			}

			assert.Equal(t, accepted, tc.accepted)
		})
	}
}

func TestNewMemoryReplayStoreDefaultCapacity(t *testing.T) {
	assert.Equal(t, newTestReplayStore(0).capacity, DefaultMemoryReplayStoreCapacity)
	assert.Equal(t, newTestReplayStore(-1).capacity, DefaultMemoryReplayStoreCapacity)
	assert.Equal(t, newTestReplayStore(7).capacity, 7)
}

func TestMemoryReplayStoreConcurrentUse(t *testing.T) {
	replayTestClock(t)

	store := newTestReplayStore(0)
	expires := testNow().Add(time.Minute)

	const workers = 32

	var (
		wg       sync.WaitGroup
		accepted atomic.Int64
		replayed atomic.Int64
	)

	for worker := range workers {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for i := range 100 {
				for _, key := range []string{fmt.Sprintf("kind:shared-%d", i), fmt.Sprintf("kind:own-%d-%d", worker, i)} {
					switch err := store.Consume(context.Background(), key, expires); {
					case err == nil:
						accepted.Add(1)
					case errors.Is(err, ErrReplayed):
						replayed.Add(1)
					default:
						t.Errorf("unexpected error: %s", err)
					}
				}
			}
		}()
	}

	wg.Wait()

	assert.Equal(t, accepted.Load(), int64(100+workers*100))
	assert.Equal(t, replayed.Load(), int64((workers-1)*100))
	assert.Equal(t, store.Len(), 100+workers*100)
}

func replayTestClock(t *testing.T) func(time.Duration) {
	t.Helper()

	var offset atomic.Int64

	start := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)

	setTestClock(t, func() time.Time { return start.Add(time.Duration(offset.Load())) })

	return func(d time.Duration) { offset.Add(int64(d)) }
}
