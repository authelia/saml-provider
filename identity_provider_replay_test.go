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

func TestMemoryReplayStoreConsumeAll(t *testing.T) {
	expires := func() time.Time { return testNow().Add(time.Minute) }

	testCases := []struct {
		name     string
		have     []string
		expired  []string
		expected error
		length   int
	}{
		{name: "New", have: []string{"kind:a", "kind:b"}, length: 3},
		{name: "LastIsRecorded", have: []string{"kind:a", "kind:used"}, expected: ErrReplayed, length: 1},
		{name: "FirstIsRecorded", have: []string{"kind:used", "kind:z"}, expected: ErrReplayed, length: 1},
		{name: "Full", have: []string{"kind:a", "kind:b", "kind:c", "kind:d"}, expected: ErrReplayStoreFull, length: 1},
		{name: "ExactlyFull", have: []string{"kind:a", "kind:b", "kind:c"}, length: 4},
		{name: "ExpiredIsNotRecorded", have: []string{"kind:a", "kind:b", "kind:c"}, expired: []string{"kind:d"}, length: 4},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			replayTestClock(t)

			store := newTestReplayStore(4)
			require.NoError(t, store.Consume(t.Context(), "kind:used", expires()))

			var entries []ReplayEntry

			for _, key := range tc.have {
				entries = append(entries, ReplayEntry{Key: key, Expires: expires()})
			}

			for _, key := range tc.expired {
				entries = append(entries, ReplayEntry{Key: key, Expires: testNow()})
			}

			require.ErrorIs(t, store.ConsumeAll(t.Context(), entries), tc.expected)
			assert.Equal(t, tc.length, store.Len())

			if tc.expected == nil {
				assert.ErrorIs(t, store.ConsumeAll(t.Context(), entries), ErrReplayed)
			}
		})
	}
}

func TestMemoryReplayStoreConsumeAllIsAtomic(t *testing.T) {
	replayTestClock(t)

	store := newTestReplayStore(0)
	expires := testNow().Add(time.Minute)

	var (
		accepted atomic.Int64
		wg       sync.WaitGroup
	)

	for i := range 64 {
		wg.Go(func() {
			own := fmt.Sprintf("kind:own%d", i)
			if store.ConsumeAll(context.Background(), []ReplayEntry{{Key: own, Expires: expires}, {Key: "kind:shared", Expires: expires}}) == nil {
				accepted.Add(1)
			}
		})
	}

	wg.Wait()
	assert.EqualValues(t, 1, accepted.Load())
	assert.Equal(t, 2, store.Len())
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

	testCases := []struct {
		name     string
		have     int
		expected int
	}{
		{"Default", 0, DefaultMemoryReplayStorePrincipalLimit},
		{"Off", -1, 1000},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := newTestReplayStore(1000)
			store.PrincipalLimit = tc.have

			for i := range 1000 {
				err := store.ConsumeForPrincipal(context.Background(), "a", fmt.Sprintf("kind:%d", i), testNow().Add(time.Minute))
				if i < tc.expected {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, ErrReplayPrincipalLimit)
				}
			}
		})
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

	testCases := []struct {
		name                              string
		haveCapacity, haveLimit, expected int
	}{
		{"Default", 100, 0, 25},
		{"DefaultOfASmall", 2, 0, 1},
		{"Set", 100, 40, 40},
		{"Off", 100, -1, 100},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := newTestReplayStore(tc.haveCapacity)
			store.ServiceProviderLimit = tc.haveLimit

			accepted := 0

			for i := range 200 {
				if store.ConsumeForServiceProvider(context.Background(), "a", fmt.Sprintf("kind:%d", i), testNow().Add(time.Minute)) == nil {
					accepted++
				}
			}

			assert.Equal(t, accepted, tc.expected)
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
		wg.Go(func() {
			for i := range 100 {
				for _, key := range []string{fmt.Sprintf("kind:shared-%d", i), fmt.Sprintf("kind:own-%d-%d", worker, i)} {
					switch err := store.Consume(context.Background(), key, expires); {
					case err == nil:
						accepted.Add(1)
					case errors.Is(err, ErrReplayed):
						replayed.Add(1)
					default:
						assert.NoError(t, err, "unexpected error")
					}
				}
			}
		})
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
