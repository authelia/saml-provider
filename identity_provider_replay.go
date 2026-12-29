// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"container/heap"
	"context"
	"crypto/sha256"
	"sync"
	"time"

	"authelia.com/provider/saml/internal/timeutil"
)

// ReplayStore records values that may be used only once, such as the ID of a request, until they expire. It is used by
// samlidp.Provider to refuse a message that it has already acted on (SAMLSec §6.1.2, §7.1.1.4), and by samlsp.Provider
// to refuse an assertion that it has already accepted (SAMLProf §4.1.4.5). It defaults to a MemoryReplayStore, which is
// private to one process. A provider that runs as several instances must set a store they share, or a message can be
// used once at each of them. Those instances must also have the same MaxClockSkew, as a key is recorded for as long as
// the instance that records it accepts the message, and one with a larger MaxClockSkew may accept the message for
// longer than that.
//
// A store that forgets a key at its expires does so by a clock of its own, which must not be ahead of the Clock of the
// provider, or the message can be replayed. That is the case for a provider whose Clock is set to a time in the past and
// a store that keeps the time of the system. The default store goes by the Clock of the provider that uses it, so
// providers that are made with one storage share it and must have Clocks with the same time: it forgets a key once any of
// them is past its expires, and one whose Clock is behind would accept the message again.
//
// The store is not specific to a kind of message: each key names its kind, so one store also serves any other
// value with a one-time-use property, such as an artifact (SAMLBind §3.6.5).
type ReplayStore interface {
	// Consume records key until expires, and returns nil if it was not already recorded. It returns ErrReplayed,
	// which may be wrapped, if key is recorded and has not yet expired, and any other error if that could not be
	// determined, in which case the message is refused. The check and the record must be one atomic operation
	// with respect to every other call with the same key, in every instance that shares the store, such as a
	// Redis SET with NX and PXAT or an INSERT under a unique constraint.
	//
	// The key is at most 96 bytes of printable ASCII without spaces: the kind of the value, a colon, and a
	// hexadecimal SHA-256 digest of who issued it, to whom and its identifier. It holds nothing secret or
	// personal. A key whose expires has passed may be forgotten, and one that arrives already expired need
	// not be recorded, as the message it stands for is refused for its age.
	//
	// ASVS v5.0.0-6.8.3, v5.0.0-15.4.2: an assertion must be used only once while it is valid, which takes a check and
	// a record that are one atomic operation.
	Consume(ctx context.Context, key string, expires time.Time) error
}

// MemoryReplayStore is a ReplayStore that keeps its keys in the memory of the process, which is safe for
// concurrent use. It holds at most its capacity of keys, each in a fixed amount of memory whatever its length, so
// its memory is bounded however many keys it is given. Once it is full of keys that have not expired, Consume
// returns ErrReplayStoreFull until one does: it never forgets a key early to make room, which would let that
// message be replayed.
//
// It is a samlidp.PrincipalReplayStore, which holds at most PrincipalLimit keys for one principal, and a
// samlidp.ServiceProviderReplayStore, which holds at most ServiceProviderLimit for one service provider, so that
// neither a single user nor a single service provider can fill it.
//
// The store only counts by the principal it is given, which samlidp.Provider takes from the Session. The application is
// responsible for a Session that identifies the user by a value that is the same each time they log in, for which there
// is Session.PrincipalKey. Without one the store can't limit the user: every login has a PrincipalLimit of its own, or
// none.
//
// It is not shared between processes, and is emptied by a restart, so it only detects a replay at the instance
// that saw the message first, while that instance runs.
//
// DEFAULT MISS ASVS v5.0.0-6.8.3: an assertion must be used only once while it is valid. The store that is used when
// none is set forgets what it recorded at a restart, and does not share it with other instances. Set a ReplayStore that
// is persistent and shared.
type MemoryReplayStore struct {
	// Clock gives the time that keys expire at. If it is nil, it is that of the system. It must be set before the store
	// is used, to the Clock of the providers that use the store if they have one: if the clock of the store is ahead of
	// theirs, it forgets the key of a message that they still accept, which can then be replayed.
	Clock Clock

	// PrincipalLimit is the most keys that have not expired that ConsumeForPrincipal records for one principal, which
	// must be well below the capacity to be of use. Zero is DefaultMemoryReplayStorePrincipalLimit, and a negative
	// number is no limit. It must be set before the store is used.
	//
	// ASVS v5.0.0-15.2.2: use of a limited resource must be bounded for each user. It is unless this is negative.
	PrincipalLimit int

	// ServiceProviderLimit is the most keys that have not expired that ConsumeForServiceProvider records for one
	// service provider. Zero is a quarter of the capacity, and a negative number is no limit. It must be set before the
	// store is used.
	//
	// ASVS v5.0.0-15.2.2: use of a limited resource must be bounded for each consumer. It is unless this is negative.
	ServiceProviderLimit int

	mu       sync.Mutex
	capacity int
	expiries map[memoryReplayKey]time.Time
	queue    memoryReplayQueue

	// shares is the number of keys held for each principal and service provider that has any.
	shares map[memoryReplayKey]int
}

// memoryReplayShare is who a key is recorded for, and the most keys that may be recorded for them. The zero value is a
// key that is recorded for nobody, which only the capacity limits.
type memoryReplayShare struct {
	owner memoryReplayKey
	limit int

	// full is the error once limit is reached.
	full error
}

// memoryReplayKey is the digest of a key, which bounds the memory that a key of any length takes.
type memoryReplayKey [sha256.Size]byte

// memoryReplayEntry is a key in the queue of a MemoryReplayStore.
type memoryReplayEntry struct {
	key     memoryReplayKey
	expires time.Time

	// owner is the digest of the principal or service provider that the key is recorded for, if limited is set.
	owner   memoryReplayKey
	limited bool
}

// NewMemoryReplayStore returns a MemoryReplayStore which holds at most capacity keys, or
// DefaultMemoryReplayStoreCapacity if capacity is not positive.
func NewMemoryReplayStore(capacity int) *MemoryReplayStore {
	if capacity <= 0 {
		capacity = DefaultMemoryReplayStoreCapacity
	}

	return &MemoryReplayStore{
		capacity: capacity,
		expiries: map[memoryReplayKey]time.Time{},
		shares:   map[memoryReplayKey]int{},
	}
}

// Consume implements ReplayStore. The context is not used, as nothing here blocks. A key which has already
// expired is not recorded.
func (s *MemoryReplayStore) Consume(_ context.Context, key string, expires time.Time) error {
	return s.consume(memoryReplayShare{}, key, expires, timeutil.Now(s.Clock))
}

// ConsumeForPrincipal implements samlidp.PrincipalReplayStore. It is Consume, but returns ErrReplayPrincipalLimit once
// the store holds PrincipalLimit keys for principal, until one of them expires.
func (s *MemoryReplayStore) ConsumeForPrincipal(_ context.Context, principal, key string, expires time.Time) error {
	return s.consume(s.principalShare(principal), key, expires, timeutil.Now(s.Clock))
}

// ConsumeForServiceProvider implements samlidp.ServiceProviderReplayStore. It is Consume, but returns
// ErrReplayServiceProviderLimit once the store holds ServiceProviderLimit keys for serviceProvider, until one of them
// expires.
func (s *MemoryReplayStore) ConsumeForServiceProvider(_ context.Context, serviceProvider, key string, expires time.Time) error {
	return s.consume(s.serviceProviderShare(serviceProvider), key, expires, timeutil.Now(s.Clock))
}

// WithClock returns a ReplayStore that records what it consumes in s, within the same limits, and takes the time from
// clock instead of from the Clock of s. It is how a provider that makes its own MemoryReplayStore uses it with the
// Clock of its configuration. It implements samlidp.PrincipalReplayStore and samlidp.ServiceProviderReplayStore as s
// does.
//
// Every clock that s is used with must have the same time. They share the keys, and s forgets a key once any of them is
// past its expires, so a provider whose clock is behind would accept a message again that it had recorded.
func (s *MemoryReplayStore) WithClock(clock Clock) ReplayStore {
	return clockedMemoryReplayStore{store: s, clock: clock}
}

// clockedMemoryReplayStore is a MemoryReplayStore with another clock, as WithClock describes.
type clockedMemoryReplayStore struct {
	store *MemoryReplayStore
	clock Clock
}

// Consume implements ReplayStore.
func (s clockedMemoryReplayStore) Consume(_ context.Context, key string, expires time.Time) error {
	return s.store.consume(memoryReplayShare{}, key, expires, timeutil.Now(s.clock))
}

// ConsumeForPrincipal implements samlidp.PrincipalReplayStore.
func (s clockedMemoryReplayStore) ConsumeForPrincipal(_ context.Context, principal, key string, expires time.Time) error {
	return s.store.consume(s.store.principalShare(principal), key, expires, timeutil.Now(s.clock))
}

// ConsumeForServiceProvider implements samlidp.ServiceProviderReplayStore.
func (s clockedMemoryReplayStore) ConsumeForServiceProvider(_ context.Context, serviceProvider, key string, expires time.Time) error {
	return s.store.consume(s.store.serviceProviderShare(serviceProvider), key, expires, timeutil.Now(s.clock))
}

// principalShare returns the share of principal, whose limit is PrincipalLimit, or
// DefaultMemoryReplayStorePrincipalLimit if it is not set.
func (s *MemoryReplayStore) principalShare(principal string) memoryReplayShare {
	limit := s.PrincipalLimit
	if limit == 0 {
		limit = DefaultMemoryReplayStorePrincipalLimit
	}

	return memoryReplayShare{owner: sha256.Sum256([]byte(replayPrincipalPrefix + ":" + principal)), limit: limit, full: ErrReplayPrincipalLimit}
}

// serviceProviderShare returns the share of serviceProvider, whose limit is ServiceProviderLimit, or a quarter of the
// capacity if it is not set.
func (s *MemoryReplayStore) serviceProviderShare(serviceProvider string) memoryReplayShare {
	limit := s.ServiceProviderLimit
	if limit == 0 {
		limit = max(s.capacity/4, 1)
	}

	return memoryReplayShare{owner: sha256.Sum256([]byte(replayServiceProviderPrefix + ":" + serviceProvider)), limit: limit, full: ErrReplayServiceProviderLimit}
}

// consume is Consume at now, for a key that is recorded for whoever has share.
func (s *MemoryReplayStore) consume(share memoryReplayShare, key string, expires, now time.Time) error {
	added := memoryReplayEntry{key: sha256.Sum256([]byte(key)), expires: expires, owner: share.owner, limited: share.limit > 0}

	// ASVS v5.0.0-15.4.1, v5.0.0-15.4.2: shared objects must be accessed safely, and a check of a state and what
	// depends on it must be one atomic operation. The lock is held from the lookup of the key until it is recorded.
	s.mu.Lock()
	defer s.mu.Unlock()

	// Keys leave in the order they expire, so this takes time in proportion to the keys that are removed, and
	// each key is removed once.
	for len(s.queue) > 0 && !s.queue[0].expires.After(now) {
		entry := heap.Pop(&s.queue).(memoryReplayEntry)
		delete(s.expiries, entry.key)
		s.release(entry)
	}

	// ASVS v5.0.0-6.8.3: an assertion must be used only once while it is valid, so a key that is still recorded is
	// refused.
	if _, ok := s.expiries[added.key]; ok {
		return ErrReplayed
	}

	if !expires.After(now) {
		return nil
	}

	if added.limited && s.shares[added.owner] >= share.limit {
		return share.full
	}

	// ASVS v5.0.0-15.2.2, v5.0.0-16.5.3: memory must be bounded, and a failure must not open the control. A full store
	// refuses the message, rather than forget a key early.
	if len(s.expiries) >= s.capacity {
		return ErrReplayStoreFull
	}

	if added.limited {
		s.shares[added.owner]++
	}

	s.expiries[added.key] = expires
	heap.Push(&s.queue, added)

	return nil
}

// release takes entry, which has left the store, off the number of keys of whoever it was recorded for.
func (s *MemoryReplayStore) release(entry memoryReplayEntry) {
	if !entry.limited {
		return
	}

	if s.shares[entry.owner]--; s.shares[entry.owner] == 0 {
		delete(s.shares, entry.owner)
	}
}

// Capacity returns the most keys that the store holds, which NewMemoryReplayStore was given.
func (s *MemoryReplayStore) Capacity() int {
	return s.capacity
}

// Len returns the number of keys that the store holds, which may include keys that have expired since the last
// call of Consume.
func (s *MemoryReplayStore) Len() int {
	// ASVS v5.0.0-15.4.1: shared objects must be accessed safely by several goroutines, which takes the lock to read as
	// well.
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.expiries)
}

// memoryReplayQueue is a [heap.Interface] of the keys of a MemoryReplayStore, with the first to expire at the
// front.
type memoryReplayQueue []memoryReplayEntry

// Len implements [heap.Interface].
func (q memoryReplayQueue) Len() int { return len(q) }

// Less implements [heap.Interface].
func (q memoryReplayQueue) Less(i, j int) bool { return q[i].expires.Before(q[j].expires) }

// Swap implements [heap.Interface].
func (q memoryReplayQueue) Swap(i, j int) { q[i], q[j] = q[j], q[i] }

// Push implements [heap.Interface].
func (q *memoryReplayQueue) Push(x any) { *q = append(*q, x.(memoryReplayEntry)) }

// Pop implements [heap.Interface].
func (q *memoryReplayQueue) Pop() any {
	old := *q
	last := len(old) - 1
	entry := old[last]
	*q = old[:last]

	return entry
}
