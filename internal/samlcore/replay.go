// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/timeutil"
)

// ReplayKey returns the key of a ReplayStore for a value of the kind, which parts identify. The parts are
// digested with their lengths, so that no two lists of parts share a key, and the key has a fixed size whatever
// the size of the parts, which come from the message.
func ReplayKey(kind string, parts ...string) string {
	digest := sha256.New()

	var length [8]byte

	for _, part := range parts {
		binary.BigEndian.PutUint64(length[:], uint64(len(part)))
		digest.Write(length[:])
		digest.Write([]byte(part))
	}

	return kind + ":" + hex.EncodeToString(digest.Sum(nil))
}

// NoReplayStore is the ReplayStore of a provider whose Store has none.
type NoReplayStore struct{}

// Consume implements ReplayStore.
func (NoReplayStore) Consume(context.Context, string, time.Time) error {
	return errors.New("the storage has no ReplayStore")
}

// ConsumeAll implements ReplayStore.
func (NoReplayStore) ConsumeAll(context.Context, []saml.ReplayEntry) error {
	return errors.New("the storage has no ReplayStore")
}

// DefaultReplayStore is the MemoryReplayStore of a provider that has no ReplayStore, which the provider uses with its
// own Clock. A store whose clock is ahead of that of the provider would forget the ID of a message that the provider
// still accepts.
type DefaultReplayStore struct {
	Store *saml.MemoryReplayStore
}

// WithClock returns the store with the clock of the provider.
func (s DefaultReplayStore) WithClock(clock saml.Clock) saml.ReplayStore {
	return s.Store.WithClock(clock)
}

// Consume implements ReplayStore, with the clock of the store, for a caller that isn't a provider.
func (s DefaultReplayStore) Consume(ctx context.Context, key string, expires time.Time) error {
	return s.Store.Consume(ctx, key, expires)
}

// ConsumeAll implements ReplayStore, as Consume does.
func (s DefaultReplayStore) ConsumeAll(ctx context.Context, entries []saml.ReplayEntry) error {
	return s.Store.ConsumeAll(ctx, entries)
}

// ReplayConsumer is what ConsumeMessage needs of a ReplayStore, which one that records keys for somebody has too.
type ReplayConsumer interface {
	Consume(ctx context.Context, key string, expires time.Time) error
}

// ReplayMessage is a message that ConsumeMessages consumes the ID of.
type ReplayMessage struct {
	Issuer  string
	ID      string
	Expires time.Time
}

// ReplayStoreWithClock returns store as a provider with the clock uses it: with that clock if it is the one that a Store
// makes when it has none, or a MemoryReplayStore without a Clock, and one that fails if it is nil.
func ReplayStoreWithClock(store saml.ReplayStore, clock saml.Clock) saml.ReplayStore {
	switch store := store.(type) {
	case nil:
		return NoReplayStore{}
	case DefaultReplayStore:
		return store.WithClock(clock)
	case *saml.MemoryReplayStore:
		if store.Clock == nil {
			return store.WithClock(clock)
		}
	}

	return store
}

// LoadDefaultStore returns the store at p, the field of a provider that holds the store it makes when none is set,
// and makes it with newStore if there is none. The field is written once and never again, so that a caller may copy
// the provider after this returned, as withCurrentIDPMetadata does, while others call it. A compare-and-swap would not
// do: one that fails is still a write that races with the copy.
func LoadDefaultStore[T any](p *unsafe.Pointer, newStore func() *T) *T {
	if store := (*T)(atomic.LoadPointer(p)); store != nil {
		return store
	}

	defaultStoreMu.Lock()
	defer defaultStoreMu.Unlock()

	if store := (*T)(atomic.LoadPointer(p)); store != nil {
		return store
	}

	store := newStore()
	atomic.StorePointer(p, unsafe.Pointer(store))

	return store
}

// NewDefaultMemoryReplayStore is the MemoryReplayStore that a provider makes when it has no ReplayStore.
func NewDefaultMemoryReplayStore() *saml.MemoryReplayStore {
	return saml.NewMemoryReplayStore(saml.DefaultMemoryReplayStoreCapacity)
}

// ConsumeMessage consumes the ID of a message of the kind, which issuer sent to the provider with the entity ID
// recipient, in store. It is samlidp.Provider.checkReplay, which describes it, for a provider of either role.
//
// The message was found to be valid at an earlier time than the store looks for its key, and the store may have
// forgotten the key in between. So the clock is read again once the store has answered, and a message whose key has
// expired by then is refused with ErrRequestNotCurrent, as it isn't known whether it was used before.
func ConsumeMessage(ctx context.Context, store ReplayConsumer, clock saml.Clock, skew timeutil.Skew, kind, recipient, issuer, id string, expires time.Time) error {
	expires = expires.Add(2 * time.Duration(skew))

	return consumed(store.Consume(ctx, ReplayKey(kind, recipient, issuer, id), expires), clock, expires, fmt.Sprintf("%s %s of %s", kind, id, issuer))
}

// ConsumeMessages is ConsumeMessage for all of the messages, which were received together. If any of them is refused, none
// of the IDs is recorded. That two of them have the same ID is a replay too.
func ConsumeMessages(ctx context.Context, store saml.ReplayStore, clock saml.Clock, skew timeutil.Skew, kind, recipient string, messages []ReplayMessage) error {
	switch len(messages) {
	case 0:
		return nil
	case 1:
		return ConsumeMessage(ctx, store, clock, skew, kind, recipient, messages[0].Issuer, messages[0].ID, messages[0].Expires)
	}

	entries := make([]saml.ReplayEntry, 0, len(messages))
	names := make([]string, 0, len(messages))

	for _, message := range messages {
		entries = append(entries, saml.ReplayEntry{
			Key:     ReplayKey(kind, recipient, message.Issuer, message.ID),
			Expires: message.Expires.Add(2 * time.Duration(skew)),
		})
		names = append(names, fmt.Sprintf("%s %s of %s", kind, message.ID, message.Issuer))
	}

	subject := "one of " + strings.Join(names, ", ")
	oldest := slices.MinFunc(entries, func(a, b saml.ReplayEntry) int { return a.Expires.Compare(b.Expires) }).Expires

	slices.SortFunc(entries, func(a, b saml.ReplayEntry) int { return strings.Compare(a.Key, b.Key) })

	if len(slices.CompactFunc(slices.Clone(entries), func(a, b saml.ReplayEntry) bool { return a.Key == b.Key })) != len(entries) {
		return consumed(saml.ErrReplayed, clock, oldest, subject)
	}

	return consumed(store.ConsumeAll(ctx, entries), clock, oldest, subject)
}

// consumed returns the error for subject once the store has answered with err, with expires the first time that one of the
// keys expires at.
func consumed(err error, clock saml.Clock, expires time.Time, subject string) error {
	switch {
	case err == nil && !timeutil.Now(clock).Before(expires):
		return saml.ErrRequestNotCurrent.WithDebugf("%s expired before it was checked for a replay", subject)
	case err == nil:
		return nil
	case errors.Is(err, saml.ErrReplayed):
		return saml.ErrReplayed.WithDebugf("%s is a replay", subject).WithWrap(err)
	default:
		return saml.ErrServerError.WithDebugf("cannot check whether %s is a replay: %s", subject, err).WithWrap(err)
	}
}

// RequestContext returns the context of r, or the background context if there is no request.
func RequestContext(r *http.Request) context.Context {
	if r == nil {
		return context.Background()
	}

	return r.Context()
}
