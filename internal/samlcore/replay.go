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
	"net/http"
	"sync/atomic"
	"time"
	"unsafe"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/timeutil"
)

// ReplayKey returns the key of a ReplayStore for a value of the kind, which parts identify. The parts are
// digested with their lengths, so that no two lists of parts share a key, and the key has a fixed size whatever
// the size of the parts, which come from the message.
//
// ASVS v5.0.0-6.8.3: an assertion may only be used once. The key that this is remembered by is a digest that no other
// list of parts gives.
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
//
// ASVS v5.0.0-16.5.3: a control that can't be applied must not fail open, so without a store every message is refused.
type NoReplayStore struct{}

// Consume implements ReplayStore.
func (NoReplayStore) Consume(context.Context, string, time.Time) error {
	return errors.New("the storage has no ReplayStore")
}

// DefaultReplayStore is the MemoryReplayStore of a provider that has no ReplayStore, which the provider uses with its
// own Clock. A store whose clock is ahead of that of the provider would forget the ID of a message that the provider
// still accepts.
//
// DEFAULT MISS ASVS v5.0.0-6.8.3: an assertion may only be used once. This ensures that within one process, but forgets
// it at a restart and does not share it with other instances. Set a ReplayStore that is persistent and shared.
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

// LoadDefaultStore returns the store at p, the field of a provider that holds the store it makes when none is set,
// and makes it with newStore if there is none. The field is written once and never again, so that a caller may copy
// the provider after this returned, as withCurrentIDPMetadata does, while others call it. A compare-and-swap would not
// do: one that fails is still a write that races with the copy.
//
// ASVS v5.0.0-15.4.1, v5.0.0-15.4.2: what several goroutines share has to be accessed safely, and a check be atomic
// with what depends on it. The pointer is atomic, and is checked again under the lock before a store is made.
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
//
// ASVS v5.0.0-6.8.3: a message may only be used once within its validity period, so its key is kept until it has
// expired, clock skew included.
//
// ASVS v5.0.0-16.5.3: an error must not make a check fail open, so a message is refused if the store can't say whether
// it was used.
func ConsumeMessage(ctx context.Context, store saml.ReplayStore, clock saml.Clock, skew timeutil.Skew, kind, recipient, issuer, id string, expires time.Time) error {
	expires = expires.Add(2 * time.Duration(skew))

	err := store.Consume(ctx, ReplayKey(kind, recipient, issuer, id), expires)

	switch {
	case err == nil && !timeutil.Now(clock).Before(expires):
		return saml.ErrRequestNotCurrent.WithDebugf("%s %s of %s expired before it was checked for a replay", kind, id, issuer)
	case err == nil:
		return nil
	case errors.Is(err, saml.ErrReplayed):
		return saml.ErrReplayed.WithDebugf("%s %s of %s is a replay", kind, id, issuer).WithWrap(err)
	default:
		return saml.ErrServerError.WithDebugf("cannot check whether %s %s of %s is a replay: %s", kind, id, issuer, err).WithWrap(err)
	}
}

// RequestContext returns the context of r, or the background context if there is no request.
func RequestContext(r *http.Request) context.Context {
	if r == nil {
		return context.Background()
	}

	return r.Context()
}
