// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"container/heap"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"authelia.com/provider/saml/internal/timeutil"
)

// ReplayStore records values that may be used only once, such as the ID of a request, until they expire. It is
// used by IdentityProvider to refuse a message that it has already acted on (SAMLSec §6.1.2, §7.1.1.4), and by
// ServiceProvider to refuse an assertion that it has already accepted (SAMLProf §4.1.4.5). It defaults to a
// MemoryReplayStore, which is private to one process. A provider that runs as several instances must set a store
// they share, or a message can be used once at each of them. Those instances must also have the same MaxClockSkew, as
// a key is recorded for as long as the instance that records it accepts the message, and one with a larger
// MaxClockSkew may accept the message for longer than that.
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
	Consume(ctx context.Context, key string, expires time.Time) error
}

// PrincipalReplayStore is an optional interface of a ReplayStore, for one that limits how many keys it holds for one
// principal. An AuthnRequest need not be signed, so a user who is logged in can make any number of them, each of which
// is recorded. A store with a fixed capacity that refuses every message once it is full, as MemoryReplayStore does,
// would otherwise let one user stop everyone from logging in.
//
// IdentityProvider calls ConsumeForPrincipal in place of Consume for an AuthnRequest that it answers for a session that
// identifies its principal. A store that has no such limit doesn't need it.
type PrincipalReplayStore interface {
	ReplayStore

	// ConsumeForPrincipal is Consume for a key that is recorded for principal. It returns ErrReplayPrincipalLimit,
	// which may be wrapped, if key was not recorded because the store holds as many keys as it allows for principal.
	// The key alone decides whether it is a replay: one that was recorded for another principal, or by Consume, is
	// ErrReplayed.
	//
	// The principal is never empty, and has the form of a key: it is a digest, which holds nothing personal.
	ConsumeForPrincipal(ctx context.Context, principal, key string, expires time.Time) error
}

// ServiceProviderReplayStore is an optional interface of a ReplayStore, for one that limits how many keys it holds for one
// service provider. Each request that a service provider signs is recorded, and it can sign any number of them. A store with
// a fixed capacity that refuses every message once it is full, as MemoryReplayStore does, would otherwise let one service
// provider, or whoever has its key, stop everyone from logging in at any other.
//
// IdentityProvider calls ConsumeForServiceProvider in place of Consume for every request that a service provider sends
// itself, which is all but an AuthnRequest, and for an artifact that it resolves. A store that has no such limit doesn't
// need it.
type ServiceProviderReplayStore interface {
	ReplayStore

	// ConsumeForServiceProvider is Consume for a key that is recorded for serviceProvider. It returns
	// ErrReplayServiceProviderLimit, which may be wrapped, if key was not recorded because the store holds as many keys as
	// it allows for serviceProvider. The key alone decides whether it is a replay, as for ConsumeForPrincipal.
	//
	// The serviceProvider is never empty, and has the form of a key: it is a digest of the entity ID.
	ConsumeForServiceProvider(ctx context.Context, serviceProvider, key string, expires time.Time) error
}

// replayKey returns the key of a ReplayStore for a value of the kind, which parts identify. The parts are
// digested with their lengths, so that no two lists of parts share a key, and the key has a fixed size whatever
// the size of the parts, which come from the message.
func replayKey(kind string, parts ...string) string {
	digest := sha256.New()

	var length [8]byte

	for _, part := range parts {
		binary.BigEndian.PutUint64(length[:], uint64(len(part)))
		digest.Write(length[:])
		digest.Write([]byte(part))
	}

	return kind + ":" + hex.EncodeToString(digest.Sum(nil))
}

// replayStore returns the ReplayStore of the identity provider, or one that fails if the Store has none, so that every
// message is refused rather than accepted without the check.
func (idp *IdentityProvider) replayStore(ctx context.Context) ReplayStore {
	switch store := idp.Store.GetReplayStore(ctx).(type) {
	case nil:
		return noReplayStore{}
	case defaultReplayStore:
		return store.withClock(idp.Config.GetClock(ctx))
	default:
		return store
	}
}

// noReplayStore is the ReplayStore of a provider whose Store has none.
type noReplayStore struct{}

// Consume implements ReplayStore.
func (noReplayStore) Consume(context.Context, string, time.Time) error {
	return errors.New("the storage has no ReplayStore")
}

// replayStore returns the ReplayStore of the service provider, or one that fails if the Store has none, so that every
// assertion is refused rather than accepted without the check.
func (sp *ServiceProvider) replayStore(ctx context.Context) ReplayStore {
	return sp.storeWithClock(ctx, sp.Store.GetReplayStore(ctx))
}

// storeWithClock returns store with the Clock of the service provider if it is the one that a ServiceProviderStore
// makes when it has none, and one that fails if it is nil.
func (sp *ServiceProvider) storeWithClock(ctx context.Context, store ReplayStore) ReplayStore {
	switch store := store.(type) {
	case nil:
		return noReplayStore{}
	case defaultReplayStore:
		return store.withClock(sp.Config.GetClock(ctx))
	default:
		return store
	}
}

// defaultReplayStore is the MemoryReplayStore of a provider that has no ReplayStore, which the provider uses with its
// own Clock. A store whose clock is ahead of that of the provider would forget the ID of a message that the provider
// still accepts.
type defaultReplayStore struct {
	store *MemoryReplayStore
}

// withClock returns the store with the clock of the provider.
func (s defaultReplayStore) withClock(clock Clock) ReplayStore {
	return s.store.WithClock(clock)
}

// Consume implements ReplayStore, with the clock of the store, for a caller that isn't a provider.
func (s defaultReplayStore) Consume(ctx context.Context, key string, expires time.Time) error {
	return s.store.Consume(ctx, key, expires)
}

// loadDefaultStore returns the store at p, the field of a provider that holds the store it makes when none is set,
// and makes it with newStore if there is none. The field is written once and never again, so that a caller may copy
// the provider after this returned, as withCurrentIDPMetadata does, while others call it. A compare-and-swap would not
// do: one that fails is still a write that races with the copy.
func loadDefaultStore[T any](p *unsafe.Pointer, newStore func() *T) *T {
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

// newDefaultMemoryReplayStore is the MemoryReplayStore that a provider makes when it has no ReplayStore.
func newDefaultMemoryReplayStore() *MemoryReplayStore {
	return NewMemoryReplayStore(DefaultMemoryReplayStoreCapacity)
}

// checkReplay consumes the ID of a message of the kind, which issuer sent to this identity provider, in the
// ReplayStore. The message states that it is valid until expires, which is its IssueInstant and its maximum age,
// or its NotOnOrAfter. It is accepted until MaxClockSkew after that (SAML2Int SDP-G01), and the ID stays in the
// store for MaxClockSkew longer still, for instances whose clocks differ. An ID is unique to the party that assigned it
// (SAMLCore §1.3.4), so it is recorded for the issuer, and one service provider can't use up the IDs of another.
//
// It must only be called for a message that is authenticated, or that the identity provider is about to act on
// for an authenticated user, and has passed every other check, so that nobody else can fill the store. That is
// after the signature is verified and after the checks of the request stage, so the endpoint for the response is
// already resolved from metadata. Every handler of a request calls it: ServeSSO and ServeECP through
// IdpAuthnRequest.CheckReplay, IdpLogoutRequest.Validate, the assertion query and request services, and the
// Validate of the name identifier management and mapping requests.
//
// The error is a StatusError. A replay is ErrReplayed, which is Requester with RequestDenied, as is
// ErrRequestNotCurrent, for a message that expired before the store was asked. A failure of the store is
// ErrServerError, which is Responder, as the message is refused although nothing is known to be wrong with it.
//
// A ServiceProviderReplayStore limits how many IDs it records for one issuer.
func (idp *IdentityProvider) checkReplay(ctx context.Context, kind, issuer, id string, expires time.Time) error {
	return consumeMessage(ctx, idp.serviceProviderReplayStore(ctx, issuer), idp.Config.GetClock(ctx), idp.clockSkew(ctx), kind, idp.entityID(ctx), issuer, id, expires)
}

// serviceProviderReplayStore returns the ReplayStore of the identity provider, which records every key for the service
// provider with the entity ID if it is a ServiceProviderReplayStore.
func (idp *IdentityProvider) serviceProviderReplayStore(ctx context.Context, entityID string) ReplayStore {
	store := idp.replayStore(ctx)

	if limited, ok := store.(ServiceProviderReplayStore); ok {
		return serviceProviderReplayStore{store: limited, serviceProvider: replayKey(replayKindServiceProvider, idp.entityID(ctx), entityID)}
	}

	return store
}

// serviceProviderReplayStore is a ReplayStore that records every key in store for serviceProvider.
type serviceProviderReplayStore struct {
	store           ServiceProviderReplayStore
	serviceProvider string
}

// Consume implements ReplayStore.
func (s serviceProviderReplayStore) Consume(ctx context.Context, key string, expires time.Time) error {
	return s.store.ConsumeForServiceProvider(ctx, s.serviceProvider, key, expires)
}

// checkPrincipalReplay is checkReplay for an AuthnRequest that is answered for the principal, which is that of
// replayPrincipal, or empty if it isn't known. A PrincipalReplayStore limits how many IDs it records for one. It isn't
// recorded for the issuer: the request need not be signed, so that a user could use up what the service provider has.
func (idp *IdentityProvider) checkPrincipalReplay(ctx context.Context, principal, kind, issuer, id string, expires time.Time) error {
	store := idp.replayStore(ctx)

	if limited, ok := store.(PrincipalReplayStore); ok && principal != "" {
		store = principalReplayStore{store: limited, principal: principal}
	}

	return consumeMessage(ctx, store, idp.Config.GetClock(ctx), idp.clockSkew(ctx), kind, idp.entityID(ctx), issuer, id, expires)
}

// principalReplayStore is a ReplayStore that records every key in store for principal.
type principalReplayStore struct {
	store     PrincipalReplayStore
	principal string
}

// Consume implements ReplayStore.
func (s principalReplayStore) Consume(ctx context.Context, key string, expires time.Time) error {
	return s.store.ConsumeForPrincipal(ctx, s.principal, key, expires)
}

// replayPrincipal returns what a PrincipalReplayStore knows the principal of session by, or an empty string if the
// session doesn't identify one. It is taken from what stays the same for a user who logs in again, as far as the session
// has it, so that another session is not another allowance.
func (idp *IdentityProvider) replayPrincipal(ctx context.Context, session *Session) string {
	if session == nil {
		return ""
	}

	for _, identifier := range []struct{ name, value string }{
		{"PrincipalKey", session.PrincipalKey},
		{"SubjectID", session.SubjectID},
		{"UserName", session.UserName},
		{"NameID", session.NameID},
		{"ID", session.ID},
	} {
		if identifier.value != "" {
			return replayKey(replayKindPrincipal, idp.entityID(ctx), identifier.name, identifier.value)
		}
	}

	return ""
}

// consumeMessage consumes the ID of a message of the kind, which issuer sent to the provider with the entity ID
// recipient, in store. It is IdentityProvider.checkReplay, which describes it, for a provider of either role.
//
// The message was found to be valid at an earlier time than the store looks for its key, and the store may have
// forgotten the key in between. So the clock is read again once the store has answered, and a message whose key has
// expired by then is refused with ErrRequestNotCurrent, as it isn't known whether it was used before.
func consumeMessage(ctx context.Context, store ReplayStore, clock Clock, skew timeutil.Skew, kind, recipient, issuer, id string, expires time.Time) error {
	expires = expires.Add(2 * time.Duration(skew))

	err := store.Consume(ctx, replayKey(kind, recipient, issuer, id), expires)

	switch {
	case err == nil && !timeutil.Now(clock).Before(expires):
		return ErrRequestNotCurrent.WithDebugf("%s %s of %s expired before it was checked for a replay", kind, id, issuer)
	case err == nil:
		return nil
	case errors.Is(err, ErrReplayed):
		return ErrReplayed.WithDebugf("%s %s of %s is a replay", kind, id, issuer).WithWrap(err)
	default:
		return ErrServerError.WithDebugf("cannot check whether %s %s of %s is a replay: %s", kind, id, issuer, err).WithWrap(err)
	}
}

// requestContext returns the context of r, or the background context if there is no request.
func requestContext(r *http.Request) context.Context {
	if r == nil {
		return context.Background()
	}

	return r.Context()
}

// MemoryReplayStore is a ReplayStore that keeps its keys in the memory of the process, which is safe for
// concurrent use. It holds at most its capacity of keys, each in a fixed amount of memory whatever its length, so
// its memory is bounded however many keys it is given. Once it is full of keys that have not expired, Consume
// returns ErrReplayStoreFull until one does: it never forgets a key early to make room, which would let that
// message be replayed.
//
// It is a PrincipalReplayStore, which holds at most PrincipalLimit keys for one principal, and a
// ServiceProviderReplayStore, which holds at most ServiceProviderLimit for one service provider, so that neither a single
// user nor a single service provider can fill it.
//
// The store only counts by the principal it is given, which IdentityProvider takes from the Session. The application is
// responsible for a Session that identifies the user by a value that is the same each time they log in, for which there is
// Session.PrincipalKey. Without one the store can't limit the user: every login has a PrincipalLimit of its own, or none.
//
// It is not shared between processes, and is emptied by a restart, so it only detects a replay at the instance
// that saw the message first, while that instance runs.
type MemoryReplayStore struct {
	// Clock gives the time that keys expire at. If it is nil, it is that of the system. It must be set before the store
	// is used, to the Clock of the providers that use the store if they have one: if the clock of the store is ahead of
	// theirs, it forgets the key of a message that they still accept, which can then be replayed.
	Clock Clock

	// PrincipalLimit is the most keys that have not expired that ConsumeForPrincipal records for one principal, which
	// must be well below the capacity to be of use. Zero is DefaultMemoryReplayStorePrincipalLimit, and a negative
	// number is no limit. It must be set before the store is used.
	PrincipalLimit int

	// ServiceProviderLimit is the most keys that have not expired that ConsumeForServiceProvider records for one service
	// provider. Zero is a quarter of the capacity, and a negative number is no limit. It must be set before the store is
	// used.
	ServiceProviderLimit int

	mu       sync.Mutex
	capacity int
	expiries map[memoryReplayKey]time.Time
	queue    memoryReplayQueue

	// shares is the number of keys held for each principal and service provider that has any.
	shares map[memoryReplayKey]int
}

// memoryReplayShare is who a key is recorded for, and the most keys that may be recorded for them. The zero value is a key
// that is recorded for nobody, which only the capacity limits.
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

// ConsumeForPrincipal implements PrincipalReplayStore. It is Consume, but returns ErrReplayPrincipalLimit once the store
// holds PrincipalLimit keys for principal, until one of them expires.
func (s *MemoryReplayStore) ConsumeForPrincipal(_ context.Context, principal, key string, expires time.Time) error {
	return s.consume(s.principalShare(principal), key, expires, timeutil.Now(s.Clock))
}

// ConsumeForServiceProvider implements ServiceProviderReplayStore. It is Consume, but returns
// ErrReplayServiceProviderLimit once the store holds ServiceProviderLimit keys for serviceProvider, until one of them
// expires.
func (s *MemoryReplayStore) ConsumeForServiceProvider(_ context.Context, serviceProvider, key string, expires time.Time) error {
	return s.consume(s.serviceProviderShare(serviceProvider), key, expires, timeutil.Now(s.Clock))
}

// WithClock returns a ReplayStore that records what it consumes in s, within the same limits, and takes the time from
// clock instead of from the Clock of s. It is how a provider that makes its own MemoryReplayStore uses it with the Clock
// of its configuration. It implements PrincipalReplayStore and ServiceProviderReplayStore as s does.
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

// ConsumeForPrincipal implements PrincipalReplayStore.
func (s clockedMemoryReplayStore) ConsumeForPrincipal(_ context.Context, principal, key string, expires time.Time) error {
	return s.store.consume(s.store.principalShare(principal), key, expires, timeutil.Now(s.clock))
}

// ConsumeForServiceProvider implements ServiceProviderReplayStore.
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

	s.mu.Lock()
	defer s.mu.Unlock()

	// Keys leave in the order they expire, so this takes time in proportion to the keys that are removed, and
	// each key is removed once.
	for len(s.queue) > 0 && !s.queue[0].expires.After(now) {
		entry := heap.Pop(&s.queue).(memoryReplayEntry)
		delete(s.expiries, entry.key)
		s.release(entry)
	}

	if _, ok := s.expiries[added.key]; ok {
		return ErrReplayed
	}

	if !expires.After(now) {
		return nil
	}

	if added.limited && s.shares[added.owner] >= share.limit {
		return share.full
	}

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

// CheckReplay consumes the ID of the request in the ReplayStore of the identity provider, and returns an error
// if the request was consumed before. ServeSSO calls it once the SessionProvider has returned a session, and
// before the assertion is made, so an application that serves requests with its own handler must do the same.
//
// It is not part of Validate, because a SessionProvider that shows a login form re-presents the same request
// when the form is posted, perhaps several times, which is not a replay: the request is only used up when it is
// answered for a session. That also means the store only ever holds requests of authenticated users, as an
// AuthnRequest need not be signed. The ID is recorded for the issuer until the request would be refused for its
// age, which is MaxAuthnRequestAge and MaxClockSkew after its IssueInstant, and MaxClockSkew longer.
//
// If the store is a PrincipalReplayStore, as the default is, the ID is recorded for the principal of Session, which an
// application with its own handler must set first. A user who has reached the limit of the store is refused, and nobody
// else is.
//
// It must only be called after Validate has returned nil. The error is a StatusError: ErrReplayed for a replay,
// which is Requester with RequestDenied, and ErrServerError if the store failed, which is Responder, in which
// case the request must not be answered with an assertion either.
func (req *IdpAuthnRequest) CheckReplay() error {
	if req.Request.Issuer == nil {
		return errors.New("the request has no issuer: call Validate first")
	}

	ctx := requestContext(req.HTTPRequest)

	return req.IDP.checkPrincipalReplay(ctx, req.IDP.replayPrincipal(ctx, req.Session), replayKindAuthnRequest, req.Request.Issuer.Value,
		req.Request.ID, req.Request.IssueInstant.Add(req.IDP.maxAuthnRequestAge(ctx)))
}

// checkReplay consumes the ID of the request in the ReplayStore of the identity provider. It is the last check of
// Validate, so the request is verified and its response endpoint resolved. The ID is recorded until the request
// would be refused for its age, which is MaxClockSkew after the sooner of its NotOnOrAfter and MaxIssueDelay after
// its IssueInstant, and MaxClockSkew longer.
func (req *IdpLogoutRequest) checkReplay() error {
	expires := req.Request.IssueInstant.Add(req.IDP.maxIssueDelay(requestContext(req.HTTPRequest)))
	if notOnOrAfter := req.Request.NotOnOrAfter; notOnOrAfter != nil && notOnOrAfter.Before(expires) {
		expires = notOnOrAfter.Time
	}

	return req.IDP.checkReplay(requestContext(req.HTTPRequest), replayKindLogoutRequest, req.Request.Issuer.Value,
		req.Request.ID, expires)
}

// checkReplay consumes the ID of an assertion in the ReplayStore of the service provider, which MUST ensure that a
// bearer assertion is not used twice (SAMLProf §4.1.4.5). The error is ErrReplayed if the assertion was used before,
// ErrRequestNotCurrent if it expired before the store was asked, and ErrServerError if the store failed, in which case
// the assertion must not be used either. That an assertion has a OneTimeUse condition makes no difference, as every one
// is used once (SAMLCore §2.5.1.5).
//
// It must only be called for an assertion that has passed every other check and that is about to be returned, so that
// a message which is refused uses nothing up, and only the identity provider can add to the store.
//
// The assertion is valid until the sooner of MaxIssueDelay after its IssueInstant and the NotOnOrAfter of its bearer
// confirmation. One confirmation that holds is enough (errata E26), and which of them does may differ between two
// responses, as it depends on the request IDs that are possible, so it is the latest NotOnOrAfter that counts.
func (sp *ServiceProvider) checkReplay(ctx context.Context, assertion *Assertion) error {
	if assertion.ID == "" {
		return responseFailure(ErrInvalidResponse, errors.New("the assertion has no ID"))
	}

	var expires time.Time

	if assertion.Subject != nil {
		for _, confirmation := range assertion.Subject.SubjectConfirmations {
			data := confirmation.SubjectConfirmationData
			if confirmation.Method == bearerSubjectConfirmationMethod && data != nil && data.NotOnOrAfter.After(expires) {
				expires = data.NotOnOrAfter.Time
			}
		}
	}

	if oldest := assertion.IssueInstant.Add(sp.maxIssueDelay(ctx)); oldest.Before(expires) {
		expires = oldest
	}

	return consumeMessage(ctx, sp.replayStore(ctx), sp.Config.GetClock(ctx), sp.clockSkew(ctx), replayKindAssertion,
		firstSet(sp.Config.GetEntityID(ctx), urlString(sp.Config.GetMetadataURL(ctx))), assertion.Issuer.Value, assertion.ID, expires)
}
