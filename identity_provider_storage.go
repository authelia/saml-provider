// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"os"
	"unsafe"
)

// IdentityProviderStorage is what an IdentityProvider looks up and records. It is separate from its configuration, and
// composed of an interface for each part, so that an application can implement or replace one, such as by embedding an
// IdentityProviderStore.
//
// Each method is called whenever the store is needed, also concurrently and more than once for a request, and must give
// the same store for the same context. The ctx is that of the request that is served, or one that the caller passed when
// there is none. A method is documented with the field of IdentityProviderStore that it returns, and returns nil for a
// store that there is none of, without which the services that need it are not available.
type IdentityProviderStorage interface {
	ServiceProviderProvider
	LogoutStorageProvider
	QueryStorageProvider
	NameIDStorageProvider
	ArtifactStorageProvider
	ReplayStorageProvider
}

// LogoutStorageProvider stores the sessions, their participants and the state of single logout.
type LogoutStorageProvider interface {
	// GetLogoutSessionProvider returns the LogoutSessionProvider, as IdentityProviderStore describes.
	GetLogoutSessionProvider(ctx context.Context) LogoutSessionProvider

	// GetSessionParticipantProvider returns the SessionParticipantProvider, as IdentityProviderStore describes.
	GetSessionParticipantProvider(ctx context.Context) SessionParticipantProvider

	// GetLogoutStateProvider returns the LogoutStateProvider, as IdentityProviderStore describes.
	GetLogoutStateProvider(ctx context.Context) LogoutStateProvider
}

// QueryStorageProvider stores what the assertion query and request protocol answers from.
type QueryStorageProvider interface {
	// GetQuerySessionProvider returns the QuerySessionProvider, as IdentityProviderStore describes.
	GetQuerySessionProvider(ctx context.Context) QuerySessionProvider

	// GetAssertionStore returns the AssertionStore, as IdentityProviderStore describes.
	GetAssertionStore(ctx context.Context) AssertionStore
}

// NameIDStorageProvider stores the identifiers of principals.
type NameIDStorageProvider interface {
	// GetPersistentNameIDStore returns the PersistentNameIDStore, as IdentityProviderStore describes. It is required
	// when the NameIDProvider is a ManagedPersistentNameIDProvider.
	GetPersistentNameIDStore(ctx context.Context) PersistentNameIDStore
}

// ArtifactStorageProvider stores the messages of the HTTP-Artifact binding.
type ArtifactStorageProvider interface {
	// GetArtifactStore returns the ArtifactStore, as IdentityProviderStore describes. Without one the
	// HTTP-Artifact binding is not offered, also if GetArtifactResolutionURL is not empty.
	GetArtifactStore(ctx context.Context) ArtifactStore
}

// ReplayStorageProvider stores the messages that were accepted, to detect one that is replayed.
type ReplayStorageProvider interface {
	// GetReplayStore returns the ReplayStore, as IdentityProviderStore describes. It is required: a
	// message is refused without one, as nothing would detect a replay.
	GetReplayStore(ctx context.Context) ReplayStore
}

// IdentityProviderStore is an IdentityProviderStorage with a field for each store, which are the same for every request.
//
// You must provide an implementation of ServiceProviderProvider which returns the service providers that are registered.
//
// It must not be changed while it is in use.
type IdentityProviderStore struct {
	ServiceProviderProvider ServiceProviderProvider

	// LogoutSessionProvider finds and ends the sessions that a LogoutRequest names. Without it every LogoutRequest
	// receives a Responder status. These providers are separate from the SessionProvider, which authenticates the user,
	// and one value may be set as all of them.
	LogoutSessionProvider LogoutSessionProvider

	// SessionParticipantProvider records the service providers that receive an assertion in each session. Without it a
	// logout can't reach them, and a LogoutRequest is matched with a session by its NameID alone.
	SessionParticipantProvider SessionParticipantProvider

	// LogoutStateProvider stores the logouts that are in progress in a browser. It, a LogoutSessionProvider and a
	// SessionParticipantProvider are required for StartLogout, and for a LogoutRequest to log out the other
	// participants through the browser.
	LogoutStateProvider LogoutStateProvider

	// QuerySessionProvider finds the principal and the sessions that an AttributeQuery or AuthnQuery names. Without it
	// those requests receive a Responder status with RequestUnsupported.
	QuerySessionProvider QuerySessionProvider

	// AssertionStore keeps every assertion that is issued, so that ServeAssertionIDRequest can return
	// it to the service provider it was issued to. Nothing is kept by default, and every
	// AssertionIDRequest is then refused.
	AssertionStore AssertionStore

	// PersistentNameIDStore keeps the persistent identifiers that a ManagedPersistentNameIDProvider issues, and the
	// aliases that service providers register for them. There is no default: without it that provider issues no
	// persistent identifier, and refuses to manage or map one.
	PersistentNameIDStore PersistentNameIDStore

	// ArtifactStore keeps the responses that are delivered with the HTTP-Artifact binding until their
	// artifact is resolved. Defaults to a MemoryArtifactStore of DefaultMemoryArtifactStoreCapacity, which
	// is private to this process: identity providers that run as several instances must set a store that
	// they share, and a ReplayStore that they share, which is what makes an artifact single use.
	ArtifactStore ArtifactStore

	// ReplayStore records the ID of every request the identity provider acts on until the request expires, so
	// that a request which is presented again is refused. Defaults to a MemoryReplayStore of
	// DefaultMemoryReplayStoreCapacity, which is private to this process: identity providers that run as
	// several instances must set a store that they share.
	ReplayStore ReplayStore

	// defaultReplayStore is the *MemoryReplayStore that GetReplayStore makes when ReplayStore is not set. It is
	// only read and written with sync/atomic, and is not an atomic.Pointer so that an IdentityProviderStore may
	// still be copied: a copy shares the store if it was already made, and otherwise makes its own.
	defaultReplayStore unsafe.Pointer

	// defaultArtifactStore is the *MemoryArtifactStore that GetArtifactStore makes when ArtifactStore is not
	// set, kept like defaultReplayStore.
	defaultArtifactStore unsafe.Pointer
}

// GetServiceProvider implements ServiceProviderProvider with the ServiceProviderProvider, or returns [os.ErrNotExist] if
// there is none.
func (s *IdentityProviderStore) GetServiceProvider(ctx context.Context, serviceProviderID string) (RegisteredServiceProvider, error) {
	if s.ServiceProviderProvider == nil {
		return nil, os.ErrNotExist
	}

	return s.ServiceProviderProvider.GetServiceProvider(ctx, serviceProviderID)
}

// GetLogoutSessionProvider implements LogoutStorageProvider.
func (s *IdentityProviderStore) GetLogoutSessionProvider(_ context.Context) LogoutSessionProvider {
	return s.LogoutSessionProvider
}

// GetSessionParticipantProvider implements LogoutStorageProvider.
func (s *IdentityProviderStore) GetSessionParticipantProvider(_ context.Context) SessionParticipantProvider {
	return s.SessionParticipantProvider
}

// GetLogoutStateProvider implements LogoutStorageProvider.
func (s *IdentityProviderStore) GetLogoutStateProvider(_ context.Context) LogoutStateProvider {
	return s.LogoutStateProvider
}

// GetQuerySessionProvider implements QueryStorageProvider.
func (s *IdentityProviderStore) GetQuerySessionProvider(_ context.Context) QuerySessionProvider {
	return s.QuerySessionProvider
}

// GetAssertionStore implements QueryStorageProvider.
func (s *IdentityProviderStore) GetAssertionStore(_ context.Context) AssertionStore {
	return s.AssertionStore
}

// GetPersistentNameIDStore implements NameIDStorageProvider.
func (s *IdentityProviderStore) GetPersistentNameIDStore(_ context.Context) PersistentNameIDStore {
	return s.PersistentNameIDStore
}

// GetArtifactStore implements ArtifactStorageProvider. It returns the MemoryArtifactStore that this keeps if ArtifactStore
// is not set, which is made on first use, and goes by the Clock of the identity provider.
func (s *IdentityProviderStore) GetArtifactStore(_ context.Context) ArtifactStore {
	if s.ArtifactStore != nil {
		return s.ArtifactStore
	}

	return defaultArtifactStore{MemoryArtifactStore: s.loadDefaultArtifactStore()}
}

// GetReplayStore implements ReplayStorageProvider. It returns the MemoryReplayStore that this keeps if ReplayStore is not
// set, which is made on first use, and goes by the Clock of the identity provider.
func (s *IdentityProviderStore) GetReplayStore(_ context.Context) ReplayStore {
	if s.ReplayStore != nil {
		return s.ReplayStore
	}

	return defaultReplayStore{store: loadDefaultStore(&s.defaultReplayStore, newDefaultMemoryReplayStore)}
}

var (
	_ IdentityProviderStorage = (*IdentityProviderStore)(nil)
)
