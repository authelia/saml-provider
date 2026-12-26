// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"unsafe"
)

// ServiceProviderStorage has the metadata of the identity provider, and what a ServiceProvider records. It is composed
// of an interface for each part. ServiceProviderStore is the implementation with a field for each.
//
// Each method is called whenever it is needed, also concurrently and more than once for an operation, and must give the
// same store for the same context. The ctx is the one that the caller passed, or that of the request that is served, so
// a storage that depends on the context can serve another identity provider for each.
type ServiceProviderStorage interface {
	IdentityProviderMetadataStorageProvider
	ReplayStorageProvider
	ArtifactReplayStorageProvider
}

// IdentityProviderMetadataStorageProvider has the metadata of the identity provider.
type IdentityProviderMetadataStorageProvider interface {
	// GetIdentityProviderMetadata returns the metadata of the identity provider, or an error if there is none. It is
	// called for everything that the service provider does with it, so it must not wait for a request, and what it
	// returns must not be changed afterwards. It needn't check whether the metadata has expired, as the ServiceProvider
	// does. An operation that uses the metadata more than once asks for it once.
	GetIdentityProviderMetadata(ctx context.Context) (*EntityDescriptor, error)
}

// ArtifactReplayStorageProvider stores the artifacts that were received, to resolve each of them once.
type ArtifactReplayStorageProvider interface {
	// GetArtifactReplayStore returns the ReplayStore that every artifact of the HTTP-Artifact binding is recorded in
	// before it is resolved, as ServiceProviderStore describes. It is required: an artifact is refused without one.
	GetArtifactReplayStore(ctx context.Context) ReplayStore
}

// ServiceProviderStore is a ServiceProviderStorage with a field for each store, which are the same for every operation.
//
// It must not be changed while it is in use. A copy has the default stores that were made before it was copied.
type ServiceProviderStore struct {
	// IDPMetadata is the metadata from the identity provider. It isn't used once its validUntil has passed, see
	// ServiceProviderConfig.AllowExpiredIDPMetadata, so metadata that has one needs an IDPMetadataProvider, or an
	// application that makes a new store in time. ParseIdentityProviderMetadata parses and checks it.
	IDPMetadata *EntityDescriptor

	// IDPMetadataProvider, if it isn't nil, gives the metadata of the identity provider, and IDPMetadata isn't used. An
	// IdentityProviderMetadataResolver is one, which loads the metadata and keeps it fresh.
	IDPMetadataProvider IdentityProviderMetadataProvider

	// ReplayStore records the ID of every assertion the service provider accepts until the assertion expires, so that
	// an assertion which is presented again is refused with ErrReplayed, on any binding and whether or not the response
	// is solicited (SAMLProf §4.1.4.5). Defaults to a MemoryReplayStore of DefaultMemoryReplayStoreCapacity, which is
	// private to this ServiceProviderStore: service providers that run as several instances, or that are made anew for
	// each request, must share a store, or an assertion can be used once at each of them.
	//
	// It also records every artifact of the HTTP-Artifact binding before it is resolved, for MaxIssueDelay and twice
	// MaxClockSkew, so that each is resolved once whether or not that succeeds (SAMLBind §3.6.5.2). Anyone can make up an
	// artifact, so without a ReplayStore they have a MemoryReplayStore of their own, which doesn't take the place of
	// assertions. A store that is set should have room for both.
	ReplayStore ReplayStore

	// defaultReplayStore is the *MemoryReplayStore that GetReplayStore makes when ReplayStore is not set, kept like the
	// IdentityProviderStore field of the same name.
	defaultReplayStore unsafe.Pointer

	// defaultArtifactReplayStore is the *MemoryReplayStore that GetArtifactReplayStore makes when ReplayStore is not
	// set.
	defaultArtifactReplayStore unsafe.Pointer
}

// GetIdentityProviderMetadata implements IdentityProviderMetadataStorageProvider.
func (s *ServiceProviderStore) GetIdentityProviderMetadata(_ context.Context) (*EntityDescriptor, error) {
	if s.IDPMetadataProvider != nil {
		return s.IDPMetadataProvider.IdentityProviderMetadata()
	}

	return s.IDPMetadata, nil
}

// GetReplayStore implements ReplayStorageProvider.
func (s *ServiceProviderStore) GetReplayStore(_ context.Context) ReplayStore {
	if s.ReplayStore != nil {
		return s.ReplayStore
	}

	return defaultReplayStore{store: loadDefaultStore(&s.defaultReplayStore, newDefaultMemoryReplayStore)}
}

// GetArtifactReplayStore implements ArtifactReplayStorageProvider. Anyone can make up an artifact, so they can fill the
// store that they are recorded in, and then no artifact can be resolved until the first of them expires. An assertion is
// only recorded once the identity provider is known to have issued it, so without a ReplayStore the artifacts have a
// store of their own, and the assertions that come by another binding are still accepted.
func (s *ServiceProviderStore) GetArtifactReplayStore(_ context.Context) ReplayStore {
	if s.ReplayStore != nil {
		return s.ReplayStore
	}

	return defaultReplayStore{store: loadDefaultStore(&s.defaultArtifactReplayStore, newDefaultMemoryReplayStore)}
}

var (
	_ ServiceProviderStorage = (*ServiceProviderStore)(nil)
)
