// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"unsafe"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

// Storage has the metadata of the identity provider, and what a Provider records. It is composed of an interface for
// each part. Store is the implementation with a field for each.
//
// Each method is called whenever it is needed, also concurrently and more than once for an operation, and must give the
// same store for the same context. The ctx is the one that the caller passed, or that of the request that is served, so
// a storage that depends on the context can serve another identity provider for each.
type Storage interface {
	IdentityProviderMetadataStorageProvider
	saml.ReplayStorageProvider
	ArtifactReplayStorageProvider
}

// IdentityProviderMetadataStorageProvider has the metadata of the identity provider.
type IdentityProviderMetadataStorageProvider interface {
	// GetIdentityProviderMetadata returns the metadata of the identity provider, or an error if there is none. It is
	// called for everything that the service provider does with it, so it must not wait for a request, and what it
	// returns must not be changed afterwards. It needn't check whether the metadata has expired, as the Provider does.
	// An operation that uses the metadata more than once asks for it once.
	GetIdentityProviderMetadata(ctx context.Context) (*saml.EntityDescriptor, error)
}

// ArtifactReplayStorageProvider stores the artifacts that were received, to resolve each of them once.
type ArtifactReplayStorageProvider interface {
	// GetArtifactReplayStore returns the ReplayStore that every artifact of the HTTP-Artifact binding is recorded in
	// before it is resolved, as Store describes. It is required: an artifact is refused without one.
	GetArtifactReplayStore(ctx context.Context) saml.ReplayStore
}

// Store is a Storage with a field for each store, which are the same for every operation.
//
// It must not be changed while it is in use. A copy has the default stores that were made before it was copied.
type Store struct {
	// IDPMetadata is the metadata from the identity provider. It isn't used once its validUntil has passed, see
	// Config.AllowExpiredIDPMetadata, so metadata that has one needs an IDPMetadataProvider, or an application that
	// makes a new store in time. ParseIdentityProviderMetadata parses and checks it.
	IDPMetadata *saml.EntityDescriptor

	// IDPMetadataProvider, if it isn't nil, gives the metadata of the identity provider, and IDPMetadata isn't used. An
	// IdentityProviderMetadataResolver is one, which loads the metadata and keeps it fresh.
	IDPMetadataProvider IdentityProviderMetadataProvider

	// ReplayStore records the ID of every assertion the service provider accepts until the assertion expires, so that
	// an assertion which is presented again is refused with ErrReplayed, on any binding and whether or not the response
	// is solicited (SAMLProf §4.1.4.5). Defaults to a MemoryReplayStore of DefaultMemoryReplayStoreCapacity, which is
	// private to this Store: service providers that run as several instances, or that are made anew for each request,
	// must share a store, or an assertion can be used once at each of them.
	//
	// It also records every artifact of the HTTP-Artifact binding before it is resolved, for MaxIssueDelay and twice
	// MaxClockSkew, so that each is resolved once whether or not that succeeds (SAMLBind §3.6.5.2). Anyone can make up
	// an artifact, so without a ReplayStore they have a MemoryReplayStore of their own, which doesn't take the place of
	// assertions. A store that is set should have room for both.
	//
	// DEFAULT MISS ASVS v5.0.0-6.8.3: an assertion must be used only once. The default store ensures that within one
	// process, but forgets it at a restart and does not share it with other instances. Set a store that is persistent
	// and shared.
	ReplayStore saml.ReplayStore

	// defaultReplayStore is the *MemoryReplayStore that GetReplayStore makes when ReplayStore is not set, kept like the
	// samlidp.Store field of the same name.
	defaultReplayStore unsafe.Pointer

	// defaultArtifactReplayStore is the *MemoryReplayStore that GetArtifactReplayStore makes when ReplayStore is not
	// set.
	defaultArtifactReplayStore unsafe.Pointer
}

// GetIdentityProviderMetadata implements IdentityProviderMetadataStorageProvider.
func (s *Store) GetIdentityProviderMetadata(_ context.Context) (*saml.EntityDescriptor, error) {
	if s.IDPMetadataProvider != nil {
		return s.IDPMetadataProvider.IdentityProviderMetadata()
	}

	return s.IDPMetadata, nil
}

// GetReplayStore implements ReplayStorageProvider.
func (s *Store) GetReplayStore(_ context.Context) saml.ReplayStore {
	if s.ReplayStore != nil {
		return s.ReplayStore
	}

	return samlcore.DefaultReplayStore{Store: samlcore.LoadDefaultStore(&s.defaultReplayStore, samlcore.NewDefaultMemoryReplayStore)}
}

// GetArtifactReplayStore implements ArtifactReplayStorageProvider. Anyone can make up an artifact, so they can fill the
// store that they are recorded in, and then no artifact can be resolved until the first of them expires. An assertion
// is only recorded once the identity provider is known to have issued it, so without a ReplayStore the artifacts have a
// store of their own, and the assertions that come by another binding are still accepted.
//
// ASVS v5.0.0-15.2.2: artifacts, which anyone can make up, can't use up the store of the assertions, unless ReplayStore
// holds both.
func (s *Store) GetArtifactReplayStore(_ context.Context) saml.ReplayStore {
	if s.ReplayStore != nil {
		return s.ReplayStore
	}

	return samlcore.DefaultReplayStore{Store: samlcore.LoadDefaultStore(&s.defaultArtifactReplayStore, samlcore.NewDefaultMemoryReplayStore)}
}

var (
	_ Storage = (*Store)(nil)
)
