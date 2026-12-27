// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"errors"
	"net/http"
	"time"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/timeutil"
)

// IdentityProviderMetadataResolverOptions are the settings of an IdentityProviderMetadataResolver.
type IdentityProviderMetadataResolverOptions struct {
	// URL is the http or https URL of the metadata. Either it or File is set. Without a Verifier the URL must be
	// https, and so must every URL that it redirects to, as the certificate of the server is then all that
	// authenticates the metadata (SAML2Int SDP-MD02): whoever can answer for that host, or issue a certificate for it
	// that the HTTPClient trusts, decides which keys are trusted.
	URL string

	// File is the path of a file that holds the metadata. Without a Verifier it is trusted as the configuration is.
	File string

	// EntityID, Verifier, MaxValidity and MaxClockSkew are those of IdentityProviderMetadataOptions. If EntityID isn't
	// set, the identity provider is whichever one the metadata has, also if that is another after a refresh.
	EntityID     string
	Verifier     *saml.MetadataVerifier
	MaxValidity  time.Duration
	MaxClockSkew time.Duration

	// HTTPClient, Clock, Observer, MinRefreshInterval, MaxRefreshInterval, RefreshJitter, FetchTimeout and MaxSize are
	// those of samlidp.ServiceProviderMetadataResolverOptions, with the same defaults.
	HTTPClient         *http.Client
	Clock              saml.MetadataClock
	Observer           saml.Observer
	MinRefreshInterval time.Duration
	MaxRefreshInterval time.Duration
	RefreshJitter      float64
	FetchTimeout       time.Duration
	MaxSize            int64
}

// IdentityProviderMetadataResolver is an IdentityProviderMetadataProvider which loads the metadata of an identity
// provider from a URL or a file, and keeps it fresh, for Store.IDPMetadataProvider. It accepts what
// ParseIdentityProviderMetadata does, and asks again when the cacheDuration of the metadata has passed and before its
// validUntil (SAMLMeta §4.3.1). It is safe for concurrent use.
//
// Refresh loads the metadata once. Start refreshes it in the background, until Close.
type IdentityProviderMetadataResolver struct {
	// resolver has the settings, and loads the metadata as it does that of its only source.
	resolver *samlcore.MetadataLoader
}

// NewIdentityProviderMetadataResolver returns a resolver, or an error if opts can't be used. It doesn't load anything:
// call Refresh to load the metadata once, and Start to keep it fresh.
func NewIdentityProviderMetadataResolver(opts IdentityProviderMetadataResolverOptions) (*IdentityProviderMetadataResolver, error) {
	unsigned := opts.URL != "" && opts.Verifier == nil

	resolver, err := samlcore.NewMetadataLoader(samlcore.MetadataLoaderOptions{
		Sources: []saml.MetadataSource{{
			URL:           opts.URL,
			File:          opts.File,
			Verifier:      opts.Verifier,
			AllowUnsigned: unsigned,
			MaxValidity:   opts.MaxValidity,
		}},
		HTTPClient:         opts.HTTPClient,
		Clock:              opts.Clock,
		Observer:           opts.Observer,
		MinRefreshInterval: opts.MinRefreshInterval,
		MaxRefreshInterval: opts.MaxRefreshInterval,
		RefreshJitter:      opts.RefreshJitter,
		FetchTimeout:       opts.FetchTimeout,
		MaxSize:            opts.MaxSize,
		MaxClockSkew:       opts.MaxClockSkew,
	})
	if err != nil {
		return nil, err
	}

	if unsigned {
		// ASVS v5.0.0-12.3.1: metadata that isn't signed is only loaded over TLS, also after a redirect.
		//
		// DEFAULT MISS ASVS v5.0.0-15.3.2: redirects must not be followed unless that is intended, but they are, to any
		// host. CheckRedirect of HTTPClient can refuse them.
		resolver.Client = samlcore.HttpsOnlyClient(resolver.Client)
	}

	options := IdentityProviderMetadataOptions{
		EntityID:     opts.EntityID,
		Verifier:     opts.Verifier,
		MaxValidity:  opts.MaxValidity,
		MaxClockSkew: opts.MaxClockSkew,
	}

	source := resolver.Sources[0]
	source.KeepExpired, source.IdentityProvider = true, true
	source.ParseDocument = func(data []byte, now time.Time) (*samlcore.MetadataSnapshot, error) {
		entity, err := options.parse(data, now)
		if err != nil {
			return nil, err
		}

		return &samlcore.MetadataSnapshot{
			Entities:      map[string]*saml.EntityDescriptor{entity.EntityID: entity},
			ValidUntil:    identityProviderValidUntil(entity, source.Skew, now),
			CacheDuration: entity.CacheDuration,
		}, nil
	}

	return &IdentityProviderMetadataResolver{resolver: resolver}, nil
}

// identityProviderValidUntil returns the earliest validUntil of the metadata and of the identity provider descriptors
// in it that have not expired at now, which is when the metadata must have been refreshed.
func identityProviderValidUntil(metadata *saml.EntityDescriptor, skew timeutil.Skew, now time.Time) time.Time {
	validUntil := metadata.ValidUntil

	for _, descriptor := range metadata.IDPSSODescriptors {
		if skew.ExpiredAt(descriptor.ValidUntil.Time, now) || descriptor.ValidUntil.IsZero() {
			continue
		}

		// The zero time counts as no validUntil.
		if validUntil.IsZero() || descriptor.ValidUntil.Before(validUntil.Time) {
			validUntil = descriptor.ValidUntil
		}
	}

	return validUntil.Time
}

// IdentityProviderMetadata returns the metadata that was loaded last, or an error if none was. It is returned also once
// it has expired, which happens if it isn't refreshed in time: a Provider then refuses it, unless
// AllowExpiredIDPMetadata is set, and any other caller must check that itself. It is shared and must not be changed.
//
// ASVS v5.0.0-15.4.1: the metadata is swapped atomically, so concurrent use is safe.
//
// ASVS v5.0.0-16.5.2: what was loaded last is used for as long as it is valid when the source can't be reached.
func (r *IdentityProviderMetadataResolver) IdentityProviderMetadata() (*saml.EntityDescriptor, error) {
	if snapshot := r.resolver.Sources[0].Snapshot.Load(); snapshot != nil {
		for _, metadata := range snapshot.Entities {
			return metadata, nil
		}
	}

	return nil, errors.New("the metadata has not been loaded")
}

// Refresh loads the metadata now, whether or not it is due. If it fails, what was loaded before is kept. It can be used
// before Start to wait for the first load and to decide what to do if it fails, and without Start by an application
// that has a schedule of its own.
func (r *IdentityProviderMetadataResolver) Refresh(ctx context.Context) error {
	return r.resolver.Refresh(ctx)
}

// Start begins to refresh the metadata in the background when it is due, and at once if it was never loaded. It returns
// without waiting for it. The refreshing ends when ctx is done or Close is called. It is an error to start a resolver
// twice, or after Close.
func (r *IdentityProviderMetadataResolver) Start(ctx context.Context) error {
	return r.resolver.Start(ctx)
}

// Close ends the refreshing that Start began, including a request that is being made, and waits until it has ended.
// What was loaded is kept. Close can be called more than once, and always returns nil.
func (r *IdentityProviderMetadataResolver) Close() error {
	return r.resolver.Close()
}

// Status returns the state of the source. Its ValidUntil is the earliest of those that apply to the identity provider.
func (r *IdentityProviderMetadataResolver) Status() saml.MetadataSourceStatus {
	return r.resolver.Status()[0]
}
