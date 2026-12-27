// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"net/http"
	"time"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

// ServiceProviderMetadataResolverOptions are the settings of a ServiceProviderMetadataResolver.
type ServiceProviderMetadataResolverOptions struct {
	// Sources are where the metadata comes from. A service provider that more than one source has is served
	// from the first that has it and has not expired.
	Sources []saml.MetadataSource

	// HTTPClient makes the requests. If it is nil, a client with no settings of its own is used. Redirects
	// are followed as it decides.
	//
	// DEFAULT MISS ASVS v5.0.0-12.3.1, v5.0.0-15.3.2, v5.0.0-9.1.3: keys must come from a trusted source, over an
	// encrypted connection, and redirects must not be followed unless intended. The default client follows them, also
	// from https to http for a source with AllowUnsigned, whose keys nothing else then authenticates. Set a client
	// whose CheckRedirect refuses.
	HTTPClient *http.Client

	// Clock gives the time and the timers. If it is nil, they are those of the system. A Verifier whose Clock is nil
	// uses this one.
	Clock saml.MetadataClock

	// Observer is told of each refresh in the background that fails, as an EventMetadataRefresh. If it is nil
	// the failure is logged with [slog.Default].
	Observer saml.Observer

	// MinRefreshInterval and MaxRefreshInterval bound the time between two requests to a source. The metadata
	// is refreshed when its cacheDuration has passed, and before its validUntil, within these. Zero means
	// DefaultMetadataMinRefreshInterval and DefaultMetadataMaxRefreshInterval. These, RefreshJitter, FetchTimeout
	// and MaxSize apply to each source that doesn't have its own.
	MinRefreshInterval time.Duration
	MaxRefreshInterval time.Duration

	// RefreshJitter is the largest part of the time until a refresh that is taken off it at random, so that
	// identity providers which start together don't all ask at once. Zero means DefaultMetadataRefreshJitter,
	// and a negative value means none.
	RefreshJitter float64

	// FetchTimeout is the time a source has to answer in full. Zero means DefaultMetadataFetchTimeout.
	//
	// ASVS v5.0.0-13.2.6: a connection to another service must have the documented timeout.
	FetchTimeout time.Duration

	// MaxSize is the size in bytes of the largest document that is read. Zero means DefaultMetadataMaxSize.
	//
	// ASVS v5.0.0-15.2.2: functionality that is demanding of resources must be limited; a larger document is refused.
	MaxSize int64

	// MaxClockSkew is how far the clock of a publisher may be behind or ahead, which is allowed for wherever a
	// validUntil is checked (SAML2Int SDP-G01). Zero means three minutes, and a negative value means none. A
	// Verifier whose MaxClockSkew is zero uses this one.
	MaxClockSkew time.Duration
}

// ServiceProviderMetadataResolver is a ServiceProviderProvider which loads the metadata of service providers from
// URLs and files, and keeps it fresh. For each source it verifies the signature of the metadata, refuses metadata
// that doesn't expire or expires too late (SAML2Int SDP-MD03), and asks again when the cacheDuration of the
// metadata has passed and before its validUntil. When a refresh fails, what was loaded last is served until
// MaxClockSkew after its validUntil (SAML2Int SDP-G01). It is safe for concurrent use.
//
// Refresh loads every source once. Start refreshes them in the background, until Close.
//
// ASVS v5.0.0-9.1.3: keys that validate tokens must come from trusted sources; each source must have a Verifier, or set
// AllowUnsigned, which needs an https URL. See HTTPClient of the options for the redirects of one that is unsigned.
//
// ASVS v5.0.0-16.5.2: the application must keep working when an external resource fails; what was loaded last is served
// until it expires.
type ServiceProviderMetadataResolver struct {
	// loader has the settings and the sources, and loads them.
	loader *samlcore.MetadataLoader
}

// NewServiceProviderMetadataResolver returns a resolver for the sources of opts, or an error if opts can't be
// used. It doesn't load anything: call Refresh to load the sources once, and Start to keep them fresh.
func NewServiceProviderMetadataResolver(opts ServiceProviderMetadataResolverOptions) (*ServiceProviderMetadataResolver, error) {
	loader, err := samlcore.NewMetadataLoader(samlcore.MetadataLoaderOptions(opts))
	if err != nil {
		return nil, err
	}

	return &ServiceProviderMetadataResolver{loader: loader}, nil
}

// GetServiceProvider returns the metadata of the service provider from the first source that has it and has not
// expired, which it has MaxClockSkew after its validUntil, or [os.ErrNotExist]. If only a source whose metadata has
// expired has it, which is invalid and must not be used (SAMLMeta §4.3.2, errata E94), the error also wraps
// ErrServiceProviderMetadataExpired. The metadata is shared with every other caller and must not be changed.
func (r *ServiceProviderMetadataResolver) GetServiceProvider(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
	metadata, err := r.loader.Entity(serviceProviderID)
	if err != nil {
		return nil, err
	}

	return metadata, nil
}

// Refresh loads every source now, whether or not it is due, and returns when all have answered. The error names each
// source that failed; the others were loaded, and what a failed source had before is still served until it expires. It
// can be used before Start to wait for the first load and to decide what to do if it fails, and without Start by an
// application that has a schedule of its own. The Observer is told of each as an operation, whose result has the error,
// and is given no event.
func (r *ServiceProviderMetadataResolver) Refresh(ctx context.Context) error {
	return r.loader.Refresh(ctx)
}

// Start begins to refresh the sources in the background, each when it is due, and a source that was never loaded
// at once. It returns without waiting for them. The refreshing ends when ctx is done or Close is called. It is an
// error to start a resolver twice, or after Close.
func (r *ServiceProviderMetadataResolver) Start(ctx context.Context) error {
	return r.loader.Start(ctx)
}

// Close ends the refreshing that Start began, including a request that is being made, and waits until it has
// ended. What was loaded is still served until it expires. Close can be called more than once, and always returns
// nil.
func (r *ServiceProviderMetadataResolver) Close() error {
	return r.loader.Close()
}

// Status returns the state of each source, in the order of the sources.
func (r *ServiceProviderMetadataResolver) Status() []saml.MetadataSourceStatus {
	return r.loader.Status()
}

var (
	_ ServiceProviderProvider = (*ServiceProviderMetadataResolver)(nil)
)
