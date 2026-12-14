package samlsp

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"authelia.com/provider/saml"
)

// MetadataOptions are how ParseMetadata and FetchMetadata decide whether to trust metadata, and which entity in it to
// return. The zero value is for metadata of a single identity provider from a source that authenticates it.
type MetadataOptions = saml.IdentityProviderMetadataOptions

// ParseMetadata parses the metadata of an identity provider, as [saml.ParseIdentityProviderMetadata] does: an
// EntityDescriptor, or an EntitiesDescriptor that has one with an IDPSSODescriptor. Metadata with several identity
// providers needs MetadataOptions.EntityID, and metadata that has expired is refused.
func ParseMetadata(data []byte, opts MetadataOptions) (*saml.EntityDescriptor, error) {
	return saml.ParseIdentityProviderMetadata(data, opts)
}

// These are variables so that they can be changed by tests.
var (
	// maxMetadataSize limits the size of fetched metadata, and allows for large federations.
	maxMetadataSize int64 = 256 * 1024 * 1024
	// defaultFetchMetadataTimeout is used if httpClient is nil.
	defaultFetchMetadataTimeout = 30 * time.Second
)

// FetchMetadata returns the metadata of an identity provider from a URL, once. It accepts what ParseMetadata does. A
// service provider refuses metadata once its validUntil has passed, so one that runs for longer than that uses a
// [saml.IdentityProviderMetadataResolver] as Options.IDPMetadataProvider instead, which refreshes the metadata.
//
// The metadata decides which keys are trusted, so it must be authenticated. Without a Verifier in opts that is for the
// certificate of the server, so metadataURL, and every URL that it redirects to, must be https (SAML2Int SDP-MD02).
// With one, http is allowed. Redirects are otherwise followed according to httpClient, including to other hosts, and
// its CheckRedirect can restrict them.
//
// The server has 30 seconds to answer if httpClient is nil, and otherwise [saml.DefaultMetadataFetchTimeout], or less if
// httpClient or ctx has a shorter timeout.
func FetchMetadata(ctx context.Context, httpClient *http.Client, metadataURL url.URL, opts MetadataOptions) (*saml.EntityDescriptor, error) {
	var timeout time.Duration
	if httpClient == nil {
		timeout = defaultFetchMetadataTimeout
	}

	var clock saml.MetadataClock
	if opts.Clock != nil {
		clock = metadataClock{opts.Clock}
	}

	resolver, err := saml.NewIdentityProviderMetadataResolver(saml.IdentityProviderMetadataResolverOptions{
		URL:          metadataURL.String(),
		EntityID:     opts.EntityID,
		Verifier:     opts.Verifier,
		MaxValidity:  opts.MaxValidity,
		MaxClockSkew: opts.MaxClockSkew,
		Clock:        clock,
		HTTPClient:   httpClient,
		FetchTimeout: timeout,
		MaxSize:      maxMetadataSize,
	})
	if err != nil {
		return nil, err
	}

	if err = resolver.Refresh(ctx); err != nil {
		return nil, err
	}

	return resolver.IdentityProviderMetadata()
}
