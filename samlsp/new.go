// Package samlsp provides helpers that can be used to protect web services using SAML.
package samlsp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

// Options represents the parameters for creating a new middleware.
type Options struct {
	EntityID              string
	URL                   url.URL
	Key                   crypto.Signer
	Certificate           *x509.Certificate
	Intermediates         []*x509.Certificate
	HTTPClient            *http.Client
	AllowIDPInitiated     bool
	DefaultRedirectURI    string
	IDPMetadata           *saml.EntityDescriptor
	SignRequest           bool
	UseArtifactResponse   bool
	ForceAuthn            bool // TODO(ross): this should be *bool.
	RequestedAuthnContext *saml.RequestedAuthnContext
	CookieSameSite        http.SameSite
	CookieName            string
	RelayStateFunc        func(w http.ResponseWriter, r *http.Request) string

	// LogoutBindings sets saml.ServiceProvider.LogoutBindings, the bindings that the metadata lists the single logout
	// endpoint for. Defaults to saml.HTTPRedirectBinding, saml.HTTPPostBinding and saml.SOAPBinding. An empty slice that
	// isn't nil lists none, and the endpoint is then not served. Set it without saml.SOAPBinding if the session provider
	// can only end the session of the browser.
	LogoutBindings []string

	// LogoutRedirectURI is where the user is redirected to after Middleware.HandleStartLogout. Defaults to
	// DefaultRedirectURI.
	LogoutRedirectURI string

	// SessionRevocationStore records the sessions that a logout ended, for the default session provider. Defaults to a
	// MemorySessionRevocationStore, which is private to the session provider that is made: a service provider that runs as
	// several instances must set a store that they share.
	SessionRevocationStore SessionRevocationStore

	// IDPMetadataProvider sets saml.ServiceProvider.IDPMetadataProvider, which gives the metadata of the identity
	// provider in place of IDPMetadata. A saml.IdentityProviderMetadataResolver is one, which keeps it fresh: metadata
	// is refused once its validUntil has passed.
	IDPMetadataProvider saml.IdentityProviderMetadataProvider

	// AllowExpiredIDPMetadata sets saml.ServiceProvider.AllowExpiredIDPMetadata, which uses the metadata of the identity
	// provider also after its validUntil, and so keeps trusting keys that may have been withdrawn.
	AllowExpiredIDPMetadata bool

	// EncryptNameID sets saml.ServiceProvider.EncryptNameID, which requests that the identity provider sends the
	// name identifier as an EncryptedID, and sends it as one in a LogoutRequest.
	EncryptNameID bool

	// EncryptionCertificate and EncryptionKey set the saml.ServiceProvider fields of the same name, the key pair that
	// the identity provider encrypts to. If they are nil, Certificate and Key are used. Key is always what requests,
	// and the session and tracked request cookies, are signed with.
	EncryptionCertificate *x509.Certificate
	EncryptionKey         crypto.PrivateKey

	// DecryptionKeys sets saml.ServiceProvider.DecryptionKeys, further key pairs which are decrypted with but which the
	// metadata doesn't publish, so that the encryption key can be changed without downtime.
	DecryptionKeys []saml.DecryptionKey

	// MaxClockSkew sets saml.ServiceProvider.MaxClockSkew, how far the clock of the identity provider may be behind or
	// ahead. Zero means three minutes, and a negative value means none.
	MaxClockSkew time.Duration

	// MaxIssueDelay sets saml.ServiceProvider.MaxIssueDelay, how long after it was issued a message or an assertion of
	// the identity provider is accepted. It is also how long a user has to log in, as it is the MaxAge of the default
	// RequestTracker. Defaults to saml.DefaultMaxIssueDelay.
	MaxIssueDelay time.Duration

	// Clock sets saml.ServiceProvider.Clock, and the Clock of the default session and tracked request codecs. If it is
	// nil, the time is that of the system.
	Clock saml.Clock

	// ReplayStore sets saml.ServiceProvider.ReplayStore, which records the assertions that were accepted and the
	// artifacts that were received, so that each is used once. Defaults to a saml.MemoryReplayStore, which is private to the service provider that is made: one
	// that runs as several instances must set a store that they share.
	ReplayStore saml.ReplayStore

	// IDPArtifactSourceID sets the saml.ServiceProvider field of the same name, for an identity provider whose artifacts
	// don't have the recommended SourceID.
	IDPArtifactSourceID *[20]byte

	// AllowInsecureArtifactResolution sets the saml.ServiceProvider field of the same name, which allows artifacts to be
	// resolved over plain http.
	AllowInsecureArtifactResolution bool

	// AllowLongRelayState sets the saml.ServiceProvider field of the same name, which allows RelayStateFunc to return more
	// than saml.MaxRelayStateLength bytes.
	AllowLongRelayState bool

	// IgnoreSigningCertificateValidityPeriod sets the saml.ServiceProvider field of the same name, which accepts a
	// signature of the identity provider even if its signing certificate is expired or not yet valid.
	IgnoreSigningCertificateValidityPeriod bool
}

// defaultMaxClockSkew is the clock skew that saml.ServiceProvider allows when its MaxClockSkew is zero.
const defaultMaxClockSkew = 3 * time.Minute

func getDefaultSigningMethod(signer crypto.Signer) jose.SignatureAlgorithm {
	if signer != nil {
		if public, ok := signer.Public().(*ecdsa.PublicKey); ok {
			switch public.Curve.Params().BitSize {
			case 384:
				return jose.ES384
			case 521:
				return jose.ES512
			default:
				return jose.ES256
			}
		}
	}

	return jose.RS256
}

// DefaultSessionCodec returns the default SessionCodec for the provided options,
// a JWTSessionCodec configured to issue signed tokens.
func DefaultSessionCodec(opts Options) JWTSessionCodec {
	return JWTSessionCodec{
		SigningMethod: getDefaultSigningMethod(opts.Key),
		Audience:      opts.URL.String(),
		Issuer:        opts.URL.String(),
		MaxAge:        defaultSessionMaxAge,
		Key:           opts.Key,
		Clock:         opts.Clock,
	}
}

// DefaultSessionProvider returns the default SessionProvider for the provided options,
// a CookieSessionProvider configured to store sessions in a cookie.
func DefaultSessionProvider(opts Options) CookieSessionProvider {
	cookieName := opts.CookieName
	if cookieName == "" {
		cookieName = defaultSessionCookieName
	}

	revocations := opts.SessionRevocationStore
	if revocations == nil {
		store := NewMemorySessionRevocationStore(0)
		store.Clock = opts.Clock
		revocations = store
	}

	return CookieSessionProvider{
		Name:            cookieName,
		Domain:          opts.URL.Host,
		MaxAge:          defaultSessionMaxAge,
		HTTPOnly:        true,
		Secure:          opts.URL.Scheme == "https",
		SameSite:        opts.CookieSameSite,
		Codec:           DefaultSessionCodec(opts),
		Revocations:     revocations,
		MaxAssertionAge: maxAssertionAge(opts),
		Clock:           opts.Clock,
	}
}

// maxAssertionAge returns how long after it is issued an assertion is accepted at most: the maxIssueDelay, with the clock
// skew at both ends.
func maxAssertionAge(opts Options) time.Duration {
	skew := opts.MaxClockSkew

	switch {
	case skew == 0:
		skew = defaultMaxClockSkew
	case skew < 0:
		skew = 0
	}

	return maxIssueDelay(opts) + 2*skew
}

// maxIssueDelay returns the MaxIssueDelay of the options, or the default if it is not set.
func maxIssueDelay(opts Options) time.Duration {
	if opts.MaxIssueDelay == 0 {
		return saml.DefaultMaxIssueDelay
	}

	return opts.MaxIssueDelay
}

// DefaultTrackedRequestCodec returns a new TrackedRequestCodec for the provided
// options, a JWTTrackedRequestCodec that uses a JWT to encode TrackedRequests.
func DefaultTrackedRequestCodec(opts Options) JWTTrackedRequestCodec {
	return JWTTrackedRequestCodec{
		SigningMethod: getDefaultSigningMethod(opts.Key),
		Audience:      opts.URL.String(),
		Issuer:        opts.URL.String(),
		MaxAge:        maxIssueDelay(opts),
		Key:           opts.Key,
		Clock:         opts.Clock,
	}
}

// DefaultRequestTracker returns a new RequestTracker for the provided options,
// a CookieRequestTracker which uses cookies to track pending requests.
func DefaultRequestTracker(opts Options, serviceProvider *saml.ServiceProvider) CookieRequestTracker {
	return CookieRequestTracker{
		ServiceProvider: serviceProvider,
		NamePrefix:      "saml_",
		Codec:           DefaultTrackedRequestCodec(opts),
		MaxAge:          maxIssueDelay(opts),
		RelayStateFunc:  opts.RelayStateFunc,
		SameSite:        opts.CookieSameSite,
	}
}

// DefaultLogoutRequestTracker returns the default tracker of the LogoutRequests of Middleware.HandleStartLogout for the
// provided options, a CookieRequestTracker whose cookies are for the path of the SloURL of serviceProvider. It doesn't use
// RelayStateFunc, as a user returns from a logout to LogoutRedirectURI.
func DefaultLogoutRequestTracker(opts Options, serviceProvider *saml.ServiceProvider) CookieRequestTracker {
	return CookieRequestTracker{
		ServiceProvider: serviceProvider,
		NamePrefix:      "samlslo_",
		Codec:           DefaultTrackedRequestCodec(opts),
		MaxAge:          maxIssueDelay(opts),
		SameSite:        opts.CookieSameSite,
		Path:            serviceProvider.SloURL.Path,
	}
}

// DefaultServiceProvider returns the default saml.ServiceProvider for the provided
// options.
func DefaultServiceProvider(opts Options) saml.ServiceProvider {
	metadataURL := opts.URL.ResolveReference(&url.URL{Path: "saml/metadata"})
	acsURL := opts.URL.ResolveReference(&url.URL{Path: "saml/acs"})
	sloURL := opts.URL.ResolveReference(&url.URL{Path: "saml/slo"})

	var forceAuthn *bool
	if opts.ForceAuthn {
		forceAuthn = &opts.ForceAuthn
	}

	signatureMethod := defaultSigningMethodForKey(opts.Key)
	if !opts.SignRequest {
		signatureMethod = ""
	}

	if opts.DefaultRedirectURI == "" {
		opts.DefaultRedirectURI = "/"
	}

	if opts.LogoutBindings == nil {
		// SAML2Int §3.2.1 and §3.2.2 require HTTP-Redirect. It is first as the cookies of a SameSite=Lax session, and of the
		// tracked request, aren't sent with a cross-site POST.
		opts.LogoutBindings = []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding, saml.SOAPBinding}
	}

	return saml.ServiceProvider{
		EntityID:                opts.EntityID,
		Key:                     opts.Key,
		Certificate:             opts.Certificate,
		HTTPClient:              opts.HTTPClient,
		Intermediates:           opts.Intermediates,
		MetadataURL:             *metadataURL,
		AcsURL:                  *acsURL,
		SloURL:                  *sloURL,
		IDPMetadata:             opts.IDPMetadata,
		IDPMetadataProvider:     opts.IDPMetadataProvider,
		AllowExpiredIDPMetadata: opts.AllowExpiredIDPMetadata,
		ForceAuthn:              forceAuthn,
		RequestedAuthnContext:   opts.RequestedAuthnContext,
		SignatureMethod:         signatureMethod,
		AllowIDPInitiated:       opts.AllowIDPInitiated,
		DefaultRedirectURI:      opts.DefaultRedirectURI,
		LogoutBindings:          opts.LogoutBindings,
		EncryptNameID:           opts.EncryptNameID,
		EncryptionCertificate:   opts.EncryptionCertificate,
		EncryptionKey:           opts.EncryptionKey,
		DecryptionKeys:          opts.DecryptionKeys,
		MaxClockSkew:            opts.MaxClockSkew,
		MaxIssueDelay:           opts.MaxIssueDelay,
		Clock:                   opts.Clock,
		ReplayStore:             opts.ReplayStore,

		IDPArtifactSourceID:                    opts.IDPArtifactSourceID,
		AllowInsecureArtifactResolution:        opts.AllowInsecureArtifactResolution,
		AllowLongRelayState:                    opts.AllowLongRelayState,
		IgnoreSigningCertificateValidityPeriod: opts.IgnoreSigningCertificateValidityPeriod,
	}
}

func defaultSigningMethodForKey(key crypto.Signer) string {
	if key == nil {
		return ""
	}

	switch public := key.Public().(type) {
	case *rsa.PublicKey:
		return dsig.RSASHA256SignatureMethod
	case *ecdsa.PublicKey:
		return dsig.DefaultECDSASignatureMethod(public)
	default:
		panic(fmt.Sprintf("programming error: unsupported key type %T", key))
	}
}

// DefaultAssertionHandler returns the default AssertionHandler for the provided options,
// a NopAssertionHandler configured to do nothing.
func DefaultAssertionHandler(_ Options) NopAssertionHandler {
	return NopAssertionHandler{}
}

// New creates a new Middleware with the default providers for the
// given options.
//
// You can customize the behavior of the middleware in more detail by
// replacing and/or changing Session, RequestTracker, and ServiceProvider
// in the returned Middleware.
//
// It returns the error of [saml.ServiceProvider.CheckEncryptionKeys] if the
// encryption keys are not valid.
func New(opts Options) (*Middleware, error) {
	m := &Middleware{
		ServiceProvider:  DefaultServiceProvider(opts),
		Binding:          "",
		ResponseBinding:  saml.HTTPPostBinding,
		OnError:          DefaultOnError,
		Session:          DefaultSessionProvider(opts),
		AssertionHandler: DefaultAssertionHandler(opts),

		LogoutRedirectURI: opts.LogoutRedirectURI,
	}

	if err := m.ServiceProvider.CheckEncryptionKeys(); err != nil {
		return nil, err
	}

	m.RequestTracker = DefaultRequestTracker(opts, &m.ServiceProvider)

	m.LogoutRequestTracker = DefaultLogoutRequestTracker(opts, &m.ServiceProvider)
	if opts.UseArtifactResponse {
		m.ResponseBinding = saml.HTTPArtifactBinding
	}

	return m, nil
}
