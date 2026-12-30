// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/rsakey"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/samlsp"
)

// Options represents the parameters for creating a new middleware.
type Options struct {
	EntityID      string
	URL           url.URL
	Key           crypto.Signer
	Certificate   *x509.Certificate
	Intermediates []*x509.Certificate

	// AdditionalSigningCertificates sets the saml.ServiceProvider field of the same name, which are published for signing
	// after Certificate, for a change of Key without downtime.
	AdditionalSigningCertificates []*x509.Certificate

	HTTPClient         *http.Client // The saml.ServiceProvider field of the same name. Nil only connects to public addresses.
	AllowIDPInitiated  bool
	DefaultRedirectURI string
	IDPMetadata        *saml.EntityDescriptor

	UseArtifactResponse   bool
	ForceAuthn            bool // TODO(ross): this should be *bool.
	RequestedAuthnContext *saml.RequestedAuthnContext
	CookieName            string
	RelayStateFunc        func(w http.ResponseWriter, r *http.Request) string

	// CookieSameSite is the SameSite attribute of the session cookie and of the cookies that track a login or a logout. If
	// it is zero, the session cookie has none, and the others have None over https: with Lax or Strict, browsers leave them
	// off the cross-site POST that the identity provider sends the response with, which is then refused.
	CookieSameSite http.SameSite

	// CookieDomain shares the session cookie with every host of a domain, such as example.com for a URL at
	// app.example.com. Whichever service runs on one of them receives the sessions of the users, and can use them. If it is
	// empty, browsers send the cookie to the host of URL alone.
	CookieDomain string

	// MaxAuthnAge sets saml.ServiceProvider.MaxAuthnAge, how long ago the user may have authenticated at the identity
	// provider. Zero means MaxIssueDelay when ForceAuthn is set, and otherwise no limit.
	MaxAuthnAge time.Duration

	// AuthnContextEnforcer sets saml.ServiceProvider.AuthnContextEnforcer, which decides whether an assertion satisfies
	// RequestedAuthnContext. Defaults to a saml.DefaultAuthnContextEnforcer, which needs a Strength for the minimum and
	// better comparisons to accept a stronger context than those listed.
	AuthnContextEnforcer saml.AuthnContextEnforcer

	// LogoutBindings sets saml.ServiceProvider.LogoutBindings, the bindings that the metadata lists the single logout
	// endpoint for. Defaults to saml.HTTPRedirectBinding, saml.HTTPPostBinding, saml.HTTPPostSimpleSignBinding and
	// saml.SOAPBinding. An empty slice that isn't nil lists none, and the endpoint is then not served. Set it without
	// saml.SOAPBinding if the session provider can only end the session of the browser.
	LogoutBindings []string

	// LogoutRedirectURI is where the user is redirected to after Middleware.HandleStartLogout. Defaults to
	// DefaultRedirectURI.
	LogoutRedirectURI string

	// LogoutPostOnly sets the Middleware field of the same name, which has HandleStartLogout refuse a request that isn't a
	// POST. It is off by default, as an application may log out with a link.
	LogoutPostOnly bool

	// SessionRevocationStore records the sessions that a logout ended, for the default session provider. Defaults to a
	// MemorySessionRevocationStore, which is private to the session provider that is made: a service provider that runs as
	// several instances must set a store that they share.
	SessionRevocationStore SessionRevocationStore

	// IDPMetadataProvider sets saml.ServiceProvider.IDPMetadataProvider, which gives the metadata of the identity
	// provider in place of IDPMetadata. A saml.IdentityProviderMetadataResolver is one, which keeps it fresh: metadata
	// is refused once its validUntil has passed.
	IDPMetadataProvider samlsp.IdentityProviderMetadataProvider

	// AllowExpiredIDPMetadata sets saml.ServiceProvider.AllowExpiredIDPMetadata, which uses the metadata of the identity
	// provider also after its validUntil, and so keeps trusting keys that may have been withdrawn.
	AllowExpiredIDPMetadata bool

	// EncryptNameID sets saml.ServiceProvider.EncryptNameID, which requests that the identity provider sends the
	// name identifier as an EncryptedID, and sends it as one in a LogoutRequest.
	EncryptNameID bool

	// AllowPlaintextNameID sets saml.ServiceProvider.AllowPlaintextNameID, which accepts a name identifier that is not
	// encrypted although EncryptNameID is set. See the warning there.
	AllowPlaintextNameID bool

	// EncryptionCertificate and EncryptionKey set the saml.ServiceProvider fields of the same name, the key pair that
	// the identity provider encrypts to. If they are nil, Certificate and Key are used. Key is always what requests
	// are signed with, and the session and tracked request cookies too unless there is a SessionKey.
	EncryptionCertificate *x509.Certificate
	EncryptionKey         crypto.PrivateKey

	// DecryptionKeys sets saml.ServiceProvider.DecryptionKeys, further key pairs which are decrypted with but which the
	// metadata doesn't publish, so that the encryption key can be changed without downtime.
	DecryptionKeys []saml.DecryptionKey

	// MaxClockSkew sets saml.ServiceProvider.MaxClockSkew, how far the clock of the identity provider may be behind or
	// ahead. Zero means three minutes, and a negative value means none.
	MaxClockSkew time.Duration

	// MaxIssueDelay sets saml.ServiceProvider.MaxIssueDelay, how long after it was issued a message or an assertion of
	// the identity provider is accepted. Defaults to saml.DefaultMaxIssueDelay.
	MaxIssueDelay time.Duration

	// TrackedRequestMaxAge is how long the user has to log in, or to log out, at the identity provider, for the default
	// request trackers. A response that arrives later is refused, as its request is no longer known. Defaults to
	// DefaultTrackedRequestMaxAge, or to MaxIssueDelay if that is longer.
	TrackedRequestMaxAge time.Duration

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

	// AllowInsecureIdentityProviderEndpoints sets the saml.ServiceProvider field of the same name, which allows a user to
	// be sent to the identity provider over plain http.
	AllowInsecureIdentityProviderEndpoints bool

	// AllowLongRelayState sets the saml.ServiceProvider field of the same name, which allows RelayStateFunc to return more
	// than saml.MaxRelayStateLength bytes.
	AllowLongRelayState bool

	// IgnoreSessionNotOnOrAfter is [samlsp.Config.IgnoreSessionNotOnOrAfter], and
	// [JWTSessionCodec.IgnoreSessionNotOnOrAfter] of the default session provider. It departs
	// from SAMLProf §4.1.4.3, which recommends that a session ends when the identity provider says that it does.
	IgnoreSessionNotOnOrAfter bool

	// MinimumSigningRSAKeySize is [samlsp.Config.MinimumSigningRSAKeySize]. A lower one than the default departs from
	// SAML2Int SDP-MD06.
	MinimumSigningRSAKeySize int

	// SendUnsignedAuthnRequests is [saml.ServiceProvider.SendUnsignedAuthnRequests]. It departs from SAMLCore §3.4.1, which
	// recommends a signature.
	SendUnsignedAuthnRequests bool

	// AllowUnsignedLogoutResponse sets the saml.ServiceProvider field of the same name, which accepts a LogoutResponse that
	// isn't signed, against the profile.
	AllowUnsignedLogoutResponse bool

	// AllowMissingResponseIssuer sets the saml.ServiceProvider field of the same name, which accepts a Response without an
	// Issuer that must have one, against the profile.
	AllowMissingResponseIssuer bool

	// AcceptDERSignatures sets the saml.ServiceProvider field of the same name, which accepts ECDSA signatures in DER.
	AcceptDERSignatures bool

	// MetadataPath, AcsPath and SloPath are the paths that the middleware serves the metadata, the AssertionConsumerService
	// and the SingleLogoutService at. Each is relative to URL, or replaces its path if it begins with a slash, and they must
	// differ. AcsPath and SloPath must not have a semicolon, which the path of a cookie can't have. They default to
	// saml/metadata, saml/acs and saml/slo. The URL of the metadata is also the entity ID if EntityID is empty, so
	// MetadataPath then changes what the identity provider knows the service provider by.
	MetadataPath string
	AcsPath      string
	SloPath      string

	// SessionKey signs the cookies of the default session and tracked request codecs in place of Key. With a key of its own
	// for what only this service provider reads, Key can be changed, or kept in a hardware security module, without an
	// effect on sessions, and whoever has SessionKey can't sign SAML messages. It is an RSA, ECDSA or Ed25519 key. Changing
	// it ends every session and every login that is in progress.
	SessionKey crypto.Signer

	// SignatureMethod sets the samlsp.Config field of the same name, the algorithm that Key signs SAML messages with. An
	// ML-DSA key needs it, and a SessionKey, as it can't sign the cookies.
	SignatureMethod string

	// AssertionConsumerBindings sets the saml.ServiceProvider field of the same name, the bindings that a response is
	// accepted on and that the metadata lists. Empty means saml.HTTPPostBinding, saml.HTTPArtifactBinding and
	// saml.HTTPPostSimpleSignBinding. A response is requested on saml.HTTPArtifactBinding with UseArtifactResponse, which
	// must be here then, and otherwise on saml.HTTPPostBinding, or the first one here if that isn't.
	AssertionConsumerBindings []string

	// RequestAcsByIndex sets the saml.ServiceProvider field of the same name, which requests the response at the index that
	// the metadata of the service provider gives its AssertionConsumerService, instead of at its URL.
	RequestAcsByIndex bool

	// ScriptNonce sets the saml.ServiceProvider field of the same name, which returns the nonce for the script of a page that
	// posts a message to the identity provider.
	ScriptNonce func(r *http.Request) string

	// IgnoreSigningCertificateValidityPeriod sets the saml.ServiceProvider field of the same name, which accepts a
	// signature of the identity provider even if its signing certificate is expired or not yet valid.
	IgnoreSigningCertificateValidityPeriod bool
}

func getDefaultSigningMethod(signer crypto.Signer) jose.SignatureAlgorithm {
	if samlcore.IsNilPrivateKey(signer) {
		return jose.RS256
	}

	switch public := signer.Public().(type) {
	case *ecdsa.PublicKey:
		switch public.Curve.Params().BitSize {
		case 384:
			return jose.ES384
		case 521:
			return jose.ES512
		default:
			return jose.ES256
		}
	case ed25519.PublicKey:
		return jose.EdDSA
	}

	return jose.RS256
}

// cookieKey returns the key that signs the session and tracked request cookies: SessionKey, or else Key.
func cookieKey(opts Options) crypto.Signer {
	if opts.SessionKey != nil {
		return opts.SessionKey
	}

	return opts.Key
}

// checkKeys returns an error if a key is missing: the one that signs the cookies, or that of Certificate. It also does if
// the cookies can't be signed with the former. CheckSigningKey of the service provider checks the latter. A key that failed
// to load can be a typed nil, which is not nil as an interface and panics when it is used.
func checkKeys(opts Options) error {
	switch noKey := samlcore.IsNilPrivateKey(opts.Key); {
	case opts.SessionKey != nil && samlcore.IsNilPrivateKey(opts.SessionKey):
		return fmt.Errorf("saml: Options.SessionKey is a nil %T", opts.SessionKey)
	case noKey && opts.SessionKey == nil:
		return errors.New("saml: Options.Key is not set, and neither is a SessionKey to sign the cookies with")
	case noKey && opts.Certificate != nil:
		return errors.New("saml: Options.Certificate is set without its Key")
	}

	switch public := cookieKey(opts).Public().(type) {
	case *rsa.PublicKey:
		return rsakey.Check(public)
	case ed25519.PublicKey:
		return nil
	case *ecdsa.PublicKey:
		// RFC 7518 §3.4 has no algorithm for another curve.
		if curve := public.Curve; curve == elliptic.P256() || curve == elliptic.P384() || curve == elliptic.P521() {
			return nil
		}

		return errors.New("saml: the key that signs the cookies is not on P-256, P-384 or P-521: set another Options.SessionKey")
	default:
		return fmt.Errorf("saml: the key that signs the cookies has a %T, which is not an RSA, ECDSA or Ed25519 key: set another Options.SessionKey", public)
	}
}

// checkSessionCookie returns an error if browsers would drop the session cookie, and a login would then never end: if its
// name isn't a token, or starts with a prefix that the other attributes don't allow (RFC 6265bis §4.1.3, and
// draft-ietf-httpbis-layered-cookies §4.1.3 for __Http-). Browsers ignore the case of a prefix.
func checkSessionCookie(opts Options) error {
	if opts.CookieName == "" {
		return nil
	}

	if err := (&http.Cookie{Name: opts.CookieName}).Valid(); err != nil { //nolint:gosec // It is only checked.
		return fmt.Errorf("saml: Options.CookieName is %q: %w", opts.CookieName, err)
	}

	name := strings.ToLower(opts.CookieName)
	host := strings.HasPrefix(name, "__host-")

	switch {
	case host && opts.CookieDomain != "":
		return fmt.Errorf("saml: Options.CookieName is %q, and browsers refuse a cookie with that prefix and a CookieDomain", opts.CookieName)
	case (host || strings.HasPrefix(name, "__secure-") || strings.HasPrefix(name, "__http-")) && opts.URL.Scheme != "https":
		return fmt.Errorf("saml: Options.CookieName is %q, and browsers refuse a cookie with that prefix from a URL that isn't https", opts.CookieName)
	default:
		return nil
	}
}

// endpointURL returns the URL of the endpoint at path, or at defaultPath if it is empty.
func endpointURL(opts Options, path, defaultPath string) url.URL {
	if path == "" {
		path = defaultPath
	}

	return *opts.URL.ResolveReference(&url.URL{Path: path})
}

// DefaultSessionCodec returns the default SessionCodec for the provided options,
// a JWTSessionCodec configured to issue signed tokens for serviceProvider.
func DefaultSessionCodec(opts Options, serviceProvider *samlsp.Provider) JWTSessionCodec {
	return JWTSessionCodec{
		SigningMethod: getDefaultSigningMethod(cookieKey(opts)),
		Audience:      opts.URL.String(),
		Issuer:        opts.URL.String(),
		MaxAge:        defaultSessionMaxAge,
		Key:           cookieKey(opts),
		Clock:         opts.Clock,

		ServiceProvider:           serviceProvider,
		IgnoreSessionNotOnOrAfter: opts.IgnoreSessionNotOnOrAfter,
	}
}

// DefaultSessionProvider returns the default SessionProvider for the provided options,
// a CookieSessionProvider configured to store the sessions of serviceProvider in a cookie.
func DefaultSessionProvider(opts Options, serviceProvider *samlsp.Provider) CookieSessionProvider {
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
		Domain:          opts.CookieDomain,
		MaxAge:          defaultSessionMaxAge,
		HTTPOnly:        true,
		Secure:          opts.URL.Scheme == "https",
		SameSite:        opts.CookieSameSite,
		Codec:           DefaultSessionCodec(opts, serviceProvider),
		ServiceProvider: serviceProvider,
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

// trackedRequestMaxAge returns the TrackedRequestMaxAge of the options, or the default if it is not set.
func trackedRequestMaxAge(opts Options) time.Duration {
	if opts.TrackedRequestMaxAge == 0 {
		return max(DefaultTrackedRequestMaxAge, maxIssueDelay(opts))
	}

	return opts.TrackedRequestMaxAge
}

// DefaultTrackedRequestCodec returns a new TrackedRequestCodec for the provided
// options, a JWTTrackedRequestCodec that uses a JWT to encode TrackedRequests.
func DefaultTrackedRequestCodec(opts Options) JWTTrackedRequestCodec {
	return JWTTrackedRequestCodec{
		SigningMethod: getDefaultSigningMethod(cookieKey(opts)),
		Audience:      opts.URL.String(),
		Issuer:        opts.URL.String(),
		MaxAge:        trackedRequestMaxAge(opts),
		Key:           cookieKey(opts),
		Clock:         opts.Clock,
	}
}

// DefaultRequestTracker returns a new RequestTracker for the provided options,
// a CookieRequestTracker which uses cookies to track pending requests.
func DefaultRequestTracker(opts Options, serviceProvider *samlsp.Provider) CookieRequestTracker {
	return CookieRequestTracker{
		ServiceProvider: serviceProvider,
		NamePrefix:      "saml_",
		Codec:           DefaultTrackedRequestCodec(opts),
		MaxAge:          trackedRequestMaxAge(opts),
		RelayStateFunc:  opts.RelayStateFunc,
		SameSite:        opts.CookieSameSite,
	}
}

// DefaultLogoutRequestTracker returns the default tracker of the LogoutRequests of Middleware.HandleStartLogout for the
// provided options, a CookieRequestTracker whose cookies are for the path of the SloURL that serviceProvider has for the
// request. It doesn't use RelayStateFunc, as a user returns from a logout to LogoutRedirectURI.
func DefaultLogoutRequestTracker(opts Options, serviceProvider *samlsp.Provider) CookieRequestTracker {
	return CookieRequestTracker{
		ServiceProvider: serviceProvider,
		NamePrefix:      "samlslo_",
		Codec:           DefaultTrackedRequestCodec(opts),
		MaxAge:          trackedRequestMaxAge(opts),
		SameSite:        opts.CookieSameSite,
		logout:          true,
	}
}

// DefaultServiceProvider returns the default saml.ServiceProvider for the provided
// options.
func DefaultServiceProvider(opts Options) samlsp.Provider {
	var forceAuthn *bool
	if opts.ForceAuthn {
		forceAuthn = &opts.ForceAuthn
	}

	if opts.DefaultRedirectURI == "" {
		opts.DefaultRedirectURI = "/"
	}

	if opts.LogoutBindings == nil {
		// SAML2Int §3.2.1 and §3.2.2 require HTTP-Redirect. It is first as the cookie of a SameSite=Lax session isn't sent
		// with a cross-site POST.
		opts.LogoutBindings = []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding, saml.HTTPPostSimpleSignBinding, saml.SOAPBinding}
	}

	return samlsp.Provider{Store: &samlsp.Store{
		IDPMetadata:         opts.IDPMetadata,
		IDPMetadataProvider: opts.IDPMetadataProvider,
		ReplayStore:         opts.ReplayStore,
	}, Config: &samlsp.Config{
		EntityID:                               opts.EntityID,
		Key:                                    opts.Key,
		Certificate:                            opts.Certificate,
		SignatureMethod:                        opts.SignatureMethod,
		HTTPClient:                             opts.HTTPClient,
		Intermediates:                          opts.Intermediates,
		AdditionalSigningCertificates:          opts.AdditionalSigningCertificates,
		MetadataURL:                            endpointURL(opts, opts.MetadataPath, "saml/metadata"),
		AcsURL:                                 endpointURL(opts, opts.AcsPath, "saml/acs"),
		SloURL:                                 endpointURL(opts, opts.SloPath, "saml/slo"),
		AllowExpiredIDPMetadata:                opts.AllowExpiredIDPMetadata,
		ForceAuthn:                             forceAuthn,
		MaxAuthnAge:                            opts.MaxAuthnAge,
		IgnoreSessionNotOnOrAfter:              opts.IgnoreSessionNotOnOrAfter,
		RequestedAuthnContext:                  opts.RequestedAuthnContext,
		AuthnContextEnforcer:                   opts.AuthnContextEnforcer,
		AllowIDPInitiated:                      opts.AllowIDPInitiated,
		DefaultRedirectURI:                     opts.DefaultRedirectURI,
		LogoutBindings:                         opts.LogoutBindings,
		EncryptNameID:                          opts.EncryptNameID,
		AllowPlaintextNameID:                   opts.AllowPlaintextNameID,
		EncryptionCertificate:                  opts.EncryptionCertificate,
		EncryptionKey:                          opts.EncryptionKey,
		DecryptionKeys:                         opts.DecryptionKeys,
		MaxClockSkew:                           opts.MaxClockSkew,
		MaxIssueDelay:                          opts.MaxIssueDelay,
		Clock:                                  opts.Clock,
		AssertionConsumerBindings:              opts.AssertionConsumerBindings,
		RequestAcsByIndex:                      opts.RequestAcsByIndex,
		ScriptNonce:                            opts.ScriptNonce,
		IDPArtifactSourceID:                    opts.IDPArtifactSourceID,
		AllowInsecureArtifactResolution:        opts.AllowInsecureArtifactResolution,
		AllowInsecureIdentityProviderEndpoints: opts.AllowInsecureIdentityProviderEndpoints,
		AllowLongRelayState:                    opts.AllowLongRelayState,
		MinimumSigningRSAKeySize:               opts.MinimumSigningRSAKeySize,
		SendUnsignedAuthnRequests:              opts.SendUnsignedAuthnRequests,
		AllowUnsignedLogoutResponse:            opts.AllowUnsignedLogoutResponse,
		AllowMissingResponseIssuer:             opts.AllowMissingResponseIssuer,
		AcceptDERSignatures:                    opts.AcceptDERSignatures,
		IgnoreSigningCertificateValidityPeriod: opts.IgnoreSigningCertificateValidityPeriod,
	}}
}

// DefaultAssertionHandler returns the default AssertionHandler for the provided options,
// a NopAssertionHandler configured to do nothing.
func DefaultAssertionHandler(_ Options) NopAssertionHandler {
	return NopAssertionHandler{}
}

// New creates a new Middleware with the default providers for the
// given options.
//
// You can customize the behavior of the middleware in more detail by replacing and/or changing Session, RequestTracker,
// and samlsp.Provider in the returned Middleware.
//
// It returns an error if there is no key that can sign the cookies, or a certificate without its key, if two endpoints
// have the same path, if that of the ACS or the single logout endpoint has a semicolon, or if browsers would drop a
// cookie with the CookieName. It also returns those of
// [samlsp.Provider.CheckSigningKey], [samlsp.Provider.CheckEncryptionKeys] and
// [samlsp.Provider.CheckAssertionConsumerBindings].
func New(opts Options) (*Middleware, error) {
	if err := checkKeys(opts); err != nil {
		return nil, err
	}

	if err := checkSessionCookie(opts); err != nil {
		return nil, err
	}

	// The configuration is the samlsp.Config that is made here, which is the same for every context.
	ctx := context.Background()

	m := &Middleware{
		ServiceProvider:  DefaultServiceProvider(opts),
		Binding:          "",
		ResponseBinding:  saml.HTTPPostBinding,
		OnError:          DefaultOnError,
		AssertionHandler: DefaultAssertionHandler(opts),

		LogoutRedirectURI: opts.LogoutRedirectURI,
		LogoutPostOnly:    opts.LogoutPostOnly,
	}

	if err := m.ServiceProvider.CheckSigningKey(ctx); err != nil {
		return nil, err
	}

	if err := m.ServiceProvider.CheckEncryptionKeys(ctx); err != nil {
		return nil, err
	}

	if err := m.ServiceProvider.CheckAssertionConsumerBindings(ctx); err != nil {
		return nil, err
	}

	metadataPath, acsPath, sloPath := m.ServiceProvider.Config.GetMetadataURL(ctx).Path, m.ServiceProvider.Config.GetAcsURL(ctx).Path, m.ServiceProvider.Config.GetSloURL(ctx).Path
	if metadataPath == acsPath || metadataPath == sloPath || acsPath == sloPath {
		return nil, fmt.Errorf("saml: the paths of the metadata, the AssertionConsumerService and the SingleLogoutService must differ: %q, %q and %q", metadataPath, acsPath, sloPath)
	}

	// The cookies that track requests have these paths, and a semicolon ends the path of a cookie (RFC 6265 §4.1.1).
	if strings.Contains(acsPath+sloPath, ";") {
		return nil, fmt.Errorf("saml: the paths of the AssertionConsumerService and the SingleLogoutService must not have a semicolon: %q and %q", acsPath, sloPath)
	}

	m.Session = DefaultSessionProvider(opts, &m.ServiceProvider)

	m.RequestTracker = DefaultRequestTracker(opts, &m.ServiceProvider)

	m.LogoutRequestTracker = DefaultLogoutRequestTracker(opts, &m.ServiceProvider)
	if opts.UseArtifactResponse {
		m.ResponseBinding = saml.HTTPArtifactBinding
	}

	if bindings := opts.AssertionConsumerBindings; len(bindings) != 0 && !slices.Contains(bindings, m.ResponseBinding) {
		if opts.UseArtifactResponse {
			return nil, errors.New("saml: Options.UseArtifactResponse is set, and Options.AssertionConsumerBindings doesn't have the HTTP-Artifact binding")
		}

		m.ResponseBinding = bindings[0]
	}

	return m, nil
}
