// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"crypto"
	"crypto/x509"
	"html/template"
	"net/http"
	"net/url"
	"time"
)

// IdentityProviderConfigurator is the configuration of an IdentityProvider. It is composed of an interface for each part,
// so that an application can implement or replace one, such as by embedding an IdentityProviderConfig.
//
// Each method is called whenever the setting is needed, also concurrently and more than once for a request, and must
// give the same answer for the same context. The ctx is that of the request that is served, or one that the caller passed
// when there is none. A method is documented with the field of IdentityProviderConfig that it returns, and returns the
// zero value for a setting that is not set, which has the default documented there.
type IdentityProviderConfigurator interface {
	SigningKeyConfigProvider
	DecryptionKeyConfigProvider
	ErrorConfigProvider
	ClockConfigProvider
	EndpointConfigProvider
	MetadataConfigProvider
	SessionConfigProvider
	LogoutConfigProvider
	QueryConfigProvider
	AssertionConfigProvider
	NameIDConfigProvider
	EncryptionConfigProvider
	SignatureVerificationConfigProvider
	ResponseConfigProvider
	ArtifactConfigProvider
	HTTPClientConfigProvider
}

// SigningKeyConfigProvider configures the keys that the identity provider signs with.
type SigningKeyConfigProvider interface {
	// GetSigningKeys returns the SigningKeys, as IdentityProviderConfig describes. It is asked once for everything that
	// answers one request, so it may return other keys for the next.
	GetSigningKeys(ctx context.Context) []SigningKey
}

// DecryptionKeyConfigProvider configures the keys that service providers encrypt to.
type DecryptionKeyConfigProvider interface {
	// GetEncryptionCertificate returns the EncryptionCertificate, as IdentityProviderConfig describes.
	GetEncryptionCertificate(ctx context.Context) *x509.Certificate

	// GetEncryptionKey returns the EncryptionKey, as IdentityProviderConfig describes.
	GetEncryptionKey(ctx context.Context) crypto.PrivateKey

	// GetDecryptionKeys returns the DecryptionKeys, as IdentityProviderConfig describes.
	GetDecryptionKeys(ctx context.Context) []DecryptionKey
}

// ErrorConfigProvider configures how events and errors are reported.
type ErrorConfigProvider interface {
	// GetObserver returns the Observer, as IdentityProviderConfig describes.
	GetObserver(ctx context.Context) Observer

	// GetMessageObserver returns the MessageObserver, as IdentityProviderConfig describes.
	GetMessageObserver(ctx context.Context) MessageObserver

	// GetExposeDebug returns the ExposeDebug, as IdentityProviderConfig describes.
	GetExposeDebug(ctx context.Context) bool

	// GetHTTPErrorHandler returns the HTTPErrorHandler, as IdentityProviderConfig describes.
	GetHTTPErrorHandler(ctx context.Context) func(w http.ResponseWriter, r *http.Request, err *StatusError)
}

// ClockConfigProvider configures the time, and how old or early a message may be.
type ClockConfigProvider interface {
	// GetClock returns the Clock, as IdentityProviderConfig describes.
	GetClock(ctx context.Context) Clock

	// GetMaxClockSkew returns the MaxClockSkew, as IdentityProviderConfig describes.
	GetMaxClockSkew(ctx context.Context) time.Duration

	// GetMaxIssueDelay returns the MaxIssueDelay, as IdentityProviderConfig describes.
	GetMaxIssueDelay(ctx context.Context) time.Duration

	// GetMaxAuthnRequestAge returns the MaxAuthnRequestAge, as IdentityProviderConfig describes.
	GetMaxAuthnRequestAge(ctx context.Context) time.Duration
}

// EndpointConfigProvider configures the URLs of the services. One that is not served is empty.
type EndpointConfigProvider interface {
	// GetMetadataURL returns the MetadataURL, as IdentityProviderConfig describes.
	GetMetadataURL(ctx context.Context) url.URL

	// GetSSOURL returns the SSOURL, as IdentityProviderConfig describes.
	GetSSOURL(ctx context.Context) url.URL

	// GetLoginURL returns the LoginURL, as IdentityProviderConfig describes.
	GetLoginURL(ctx context.Context) url.URL

	// GetLogoutURL returns the LogoutURL, as IdentityProviderConfig describes.
	GetLogoutURL(ctx context.Context) url.URL

	// GetSOAPLogoutURL returns the SOAPLogoutURL, as IdentityProviderConfig describes.
	GetSOAPLogoutURL(ctx context.Context) url.URL

	// GetECPURL returns the ECPURL, as IdentityProviderConfig describes.
	GetECPURL(ctx context.Context) url.URL

	// GetManageNameIDURL returns the ManageNameIDURL, as IdentityProviderConfig describes.
	GetManageNameIDURL(ctx context.Context) url.URL

	// GetSOAPManageNameIDURL returns the SOAPManageNameIDURL, as IdentityProviderConfig describes.
	GetSOAPManageNameIDURL(ctx context.Context) url.URL

	// GetNameIDMappingURL returns the NameIDMappingURL, as IdentityProviderConfig describes.
	GetNameIDMappingURL(ctx context.Context) url.URL

	// GetAttributeServiceURL returns the AttributeServiceURL, as IdentityProviderConfig describes.
	GetAttributeServiceURL(ctx context.Context) url.URL

	// GetAuthnQueryServiceURL returns the AuthnQueryServiceURL, as IdentityProviderConfig describes.
	GetAuthnQueryServiceURL(ctx context.Context) url.URL

	// GetAssertionIDRequestServiceURL returns the AssertionIDRequestServiceURL, as IdentityProviderConfig describes.
	GetAssertionIDRequestServiceURL(ctx context.Context) url.URL

	// GetAssertionURIURL returns the AssertionURIURL, as IdentityProviderConfig describes.
	GetAssertionURIURL(ctx context.Context) url.URL

	// GetArtifactResolutionURL returns the ArtifactResolutionURL, as IdentityProviderConfig describes.
	GetArtifactResolutionURL(ctx context.Context) url.URL
}

// MetadataConfigProvider configures the identity and the metadata of the identity provider.
type MetadataConfigProvider interface {
	// GetEntityID returns the EntityID, as IdentityProviderConfig describes.
	//
	// It may differ by context, such as to be known by another entity ID to each service provider. A logout goes on
	// in the context of one request but reaches every participant of the session, so the entity ID that each
	// participant was asserted to by is recorded with it, and the LogoutContext that GetLogoutContext returns must
	// then derive a context in which GetEntityID returns that entity ID again. A participant for which it doesn't is
	// Skipped rather than sent a LogoutRequest with the wrong Issuer and signature (SAMLProfiles §4.4.4.1).
	GetEntityID(ctx context.Context) string

	// GetMetadataInfo returns the MetadataInfo, as IdentityProviderConfig describes.
	GetMetadataInfo(ctx context.Context) MetadataInfo

	// GetMetadataHook returns the MetadataHook, as IdentityProviderConfig describes.
	GetMetadataHook(ctx context.Context) func(metadata *EntityDescriptor)

	// GetValidDuration returns the ValidDuration, as IdentityProviderConfig describes.
	GetValidDuration(ctx context.Context) *time.Duration

	// GetWantAuthnRequestsSigned returns the WantAuthnRequestsSigned, as IdentityProviderConfig describes.
	GetWantAuthnRequestsSigned(ctx context.Context) bool
}

// SessionConfigProvider configures the provider that authenticates the user.
type SessionConfigProvider interface {
	// GetSessionProvider returns the SessionProvider, as IdentityProviderConfig describes.
	GetSessionProvider(ctx context.Context) SessionProvider
}

// LogoutConfigProvider configures single logout.
type LogoutConfigProvider interface {
	// GetLogoutResultHandler returns the LogoutResultHandler, as IdentityProviderConfig describes.
	GetLogoutResultHandler(ctx context.Context) LogoutResultHandler

	// GetParallelLogoutHandler returns the ParallelLogoutHandler, as IdentityProviderConfig describes.
	GetParallelLogoutHandler(ctx context.Context) ParallelLogoutHandler

	// GetParallelLogoutPolicy returns the ParallelLogoutPolicy, as IdentityProviderConfig describes.
	GetParallelLogoutPolicy(ctx context.Context) ParallelLogoutPolicy

	// GetLogoutNameIDValueOnly returns the LogoutNameIDValueOnly, as IdentityProviderConfig describes.
	GetLogoutNameIDValueOnly(ctx context.Context) bool

	// GetLogoutStateLifetime returns the LogoutStateLifetime, as IdentityProviderConfig describes.
	GetLogoutStateLifetime(ctx context.Context) time.Duration

	// GetUnsignedLogoutPolicy returns the UnsignedLogoutPolicy, as IdentityProviderConfig describes.
	GetUnsignedLogoutPolicy(ctx context.Context) UnsignedLogoutPolicy

	// GetLogoutContext returns the LogoutContext, as IdentityProviderConfig describes.
	GetLogoutContext(ctx context.Context) func(ctx context.Context, serviceProviderEntityID, identityProviderEntityID string) context.Context
}

// QueryConfigProvider configures the assertion query and request protocol.
type QueryConfigProvider interface {
	// GetURIRequesterAuthenticator returns the URIRequesterAuthenticator, as IdentityProviderConfig describes.
	GetURIRequesterAuthenticator(ctx context.Context) URIRequesterAuthenticator
}

// AssertionConfigProvider configures what is asserted about a principal and how it is issued.
type AssertionConfigProvider interface {
	// GetAssertionMaker returns the AssertionMaker, as IdentityProviderConfig describes.
	GetAssertionMaker(ctx context.Context) AssertionMaker

	// GetAssertionLifetime returns the AssertionLifetime, as IdentityProviderConfig describes.
	GetAssertionLifetime(ctx context.Context) time.Duration

	// GetIncludeSessionNotOnOrAfter returns the IncludeSessionNotOnOrAfter, as IdentityProviderConfig describes.
	GetIncludeSessionNotOnOrAfter(ctx context.Context) bool

	// GetAuthnContextEnforcer returns the AuthnContextEnforcer, as IdentityProviderConfig describes.
	GetAuthnContextEnforcer(ctx context.Context) AuthnContextEnforcer

	// GetSubjectEnforcer returns the SubjectEnforcer, as IdentityProviderConfig describes.
	GetSubjectEnforcer(ctx context.Context) SubjectEnforcer

	// GetAttributeReleasePolicy returns the AttributeReleasePolicy, as IdentityProviderConfig describes.
	GetAttributeReleasePolicy(ctx context.Context) AttributeReleasePolicy

	// GetIssuancePolicy returns the IssuancePolicy, as IdentityProviderConfig describes.
	GetIssuancePolicy(ctx context.Context) IssuancePolicy
}

// NameIDConfigProvider configures the identifiers of principals.
type NameIDConfigProvider interface {
	// GetNameIDProvider returns the NameIDProvider, as IdentityProviderConfig describes.
	GetNameIDProvider(ctx context.Context) NameIDProvider

	// GetNameIDPolicyEnforcer returns the NameIDPolicyEnforcer, as IdentityProviderConfig describes.
	GetNameIDPolicyEnforcer(ctx context.Context) NameIDPolicyEnforcer

	// GetNameIDMappingPolicy returns the NameIDMappingPolicy, as IdentityProviderConfig describes.
	GetNameIDMappingPolicy(ctx context.Context) NameIDMappingPolicy
}

// EncryptionConfigProvider configures what is encrypted to a service provider, and the algorithms for it.
type EncryptionConfigProvider interface {
	// GetEncryptionKeyEnforcer returns the EncryptionKeyEnforcer, as IdentityProviderConfig describes.
	GetEncryptionKeyEnforcer(ctx context.Context) EncryptionKeyEnforcer

	// GetElementEncryptionPolicy returns the ElementEncryptionPolicy, as IdentityProviderConfig describes.
	GetElementEncryptionPolicy(ctx context.Context) ElementEncryptionPolicy

	// GetContentEncryptionMethods returns the ContentEncryptionMethods, as IdentityProviderConfig describes.
	GetContentEncryptionMethods(ctx context.Context) []string

	// GetKeyTransportMethods returns the KeyTransportMethods, as IdentityProviderConfig describes.
	GetKeyTransportMethods(ctx context.Context) []string

	// GetKeyTransportDigestMethods returns the KeyTransportDigestMethods, as IdentityProviderConfig describes.
	GetKeyTransportDigestMethods(ctx context.Context) []string

	// GetKeyWrapMethods returns the KeyWrapMethods, as IdentityProviderConfig describes.
	GetKeyWrapMethods(ctx context.Context) []string
}

// SignatureVerificationConfigProvider configures the signatures of service providers that are accepted, and how a
// service provider that doesn't sign a request on the SOAP binding is authenticated.
type SignatureVerificationConfigProvider interface {
	// GetSignatureMethods returns the SignatureMethods, as IdentityProviderConfig describes.
	GetSignatureMethods(ctx context.Context) []string

	// GetDigestMethods returns the DigestMethods, as IdentityProviderConfig describes.
	GetDigestMethods(ctx context.Context) []string

	// GetRequireExclusiveCanonicalization returns the RequireExclusiveCanonicalization, as IdentityProviderConfig describes.
	GetRequireExclusiveCanonicalization(ctx context.Context) bool

	// GetIgnoreSigningCertificateValidityPeriod returns the IgnoreSigningCertificateValidityPeriod, as IdentityProviderConfig describes.
	GetIgnoreSigningCertificateValidityPeriod(ctx context.Context) bool

	// GetAcceptDERSignatures returns the AcceptDERSignatures, as IdentityProviderConfig describes.
	GetAcceptDERSignatures(ctx context.Context) bool

	// GetSigningKeyEnforcer returns the SigningKeyEnforcer, as IdentityProviderConfig describes.
	GetSigningKeyEnforcer(ctx context.Context) SigningKeyEnforcer

	// GetSOAPRequesterAuthenticator returns the SOAPRequesterAuthenticator, as IdentityProviderConfig describes.
	GetSOAPRequesterAuthenticator(ctx context.Context) SOAPRequesterAuthenticator
}

// ResponseConfigProvider configures how a message is sent through the browser.
type ResponseConfigProvider interface {
	// GetResponseFormTemplate returns the ResponseFormTemplate, as IdentityProviderConfig describes.
	GetResponseFormTemplate(ctx context.Context) *template.Template

	// GetResponseFormWriter returns the ResponseFormWriter, as IdentityProviderConfig describes.
	GetResponseFormWriter(ctx context.Context) func(w http.ResponseWriter, req *IdpAuthnRequest, form IdpAuthnRequestForm) error

	// GetMessageFormWriter returns the MessageFormWriter, as IdentityProviderConfig describes.
	GetMessageFormWriter(ctx context.Context) func(w http.ResponseWriter, r *http.Request, form MessageForm) error

	// GetLogoutRequestFormTemplate returns the LogoutRequestFormTemplate, as IdentityProviderConfig describes.
	GetLogoutRequestFormTemplate(ctx context.Context) *template.Template

	// GetAllowLongRelayState returns the AllowLongRelayState, as IdentityProviderConfig describes.
	GetAllowLongRelayState(ctx context.Context) bool

	// GetAllowInsecureServiceProviderEndpoints returns the AllowInsecureServiceProviderEndpoints, as IdentityProviderConfig describes.
	GetAllowInsecureServiceProviderEndpoints(ctx context.Context) bool
}

// ArtifactConfigProvider configures the HTTP-Artifact binding.
type ArtifactConfigProvider interface {
	// GetArtifactLifetime returns the ArtifactLifetime, as IdentityProviderConfig describes.
	GetArtifactLifetime(ctx context.Context) time.Duration

	// GetArtifactRedirectEncoding returns the ArtifactRedirectEncoding, as IdentityProviderConfig describes.
	GetArtifactRedirectEncoding(ctx context.Context) bool

	// GetArtifactFormTemplate returns the ArtifactFormTemplate, as IdentityProviderConfig describes.
	GetArtifactFormTemplate(ctx context.Context) *template.Template
}

// HTTPClientConfigProvider configures the client for requests to service providers.
type HTTPClientConfigProvider interface {
	// GetHTTPClient returns the HTTPClient, as IdentityProviderConfig describes.
	GetHTTPClient(ctx context.Context) *http.Client
}
