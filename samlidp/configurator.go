// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"html/template"
	"net/http"
	"net/url"
	"time"

	"authelia.com/provider/saml"
)

// Configurator is the configuration of a Provider. It is composed of an interface for each part, so that an application
// can implement or replace one, such as by embedding a Config.
//
// Each method is called whenever the setting is needed, also concurrently and more than once for a request, and must
// give the same answer for the same context. The ctx is that of the request that is served, or one that the caller
// passed when there is none. A method is documented with the field of Config that it returns, and returns the zero
// value for a setting that is not set, which has the default documented there.
type Configurator interface {
	SigningKeyConfigProvider
	saml.DecryptionKeyConfigProvider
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
	saml.HTTPClientConfigProvider
}

// SigningKeyConfigProvider configures the keys that the identity provider signs with.
type SigningKeyConfigProvider interface {
	// GetSigningKeys returns the SigningKeys, as Config describes. It is asked once for everything that answers one
	// request, so it may return other keys for the next.
	GetSigningKeys(ctx context.Context) []saml.SigningKey
}

// ErrorConfigProvider configures how events and errors are reported.
type ErrorConfigProvider interface {
	// GetObserver returns the Observer, as Config describes.
	GetObserver(ctx context.Context) saml.Observer

	// GetMessageObserver returns the MessageObserver, as Config describes.
	GetMessageObserver(ctx context.Context) saml.MessageObserver

	// GetExposeDebug returns the ExposeDebug, as Config describes.
	GetExposeDebug(ctx context.Context) bool

	// GetHTTPErrorHandler returns the HTTPErrorHandler, as Config describes.
	GetHTTPErrorHandler(ctx context.Context) func(w http.ResponseWriter, r *http.Request, err *saml.StatusError)
}

// ClockConfigProvider configures the time, and how old or early a message may be.
type ClockConfigProvider interface {
	// GetClock returns the Clock, as Config describes.
	GetClock(ctx context.Context) saml.Clock

	// GetMaxClockSkew returns the MaxClockSkew, as Config describes.
	GetMaxClockSkew(ctx context.Context) time.Duration

	// GetMaxIssueDelay returns the MaxIssueDelay, as Config describes.
	GetMaxIssueDelay(ctx context.Context) time.Duration

	// GetMaxAuthnRequestAge returns the MaxAuthnRequestAge, as Config describes.
	GetMaxAuthnRequestAge(ctx context.Context) time.Duration
}

// EndpointConfigProvider configures the URLs of the services. One that is not served is empty.
type EndpointConfigProvider interface {
	// GetMetadataURL returns the MetadataURL, as Config describes.
	GetMetadataURL(ctx context.Context) url.URL

	// GetSSOURL returns the SSOURL, as Config describes.
	GetSSOURL(ctx context.Context) url.URL

	// GetLoginURL returns the LoginURL, as Config describes.
	GetLoginURL(ctx context.Context) url.URL

	// GetLogoutURL returns the LogoutURL, as Config describes.
	GetLogoutURL(ctx context.Context) url.URL

	// GetSOAPLogoutURL returns the SOAPLogoutURL, as Config describes.
	GetSOAPLogoutURL(ctx context.Context) url.URL

	// GetECPURL returns the ECPURL, as Config describes.
	GetECPURL(ctx context.Context) url.URL

	// GetManageNameIDURL returns the ManageNameIDURL, as Config describes.
	GetManageNameIDURL(ctx context.Context) url.URL

	// GetSOAPManageNameIDURL returns the SOAPManageNameIDURL, as Config describes.
	GetSOAPManageNameIDURL(ctx context.Context) url.URL

	// GetNameIDMappingURL returns the NameIDMappingURL, as Config describes.
	GetNameIDMappingURL(ctx context.Context) url.URL

	// GetAttributeServiceURL returns the AttributeServiceURL, as Config describes.
	GetAttributeServiceURL(ctx context.Context) url.URL

	// GetAuthnQueryServiceURL returns the AuthnQueryServiceURL, as Config describes.
	GetAuthnQueryServiceURL(ctx context.Context) url.URL

	// GetAssertionIDRequestServiceURL returns the AssertionIDRequestServiceURL, as Config describes.
	GetAssertionIDRequestServiceURL(ctx context.Context) url.URL

	// GetAssertionURIURL returns the AssertionURIURL, as Config describes.
	GetAssertionURIURL(ctx context.Context) url.URL

	// GetArtifactResolutionURL returns the ArtifactResolutionURL, as Config describes.
	GetArtifactResolutionURL(ctx context.Context) url.URL
}

// MetadataConfigProvider configures the identity and the metadata of the identity provider.
type MetadataConfigProvider interface {
	// GetEntityID returns the EntityID, as Config describes.
	//
	// It may differ by context, such as to be known by another entity ID to each service provider. A logout goes on
	// in the context of one request but reaches every participant of the session, so the entity ID that each
	// participant was asserted to by is recorded with it, and the LogoutContext that GetLogoutContext returns must
	// then derive a context in which GetEntityID returns that entity ID again. A participant for which it doesn't is
	// Skipped rather than sent a LogoutRequest with the wrong Issuer and signature (SAMLProfiles §4.4.4.1).
	GetEntityID(ctx context.Context) string

	// GetMetadataInfo returns the MetadataInfo, as Config describes.
	GetMetadataInfo(ctx context.Context) MetadataInfo

	// GetMetadataHook returns the MetadataHook, as Config describes.
	GetMetadataHook(ctx context.Context) func(metadata *saml.EntityDescriptor)

	// GetValidDuration returns the ValidDuration, as Config describes.
	GetValidDuration(ctx context.Context) *time.Duration

	// GetWantAuthnRequestsSigned returns the WantAuthnRequestsSigned, as Config describes.
	GetWantAuthnRequestsSigned(ctx context.Context) bool
}

// SessionConfigProvider configures the provider that authenticates the user.
type SessionConfigProvider interface {
	// GetSessionProvider returns the SessionProvider, as Config describes.
	GetSessionProvider(ctx context.Context) SessionProvider
}

// LogoutConfigProvider configures single logout.
type LogoutConfigProvider interface {
	// GetLogoutResultHandler returns the LogoutResultHandler, as Config describes.
	GetLogoutResultHandler(ctx context.Context) LogoutResultHandler

	// GetParallelLogoutHandler returns the ParallelLogoutHandler, as Config describes.
	GetParallelLogoutHandler(ctx context.Context) ParallelLogoutHandler

	// GetParallelLogoutPolicy returns the ParallelLogoutPolicy, as Config describes.
	GetParallelLogoutPolicy(ctx context.Context) ParallelLogoutPolicy

	// GetLogoutNameIDValueOnly returns the LogoutNameIDValueOnly, as Config describes.
	GetLogoutNameIDValueOnly(ctx context.Context) bool

	// GetPartialLogoutWhenUntracked returns the PartialLogoutWhenUntracked, as Config describes.
	GetPartialLogoutWhenUntracked(ctx context.Context) bool

	// GetLogoutStateLifetime returns the LogoutStateLifetime, as Config describes.
	GetLogoutStateLifetime(ctx context.Context) time.Duration

	// GetUnsignedLogoutPolicy returns the UnsignedLogoutPolicy, as Config describes.
	GetUnsignedLogoutPolicy(ctx context.Context) UnsignedLogoutPolicy

	// GetLogoutContext returns the LogoutContext, as Config describes.
	GetLogoutContext(ctx context.Context) func(ctx context.Context, serviceProviderEntityID, identityProviderEntityID string) context.Context
}

// QueryConfigProvider configures the assertion query and request protocol.
type QueryConfigProvider interface {
	// GetURIRequesterAuthenticator returns the URIRequesterAuthenticator, as Config describes.
	GetURIRequesterAuthenticator(ctx context.Context) URIRequesterAuthenticator
}

// AssertionConfigProvider configures what is asserted about a principal and how it is issued.
type AssertionConfigProvider interface {
	// GetAssertionMaker returns the AssertionMaker, as Config describes.
	GetAssertionMaker(ctx context.Context) AssertionMaker

	// GetAssertionLifetime returns the AssertionLifetime, as Config describes.
	GetAssertionLifetime(ctx context.Context) time.Duration

	// GetIncludeSessionNotOnOrAfter returns the IncludeSessionNotOnOrAfter, as Config describes.
	GetIncludeSessionNotOnOrAfter(ctx context.Context) bool

	// GetAuthnContextEnforcer returns the AuthnContextEnforcer, as Config describes.
	GetAuthnContextEnforcer(ctx context.Context) saml.AuthnContextEnforcer

	// GetSubjectEnforcer returns the SubjectEnforcer, as Config describes.
	GetSubjectEnforcer(ctx context.Context) SubjectEnforcer

	// GetAttributeReleasePolicy returns the AttributeReleasePolicy, as Config describes.
	GetAttributeReleasePolicy(ctx context.Context) AttributeReleasePolicy

	// GetIssuancePolicy returns the IssuancePolicy, as Config describes.
	GetIssuancePolicy(ctx context.Context) IssuancePolicy
}

// NameIDConfigProvider configures the identifiers of principals.
type NameIDConfigProvider interface {
	// GetNameIDProvider returns the NameIDProvider, as Config describes.
	GetNameIDProvider(ctx context.Context) NameIDProvider

	// GetNameIDPolicyEnforcer returns the NameIDPolicyEnforcer, as Config describes.
	GetNameIDPolicyEnforcer(ctx context.Context) NameIDPolicyEnforcer

	// GetNameIDMappingPolicy returns the NameIDMappingPolicy, as Config describes.
	GetNameIDMappingPolicy(ctx context.Context) NameIDMappingPolicy
}

// EncryptionConfigProvider configures what is encrypted to a service provider, and the algorithms for it.
type EncryptionConfigProvider interface {
	// GetEncryptionKeyEnforcer returns the EncryptionKeyEnforcer, as Config describes.
	GetEncryptionKeyEnforcer(ctx context.Context) EncryptionKeyEnforcer

	// GetElementEncryptionPolicy returns the ElementEncryptionPolicy, as Config describes.
	GetElementEncryptionPolicy(ctx context.Context) ElementEncryptionPolicy

	// GetContentEncryptionMethods returns the ContentEncryptionMethods, as Config describes.
	GetContentEncryptionMethods(ctx context.Context) []string

	// GetKeyTransportMethods returns the KeyTransportMethods, as Config describes.
	GetKeyTransportMethods(ctx context.Context) []string

	// GetKeyTransportDigestMethods returns the KeyTransportDigestMethods, as Config describes.
	GetKeyTransportDigestMethods(ctx context.Context) []string

	// GetKeyWrapMethods returns the KeyWrapMethods, as Config describes.
	GetKeyWrapMethods(ctx context.Context) []string
}

// SignatureVerificationConfigProvider configures the signatures of service providers that are accepted, and how a
// service provider that doesn't sign a request on the SOAP binding is authenticated.
type SignatureVerificationConfigProvider interface {
	// GetSignatureMethods returns the SignatureMethods, as Config describes.
	GetSignatureMethods(ctx context.Context) []string

	// GetDigestMethods returns the DigestMethods, as Config describes.
	GetDigestMethods(ctx context.Context) []string

	// GetRequireExclusiveCanonicalization returns the RequireExclusiveCanonicalization, as Config describes.
	GetRequireExclusiveCanonicalization(ctx context.Context) bool

	// GetIgnoreSigningCertificateValidityPeriod returns the IgnoreSigningCertificateValidityPeriod, as Config
	// describes.
	GetIgnoreSigningCertificateValidityPeriod(ctx context.Context) bool

	// GetAcceptDERSignatures returns the AcceptDERSignatures, as Config describes.
	GetAcceptDERSignatures(ctx context.Context) bool

	// GetSigningKeyEnforcer returns the SigningKeyEnforcer, as Config describes.
	GetSigningKeyEnforcer(ctx context.Context) SigningKeyEnforcer

	// GetSOAPRequesterAuthenticator returns the SOAPRequesterAuthenticator, as Config describes.
	GetSOAPRequesterAuthenticator(ctx context.Context) SOAPRequesterAuthenticator
}

// ResponseConfigProvider configures how a message is sent through the browser.
type ResponseConfigProvider interface {
	// GetResponseFormTemplate returns the ResponseFormTemplate, as Config describes.
	GetResponseFormTemplate(ctx context.Context) *template.Template

	// GetResponseFormWriter returns the ResponseFormWriter, as Config describes.
	GetResponseFormWriter(ctx context.Context) func(w http.ResponseWriter, req *AuthnRequest, form AuthnRequestForm) error

	// GetMessageFormWriter returns the MessageFormWriter, as Config describes.
	GetMessageFormWriter(ctx context.Context) func(w http.ResponseWriter, r *http.Request, form saml.MessageForm) error

	// GetLogoutRequestFormTemplate returns the LogoutRequestFormTemplate, as Config describes.
	GetLogoutRequestFormTemplate(ctx context.Context) *template.Template

	// GetAllowLongRelayState returns the AllowLongRelayState, as Config describes.
	GetAllowLongRelayState(ctx context.Context) bool

	// GetAllowInsecureServiceProviderEndpoints returns the AllowInsecureServiceProviderEndpoints, as Config describes.
	GetAllowInsecureServiceProviderEndpoints(ctx context.Context) bool
}

// ArtifactConfigProvider configures the HTTP-Artifact binding.
type ArtifactConfigProvider interface {
	// GetArtifactLifetime returns the ArtifactLifetime, as Config describes.
	GetArtifactLifetime(ctx context.Context) time.Duration

	// GetArtifactRedirectEncoding returns the ArtifactRedirectEncoding, as Config describes.
	GetArtifactRedirectEncoding(ctx context.Context) bool

	// GetArtifactFormTemplate returns the ArtifactFormTemplate, as Config describes.
	GetArtifactFormTemplate(ctx context.Context) *template.Template
}
