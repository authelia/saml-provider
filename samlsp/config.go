// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto"
	"crypto/x509"
	"net/http"
	"net/url"
	"time"

	"authelia.com/provider/saml"
)

// Configurator configures a Provider. It is composed of an interface for each part of the configuration, each of which
// has a getter for each setting. Config is the implementation with a field for each setting, which an application
// embeds to replace a single getter.
//
// Each method is called whenever the setting is needed, also concurrently and more than once for an operation, and must
// give the same answer for the same context. The ctx is the one that the caller passed, or that of the request that is
// served. A method is documented with the field of Config that it returns, and returns the zero value for a setting
// that is not set, which has the default documented there.
type Configurator interface {
	SigningConfigProvider
	saml.DecryptionKeyConfigProvider
	EndpointConfigProvider
	TrustConfigProvider
	SignatureVerificationConfigProvider
	EncryptionConfigProvider
	RequestConfigProvider
	ResponseConfigProvider
	ClockConfigProvider
	CompatibilityConfigProvider
	saml.HTTPClientConfigProvider
}

// SigningConfigProvider configures the key that the service provider signs with.
type SigningConfigProvider interface {
	// GetKey returns the Key, as Config describes.
	GetKey(ctx context.Context) crypto.Signer

	// GetCertificate returns the Certificate, as Config describes.
	GetCertificate(ctx context.Context) *x509.Certificate

	// GetIntermediates returns the Intermediates, as Config describes.
	GetIntermediates(ctx context.Context) []*x509.Certificate

	// GetAdditionalSigningCertificates returns the AdditionalSigningCertificates, as Config describes.
	GetAdditionalSigningCertificates(ctx context.Context) []*x509.Certificate

	// GetSignatureMethod returns the SignatureMethod, as Config describes.
	GetSignatureMethod(ctx context.Context) string
}

// EndpointConfigProvider configures the entity ID and the URLs of the service provider, and its metadata.
type EndpointConfigProvider interface {
	// GetEntityID returns the EntityID, as Config describes.
	GetEntityID(ctx context.Context) string

	// GetMetadataURL returns the MetadataURL, as Config describes.
	GetMetadataURL(ctx context.Context) url.URL

	// GetAcsURL returns the AcsURL, as Config describes.
	GetAcsURL(ctx context.Context) url.URL

	// GetSloURL returns the SloURL, as Config describes.
	GetSloURL(ctx context.Context) url.URL

	// GetAssertionConsumerBindings returns the AssertionConsumerBindings, as Config describes.
	GetAssertionConsumerBindings(ctx context.Context) []string

	// GetLogoutBindings returns the LogoutBindings, as Config describes.
	GetLogoutBindings(ctx context.Context) []string

	// GetDefaultRedirectURI returns the DefaultRedirectURI, as Config describes.
	GetDefaultRedirectURI(ctx context.Context) string

	// GetMetadataValidDuration returns the MetadataValidDuration, as Config describes.
	GetMetadataValidDuration(ctx context.Context) time.Duration
}

// TrustConfigProvider configures how the identity provider is known, other than by its metadata.
type TrustConfigProvider interface {
	// GetIDPCertificate returns the IDPCertificate, as Config describes.
	GetIDPCertificate(ctx context.Context) *string

	// GetIDPCertificateFingerprint returns the IDPCertificateFingerprint, as Config describes.
	GetIDPCertificateFingerprint(ctx context.Context) *string

	// GetIDPCertificateFingerprintAlgorithm returns the IDPCertificateFingerprintAlgorithm, as Config describes.
	GetIDPCertificateFingerprintAlgorithm(ctx context.Context) *string

	// GetIDPArtifactSourceID returns the IDPArtifactSourceID, as Config describes.
	GetIDPArtifactSourceID(ctx context.Context) *[20]byte

	// GetSignatureVerifier returns the SignatureVerifier, as Config describes.
	GetSignatureVerifier(ctx context.Context) SignatureVerifier
}

// SignatureVerificationConfigProvider configures the signatures of the identity provider that are accepted.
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

	// GetMinimumSigningRSAKeySize returns the MinimumSigningRSAKeySize, as Config describes.
	GetMinimumSigningRSAKeySize(ctx context.Context) int
}

// EncryptionConfigProvider configures the algorithms that the service provider decrypts with.
type EncryptionConfigProvider interface {
	// GetContentEncryptionMethods returns the ContentEncryptionMethods, as Config describes.
	GetContentEncryptionMethods(ctx context.Context) []string

	// GetKeyTransportMethods returns the KeyTransportMethods, as Config describes.
	GetKeyTransportMethods(ctx context.Context) []string

	// GetKeyTransportDigestMethods returns the KeyTransportDigestMethods, as Config describes.
	GetKeyTransportDigestMethods(ctx context.Context) []string
}

// RequestConfigProvider configures what an authentication request asks for.
type RequestConfigProvider interface {
	// GetAuthnNameIDFormat returns the AuthnNameIDFormat, as Config describes.
	GetAuthnNameIDFormat(ctx context.Context) saml.NameIDFormat

	// GetEncryptNameID returns the EncryptNameID, as Config describes.
	GetEncryptNameID(ctx context.Context) bool

	// GetForceAuthn returns the ForceAuthn, as Config describes.
	GetForceAuthn(ctx context.Context) *bool

	// GetRequestedAuthnContext returns the RequestedAuthnContext, as Config describes.
	GetRequestedAuthnContext(ctx context.Context) *saml.RequestedAuthnContext

	// GetScoping returns the Scoping, as Config describes.
	GetScoping(ctx context.Context) *saml.Scoping

	// GetRequestAcsByIndex returns the RequestAcsByIndex, as Config describes.
	GetRequestAcsByIndex(ctx context.Context) bool
}

// ResponseConfigProvider configures which responses are accepted, and the pages that are written.
type ResponseConfigProvider interface {
	// GetAllowIDPInitiated returns the AllowIDPInitiated, as Config describes.
	GetAllowIDPInitiated(ctx context.Context) bool

	// GetMaxAuthnAge returns the MaxAuthnAge, as Config describes.
	GetMaxAuthnAge(ctx context.Context) time.Duration

	// GetIgnoreSessionNotOnOrAfter returns the IgnoreSessionNotOnOrAfter, as Config describes.
	GetIgnoreSessionNotOnOrAfter(ctx context.Context) bool

	// GetAuthnContextEnforcer returns the AuthnContextEnforcer, as Config describes.
	GetAuthnContextEnforcer(ctx context.Context) saml.AuthnContextEnforcer

	// GetValidateAudienceRestriction returns the ValidateAudienceRestriction, as Config describes.
	GetValidateAudienceRestriction(ctx context.Context) func(assertion *saml.Assertion) error

	// GetValidateCondition returns the ValidateCondition, as Config describes.
	GetValidateCondition(ctx context.Context) func(ctx context.Context, condition ExtensionCondition) error

	// GetValidateRequestID returns the ValidateRequestID, as Config describes.
	GetValidateRequestID(ctx context.Context) func(response saml.Response, possibleRequestIDs []string) error

	// GetScriptNonce returns the ScriptNonce, as Config describes.
	GetScriptNonce(ctx context.Context) func(r *http.Request) string
}

// ClockConfigProvider configures the time, and how old or early a message may be.
type ClockConfigProvider interface {
	// GetClock returns the Clock, as Config describes.
	GetClock(ctx context.Context) saml.Clock

	// GetMaxClockSkew returns the MaxClockSkew, as Config describes.
	GetMaxClockSkew(ctx context.Context) time.Duration

	// GetMaxIssueDelay returns the MaxIssueDelay, as Config describes.
	GetMaxIssueDelay(ctx context.Context) time.Duration
}

// CompatibilityConfigProvider configures what the service provider does against the specifications, or without the
// protection that they recommend, for an identity provider that can't be changed. Each gives something up, which Config
// describes, and all of them are off by default.
type CompatibilityConfigProvider interface {
	// GetAllowInsecureArtifactResolution returns the AllowInsecureArtifactResolution, as Config describes.
	GetAllowInsecureArtifactResolution(ctx context.Context) bool

	// GetAllowInsecureQuery returns the AllowInsecureQuery, as Config describes.
	GetAllowInsecureQuery(ctx context.Context) bool

	// GetAllowInsecureIdentityProviderEndpoints returns the AllowInsecureIdentityProviderEndpoints, as Config
	// describes.
	GetAllowInsecureIdentityProviderEndpoints(ctx context.Context) bool

	// GetAllowLongRelayState returns the AllowLongRelayState, as Config describes.
	GetAllowLongRelayState(ctx context.Context) bool

	// GetAllowUnsignedLogoutResponse returns the AllowUnsignedLogoutResponse, as Config describes.
	GetAllowUnsignedLogoutResponse(ctx context.Context) bool

	// GetAllowExpiredIDPMetadata returns the AllowExpiredIDPMetadata, as Config describes.
	GetAllowExpiredIDPMetadata(ctx context.Context) bool

	// GetAllowMissingResponseIssuer returns the AllowMissingResponseIssuer, as Config describes.
	GetAllowMissingResponseIssuer(ctx context.Context) bool

	// GetAllowOtherNameIDFormat returns the AllowOtherNameIDFormat, as Config describes.
	GetAllowOtherNameIDFormat(ctx context.Context) bool

	// GetAllowPlaintextNameID returns the AllowPlaintextNameID, as Config describes.
	GetAllowPlaintextNameID(ctx context.Context) bool

	// GetAcceptDERSignatures returns the AcceptDERSignatures, as Config describes.
	GetAcceptDERSignatures(ctx context.Context) bool

	// GetSendUnsignedAuthnRequests returns the SendUnsignedAuthnRequests, as Config describes.
	GetSendUnsignedAuthnRequests(ctx context.Context) bool
}

// Config is a Configurator with a field for each setting, which are the same for every operation.
//
// It must not be changed while it is in use.
type Config struct {
	// Entity ID is optional - if not specified then MetadataURL will be used.
	EntityID string

	// Key is private key we use to sign requests. Its public key must be either
	// an *rsa.PublicKey or an *ecdsa.PublicKey.
	Key crypto.Signer

	// Certificate is the public part of Key. The metadata publishes it for
	// signing, and also for encryption if there is no EncryptionCertificate.
	Certificate *x509.Certificate

	// Intermediates are the certificates which the one of Certificate was issued through, its issuer first. They are
	// sent after Certificate in the KeyInfo of each XML signature, for an identity provider that validates a path to
	// a certificate it trusts. The metadata doesn't publish them, as a KeyDescriptor holds a single certificate
	// (Metadata Interoperability Profile §2.5.1).
	Intermediates []*x509.Certificate

	// AdditionalSigningCertificates are published for signing after Certificate, each in a KeyDescriptor of its own, and
	// nothing is signed with their keys. They allow Key to be changed without downtime (SAML2Int SDP-SP37):
	//
	//  1. Add the certificate of the next key here, until the identity provider has the new metadata.
	//  2. Make the next key Key and its certificate Certificate, and move the previous certificate here. An identity
	//     provider that only trusts the first certificate in the metadata has to be given the new metadata now.
	//  3. Remove the previous certificate once nothing that was signed with its key can still arrive. That of a
	//     compromised key must be removed at once instead.
	//
	// If the key also decrypts, as there is no EncryptionCertificate, see DecryptionKeys for what else to do. A
	// certificate here is not published for encryption.
	AdditionalSigningCertificates []*x509.Certificate

	// EncryptionCertificate and EncryptionKey are the key pair that the identity provider encrypts to, which the
	// metadata publishes in the KeyDescriptor for encryption (SAMLMeta §2.4.1.1, errata E62). Key then only signs,
	// and may be an elliptic curve key. They decrypt an EncryptedAssertion, an EncryptedID and an
	// EncryptedAttribute.
	//
	// The key is an RSA key of at least 2048 bits, as an *rsa.PrivateKey or any other crypto.Decrypter, such as a
	// key in a hardware security module, which is given *rsa.OAEPOptions with the digest and the hash of the MGF1
	// mask generation function that the sender chose, and no label. If it can't decrypt with every combination,
	// set KeyTransportMethods and KeyTransportDigestMethods to those it can.
	//
	// If they are nil, Certificate and Key are used, when Key is a crypto.Decrypter. The metadata then lists them
	// for encryption if Certificate has an RSA key, and otherwise lists no encryption key, so that the identity
	// provider has no key to encrypt to. See CheckEncryptionKeys for what is required of them, and DecryptionKeys
	// for how to change them.
	EncryptionCertificate *x509.Certificate

	EncryptionKey crypto.PrivateKey

	// DecryptionKeys are further key pairs which the service provider decrypts with (SAML2Int SDP-SP38), and which
	// the metadata never publishes. They allow the encryption key to be changed without downtime:
	//
	//  1. Add the next key pair here, on every instance. Nothing is encrypted to it yet.
	//  2. Make it EncryptionCertificate and EncryptionKey, and move the previous pair here. What the identity
	//     provider encrypts to either key is decrypted, whichever metadata it holds.
	//  3. Remove the previous pair once the identity provider uses the new metadata, and no message encrypted to it
	//     can still arrive. A compromised key MUST be removed at once instead.
	//
	// The next certificate is not published ahead of the switch, because an identity provider may encrypt to any
	// encryption key that it finds in the metadata (Metadata Interoperability Profile §2.6.1), so a key must be
	// decrypted with before it is published, not after.
	//
	// When the signing key is also the encryption key, because EncryptionCertificate is nil, and it is replaced, or
	// an EncryptionCertificate is first set, the previous certificate and its key belong here in the same way.
	//
	// The requirements, and the limit of four keys, are those of samlidp.Config.DecryptionKeys, except that only RSA
	// keys are supported, and the key to decrypt with is chosen in the same way.
	DecryptionKeys []saml.DecryptionKey

	// HTTPClient to use during SAML artifact resolution and for an AttributeQuery. It should have a timeout, as
	// the default of 30 seconds only applies when this is not set. The default client also only connects to public
	// addresses, as saml.PublicTransport describes: set one for an identity provider on a private network. Its CheckRedirect is not used because
	// redirects are not followed.
	HTTPClient *http.Client

	// IDPArtifactSourceID is the SourceID of the artifacts of the identity provider, by which an artifact says who
	// issued it (SAMLBind §3.6.4.2). An artifact with any other is refused without contacting the identity provider. If
	// it is nil, it is ArtifactSourceID of the entity ID in the metadata of the identity provider, as SAMLBind §3.6.4
	// recommends. Set it only for an identity provider that chose another.
	IDPArtifactSourceID *[20]byte

	// AllowInsecureArtifactResolution allows an artifact to be resolved at an ArtifactResolutionService whose URL is
	// plain http, on a host which is not loopback. By default such an artifact is refused.
	//
	// Enabling this is a risk. SAMLBind §3.6.5.2 leaves the protection of the exchange to the environment, and the
	// response holds an assertion, which anyone who can read it in transit sees unless it is encrypted. It is only
	// meant for testing, or for a network where something other than TLS provides that confidentiality.
	AllowInsecureArtifactResolution bool

	// AllowInsecureQuery allows an AttributeQuery, an AuthnQuery or an AssertionIDRequest to be sent to an endpoint
	// whose URL is plain http, on a host which is not loopback. By default such a request is not sent.
	//
	// Enabling this is a risk. A query names a principal, and the answer to any of them holds assertions about one,
	// which anyone who can read them in transit sees unless they are encrypted. It is only meant for testing, or for a
	// network where something other than TLS provides that confidentiality.
	AllowInsecureQuery bool

	// AllowInsecureIdentityProviderEndpoints allows a user to be sent to a SingleSignOnService or SingleLogoutService
	// of the identity provider whose URL is plain http, on a host which is not loopback. By default such an endpoint is
	// used as little as if the metadata did not have it, as SAMLProf §4.1.3.3 and §4.4.3.1 recommend TLS for these
	// exchanges.
	//
	// Enabling this is a risk. Anyone who can read or change what is sent there can send the user to a page of their
	// own that asks for the password, and sees who logs in where. It is only meant for testing.
	AllowInsecureIdentityProviderEndpoints bool

	// AllowLongRelayState allows a request to be sent with a RelayState that is longer than MaxRelayStateLength, which
	// SAMLBind §3.4.3 and §3.5.3 forbid. An identity provider may refuse or truncate it. A LogoutResponse returns the
	// RelayState of its request whatever its length, as §3.1.1 requires.
	AllowLongRelayState bool

	// AllowUnsignedLogoutResponse accepts a LogoutResponse on the front channel that has no signature. SAMLProf
	// §4.4.4.2 requires that the identity provider authenticates itself, which on the HTTP-Redirect and HTTP-POST
	// bindings only a signature does (SAMLBind §3.4.5.2 and §3.5.5.2). It is for an identity provider that can't be
	// made to sign it, such as Keycloak when Sign documents is off for the client and its administrator won't turn it
	// on.
	//
	// Anyone who knows the ID of the LogoutRequest, such as the user, can then make the answer. All that it can do is
	// say that the logout which was asked for succeeded, or that it didn't, so end the session at the service provider
	// before the LogoutRequest is sent, as samlsp/middleware does. A LogoutResponse that has a signature is still
	// refused if that isn't valid. A LogoutRequest must always be signed.
	AllowUnsignedLogoutResponse bool

	// AllowMissingResponseIssuer accepts a Response without an Issuer that is signed, or that has an EncryptedAssertion,
	// which must have one (SAMLProf §4.1.4.2, errata E17). It is for an identity provider that leaves it out. An Issuer
	// that is there must still be that of the identity provider, and so must that of the assertion, which is always
	// required. A Response that has neither may leave it out whether this is set or not.
	AllowMissingResponseIssuer bool

	// AcceptDERSignatures accepts an ECDSA signature of the identity provider whose value is the DER encoding of r and
	// s, as well as one that is r||s. It applies to every signature the service provider verifies, except one that a
	// SignatureVerifier does.
	//
	// XML Signature 1.1 §6.4.3 requires r||s, so unset, a signature in DER is refused. Some implementations write DER
	// all the same, among them OpenSAML on the HTTP-Redirect and HTTP-POST-SimpleSign bindings. The encoding doesn't
	// change which keys and algorithms are accepted. What the service provider signs is always r||s.
	AcceptDERSignatures bool

	// MetadataURL is the full URL to the metadata endpoint on this host,
	// i.e. https://example.com/saml/metadata
	MetadataURL url.URL

	// AcsURL is the full URL to the SAML Assertion Customer Service endpoint
	// on this host, i.e. https://example.com/saml/acs
	AcsURL url.URL

	// SloURL is the full URL to the SAML Single Logout endpoint on this host.
	// i.e. https://example.com/saml/slo
	SloURL url.URL

	// AllowExpiredIDPMetadata uses the metadata of the identity provider, and each IDPSSODescriptor in it, also after
	// its validUntil, against SAMLMeta §4.3.1. By default nothing is accepted from the identity provider or sent to it
	// then, with ErrIDPMetadataExpired as the reason. With it a key that the identity provider has withdrawn, as it may
	// be compromised, is trusted for as long as no newer metadata is loaded. It doesn't make
	// ParseIdentityProviderMetadata or an IdentityProviderMetadataResolver accept metadata that has already expired.
	AllowExpiredIDPMetadata bool

	// IDPCertificateFingerprint is fingerprint of the idp public certificate. If this field is specified,
	// IDPCertificateFingerprintAlgorithm must also be specified, and IDPCertificate must not be specified.
	IDPCertificateFingerprint *string

	// IDPCertificateFingerprintAlgorithm is fingerprint algorithm used to obtain fingerprint of the idp public
	// certificate. If this field is specified, IDPCertificateFingerprint must also be specified, and IDPCertificate
	// must not be specified.
	IDPCertificateFingerprintAlgorithm *string

	// IDPCertificate to use as idp public certificate. If this field is specified, IDPCertificateFingerprint and
	// IDPCertificateFingerprintAlgorithm must not be specified.
	IDPCertificate *string

	// AuthnNameIDFormat is the Format in the NameIDPolicy of authentication requests, and the NameIDFormat in the
	// metadata. If it is empty, neither has one and the identity provider chooses, as SAML2Int SDP-SP04 recommends.
	//
	// The NameID of an assertion that answers a request must have the same Format, other than unspecified, which any
	// identifier satisfies (SAMLCore §3.4.1.1, errata E15). One that hasn't is refused with ErrNameIDPolicyNotMet, see
	// AllowOtherNameIDFormat. An assertion that answers no request, which AllowIDPInitiated accepts, may have any.
	AuthnNameIDFormat saml.NameIDFormat

	// AllowOtherNameIDFormat accepts a NameID whose Format is not the AuthnNameIDFormat that was requested, which the
	// identity provider must not send (SAMLCore §3.4.1.1, errata E15). It is for an identity provider that ignores the
	// NameIDPolicy, or that is configured to send one format whatever is requested.
	//
	// Warning: the application must check the Format of the NameID before it uses it. An email address or a transient
	// identifier that is taken for a persistent one can be reassigned to someone else, who then has the account.
	AllowOtherNameIDFormat bool

	// EncryptNameID keeps the name identifier from intermediaries, such as the browser. Authentication
	// requests then have the encrypted format in the NameIDPolicy, which requires the identity provider to
	// send an EncryptedID (SAMLCore §3.4.1.1), and MakeLogoutRequest sends the identifier as an EncryptedID,
	// encrypted to the encryption key in the metadata of the identity provider (SAMLProfiles §4.4.5), or fails
	// if it has none. A service provider can't request a particular kind of identifier to be encrypted (errata
	// E6), so AuthnNameIDFormat is then only listed in the metadata, which the identity provider may use to
	// choose one, and is the Format of the NameID that MakeLogoutRequest encrypts.
	//
	// An assertion that answers a request must then have an EncryptedID in its Subject, also if the whole assertion is
	// encrypted. One that hasn't is refused with ErrNameIDPolicyNotMet, see AllowPlaintextNameID.
	//
	// An EncryptedID or EncryptedAttribute in an assertion is always decrypted, whether this is set or not.
	EncryptNameID bool

	// AllowPlaintextNameID accepts an assertion with no EncryptedID in its Subject although EncryptNameID is set, which
	// the identity provider must not send (SAMLCore §3.4.1.1). It is for an identity provider that ignores the
	// encrypted format, or that encrypts the whole assertion instead.
	//
	// Warning: unless the assertion is encrypted, the browser and anything else that the response passes through can
	// read the identifier.
	AllowPlaintextNameID bool

	// ContentEncryptionMethods lists the identifiers of the block ciphers that the service provider decrypts an
	// EncryptedAssertion, an EncryptedID or an EncryptedAttribute with, and anything encrypted with one that isn't
	// listed is refused before any key is decrypted. The supported algorithms are AES-128, AES-192 and AES-256,
	// each in GCM and in CBC mode, and empty means all of them.
	//
	// Triple DES, "http://www.w3.org/2001/04/xmlenc#tripledes-cbc", is only decrypted if it is listed, together with
	// every other algorithm that is to be. SAMLConformance §4.2 requires implementations to have it. It is for an
	// identity provider that can't encrypt with anything else.
	//
	// Warning: Triple DES is disallowed for encryption since 2024 (NIST SP 800-131A). Its block of 64 bits leaks
	// plaintext when much is encrypted with one key, and as the metadata lists it, an identity provider may choose it
	// over AES.
	//
	// A block cipher in CBC mode doesn't protect the integrity of what it encrypts, so a tampered ciphertext is a
	// chosen-ciphertext oracle (errata E93). Whether it is listed or not, CBC is therefore only decrypted when a
	// signature that verified covers the ciphertext: that of the Response for an EncryptedAssertion, or of an
	// ArtifactResponse that holds the Response, and for an EncryptedID or EncryptedAttribute also that of the
	// assertion it is in (SAMLCore §6.2). The signature of an assertion inside an EncryptedAssertion doesn't cover
	// the EncryptedAssertion, and an identity provider which signs only that assertion must encrypt with GCM.
	//
	// The metadata lists them as the md:EncryptionMethod of the encryption key, those in GCM mode first, so that an
	// identity provider which follows the Metadata Profile for Algorithm Support §2.5 chooses GCM. An identifier
	// that isn't supported is an error, which refuses everything that is encrypted, and the metadata then has no
	// encryption key.
	ContentEncryptionMethods []string

	// KeyTransportMethods lists the identifiers of the key transport algorithms that the service provider decrypts
	// the key of an encrypted element with, and is used like ContentEncryptionMethods. The supported algorithms are
	// RSA-OAEP-MGF1P, "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p", and the RSA-OAEP of XML Encryption 1.1,
	// "http://www.w3.org/2009/xmlenc11#rsa-oaep", and empty means both. The key must be an RSA key, as the
	// service provider doesn't agree keys with ECDH-ES.
	//
	// RSA PKCS #1 v1.5, "http://www.w3.org/2001/04/xmlenc#rsa-1_5", is only decrypted if it is listed, together with
	// every other algorithm that is to be, whether or not xmlenc.PKCS1v15 is registered. SAMLConformance §4.2 requires
	// implementations to have it. It is for an identity provider that can't use RSA-OAEP.
	//
	// Warning: whoever can have many ciphertexts decrypted, and can tell which of them had valid padding, such as by
	// the time it takes, can decrypt any message to the key (Bleichenbacher). It is therefore only decrypted when a
	// signature that verified covers it, as for CBC above, also with content in GCM mode. That leaves whoever can sign
	// as the identity provider. Use an EncryptionKey for this service provider alone, that signs nothing and is used
	// nowhere else.
	KeyTransportMethods []string

	// KeyTransportDigestMethods lists the identifiers of the digests that the service provider accepts for
	// RSA-OAEP, and also limits the hash of the MGF1 mask generation function of the RSA-OAEP of XML Encryption
	// 1.1 to those digests. The supported digests are SHA-1, SHA-256, SHA-384 and SHA-512, and empty means
	// all of them. SHA-1 is safe in OAEP, and is the default of XML Encryption §5.4.2, which an identity provider that
	// names no digest uses. When it is not listed, the metadata states the first digest that is. SHA-384 has two
	// standard identifiers, and either one allows both: "http://www.w3.org/2001/04/xmldsig-more#sha384" (RFC 9231
	// §2.1.3), which the metadata states, and "http://www.w3.org/2001/04/xmlenc#sha384" (XML Encryption 1.1 §5.8.3).
	KeyTransportDigestMethods []string

	// MetadataValidDuration is a duration used to calculate validUntil
	// attribute in the metadata endpoint.
	MetadataValidDuration time.Duration

	// ForceAuthn allows you to force re-authentication of users even if the user has a SSO session at the IdP. Whoever
	// delivers the request can take it out unless the identity provider requires a signature, so the assertion is held
	// to it too: one that states an older authentication than MaxAuthnAge allows is refused with ErrAuthnTooOld.
	ForceAuthn *bool

	// MaxAuthnAge is the longest time between the AuthnInstant of an assertion, which is when the user authenticated at
	// the identity provider, and the time at which the assertion is received. MaxClockSkew is allowed on top of it. An
	// assertion with no AuthnStatement that is recent enough is refused with ErrAuthnTooOld, whether or not the
	// response is solicited. Zero means MaxIssueDelay when ForceAuthn is true, and otherwise no limit. Set it if a user
	// may take longer than that to complete a login. It must not be negative, as every assertion would be refused.
	MaxAuthnAge time.Duration

	// IgnoreSessionNotOnOrAfter accepts an assertion for a login although the SessionNotOnOrAfter of one of its
	// AuthnStatements has passed. The session at the identity provider is then over, and SAMLProf §4.1.4.3 (errata E26) says
	// that one at the service provider SHOULD end with it, so such an assertion is otherwise refused with
	// ErrAssertedSessionExpired. MaxClockSkew is allowed on top of it. Only set it for an identity provider that states a
	// time which is of no use, such as that at which the user authenticated.
	IgnoreSessionNotOnOrAfter bool

	// RequestedAuthnContext allow you to specify the requested authentication
	// context in authentication requests. Whoever delivers the request can take it out unless the identity provider
	// requires a signature, so the assertion is held to it too: one with no AuthnStatement that satisfies it, by
	// AuthnContextEnforcer, is refused with ErrAuthnContextMismatch, whether or not the response is solicited.
	RequestedAuthnContext *saml.RequestedAuthnContext

	// AuthnContextEnforcer decides whether an assertion satisfies RequestedAuthnContext, and isn't used without one. If
	// it is nil, a DefaultAuthnContextEnforcer without a ranking is used, which needs the context to be one of those
	// that are requested, and which nothing satisfies with the better comparison. Set one with a Strength to accept a
	// stronger context with the minimum or better comparison, or one of your own for an identity provider that states
	// another context than it was asked for.
	AuthnContextEnforcer saml.AuthnContextEnforcer

	// Scoping is sent with every AuthnRequest if it is set: the identity providers that are accepted, how far the
	// request may be proxied, and on whose behalf it is made (SAMLCore §3.4.1.2).
	Scoping *saml.Scoping

	// AllowIdpInitiated.
	AllowIDPInitiated bool

	// DefaultRedirectURI where untracked requests (as of IDPInitiated) are redirected to.
	DefaultRedirectURI string

	// SignatureVerifier, if non-nil, allows you to implement an alternative way
	// to verify signatures. A signature whose algorithms SignatureMethods and DigestMethods don't allow is
	// refused before it is given one. A message with a signature on the HTTP-Redirect or HTTP-POST-SimpleSign
	// binding is refused unless it is a DetachedSignatureVerifier.
	SignatureVerifier SignatureVerifier

	// RequireExclusiveCanonicalization is the samlidp.Config field of the same name: when it is set, every XML
	// signature that the service provider verifies (on a Response, Assertion, ArtifactResponse, LogoutRequest,
	// LogoutResponse, and the rest) must use exclusive canonicalization (SAMLCore §5.4.3 and §5.4.4), and is refused
	// otherwise. It is held to before a SignatureVerifier is used, as the rest of the SAML profile is. It doesn't apply
	// to a signature on the HTTP-Redirect binding, which isn't an XML signature, or to the metadata of the identity
	// provider, which a MetadataVerifier verifies with a field of its own.
	RequireExclusiveCanonicalization bool

	// IgnoreSigningCertificateValidityPeriod is the samlidp.Config field of the same name: when it is set, a signature
	// of the identity provider is verified with the key of its certificate even if that certificate is expired or not
	// yet valid, as the Metadata Interoperability Profile expects (MetaIOP §2.5.1 and §2.6.1). It applies to XML
	// signatures and to those of the HTTP-Redirect binding, to the certificates of Store.IDPMetadata, and to the one
	// that IDPCertificate or IDPCertificateFingerprint gives. It doesn't apply to the certificates of a
	// MetadataVerifier. The ValidationContext that a SignatureVerifier is given has it set, but a SignatureVerifier
	// that doesn't use that context to verify the signature has to see to the validity period itself.
	IgnoreSigningCertificateValidityPeriod bool

	// MinimumSigningRSAKeySize is the shortest RSA key, in bits, that a signature of the identity provider is verified with,
	// whether it is in the metadata or is what IDPCertificate or IDPCertificateFingerprint gives. Defaults to
	// saml.DefaultMinimumRSAKeySize, the smallest that SAML2Int allows (SDP-MD06). Whoever finds the private key of a shorter
	// one can log in as anyone, so only set it lower for an identity provider that can't change its key. crypto/rsa verifies
	// nothing with a key shorter than 1024 bits whatever this is set to, unless GODEBUG has rsa1024min=0. A key on an elliptic
	// curve of fewer than saml.DefaultMinimumECKeySize bits is never used (SDP-MD07). It doesn't apply to a MetadataVerifier.
	MinimumSigningRSAKeySize int

	// SignatureMethods lists the identifiers of the signature algorithms that the service provider accepts on what it
	// receives: the SignatureMethod of the XML signature of a Response, an Assertion, an ArtifactResponse and a
	// LogoutResponse, and the SigAlg of a LogoutResponse signed on the HTTP-Redirect binding. A message signed with an
	// algorithm that isn't listed is refused as one whose signature is invalid. The supported algorithms are RSA and
	// ECDSA, each with SHA-1, SHA-256, SHA-384 or SHA-512, and empty means all of them but those with SHA-1, which is
	// no longer collision resistant (RFC 6194). To accept SHA-1 from an identity provider that can't sign with anything
	// else, list every algorithm to accept, with "http://www.w3.org/2000/09/xmldsig#rsa-sha1" or
	// "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1" among them, and list the SHA-1 digest in DigestMethods. An
	// identifier that isn't supported is an error, which refuses every signed message. They are the samlidp.Config
	// fields of the same name, and have no effect on SignatureMethod, which is what the service provider signs with, or
	// on the MetadataVerifier of a MetadataResolver, which has lists of its own.
	//
	// ML-DSA is supported too, and only accepted if it is listed: "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44",
	// "#ml-dsa-65" or "#ml-dsa-87" of the same namespace, which are the identifiers of an Internet-Draft and may
	// change.
	SignatureMethods []string

	// DigestMethods lists the identifiers of the digest algorithms that the service provider accepts in the XML
	// signature of what it receives, and is used like SignatureMethods. Every Reference of a signature must name
	// one of them. The supported digests are SHA-1, SHA-256, SHA-384 and SHA-512, and empty means all of them but
	// SHA-1, which is "http://www.w3.org/2000/09/xmldsig#sha1". It doesn't apply to a signature on the
	// HTTP-Redirect binding, which has no digest of its own, or to KeyTransportDigestMethods, which is for
	// encryption.
	DigestMethods []string

	// SignatureMethod is the signature algorithm for what the service provider signs: its authentication requests,
	// logout messages, artifact resolution requests, queries and metadata. If it is empty, a message is signed with the
	// first alg:SigningMethod in the metadata of the identity provider that Key can be used with, and the first
	// alg:DigestMethod, but never with SHA-1 (Metadata Profile for Algorithm Support §2.5). For metadata, and an
	// identity provider that lists none of them, the default for Key is used, which is RSA-SHA256, or ECDSA with the
	// hash that matches the curve. An ML-DSA key has no default.
	//
	// The method specified here must be consistent with the type of Key.
	//
	// If Key is an RSA key, then this must be one of dsig.RSASHA1SignatureMethod,
	// dsig.RSASHA256SignatureMethod, dsig.RSASHA384SignatureMethod, or
	// dsig.RSASHA512SignatureMethod:
	//
	// If Key is an ECDSA key, then this must be one of dsig.ECDSASHA1SignatureMethod,
	// dsig.ECDSASHA256SignatureMethod, dsig.ECDSASHA384SignatureMethod, or
	// dsig.ECDSASHA512SignatureMethod.
	SignatureMethod string

	// SendUnsignedAuthnRequests sends an AuthnRequest without a signature, although SAMLCore §3.4.1 says that it SHOULD
	// be signed, and makes the metadata say that they aren't. Without it each is signed if Key is set. Only set it for
	// an identity provider that refuses a signed request, for example as it can't be given Certificate. Without a
	// signature anybody can make a request that is taken for one of this service provider, and can change what one asks
	// for, such as ForceAuthn or the RequestedAuthnContext, on its way through the browser. It doesn't apply to other
	// messages.
	SendUnsignedAuthnRequests bool

	// AssertionConsumerBindings are the bindings that ParseResponse accepts a response on, of HTTPPostBinding,
	// HTTPArtifactBinding and HTTPPostSimpleSignBinding. Empty means all of them. The metadata lists an
	// AssertionConsumerService at AcsURL for each, and none for another, as it must not for one that isn't supported
	// (SAML2Int SDP-MD04), and a response isn't requested on another. The index of a binding is the same whichever are
	// here. Without HTTPArtifactBinding no artifact is resolved, so the service provider makes no request to the
	// identity provider for a login. See CheckAssertionConsumerBindings.
	//
	// With only HTTPPostSimpleSignBinding a form without a SimpleSign signature is accepted too, as that binding also allows
	// XML signatures (SimpleSign §2.4). It must then have those that a form on HTTPPostBinding needs.
	//
	// ParseXMLResponse and ParseXMLArtifactResponse aren't told the binding, so they accept a message all the same. An
	// application that receives responses itself on another binding, such as PAOS, adds that endpoint to the metadata.
	AssertionConsumerBindings []string

	// LogoutBindings are the bindings that the metadata lists a SingleLogoutService at SloURL for. If it is empty the
	// metadata lists none. HandleLogoutRequest serves HTTPRedirectBinding, HTTPPostBinding,
	// HTTPPostSimpleSignBinding and SOAPBinding.
	LogoutBindings []string

	// RequestAcsByIndex has an AuthnRequest name the AssertionConsumerService by its index in Metadata, in an
	// AssertionConsumerServiceIndex, instead of by AcsURL and the binding of the response, which are mutually exclusive
	// with it (SAMLCore §3.4.1). The identity provider must have the metadata of this service provider, with the
	// indexes that Metadata gives. The response is still only accepted at AcsURL.
	RequestAcsByIndex bool

	// ScriptNonce, if it is not nil, returns the nonce of the script that submits the form of a page which
	// HandleLogoutRequest or samlsp/middleware writes in answer to the request, or an empty string for none. It is for
	// an application that is served with a Content-Security-Policy of its own, which must allow the script by that
	// nonce. The policy that the page is sent with doesn't need it, as that allows the script by its hash. XHTML 1.0
	// has no nonce attribute, so the page isn't valid XHTML with one.
	ScriptNonce func(r *http.Request) string

	// ValidateAudienceRestriction allows you to override the default audience validation
	// for an assertion. If nil, the default audience validation is used.
	ValidateAudienceRestriction func(assertion *saml.Assertion) error

	// ValidateCondition is given each condition of an assertion that SAML itself doesn't define, and returns nil only if
	// it understands the condition and the condition holds. An assertion with a condition that is not understood MUST be
	// rejected (SAMLCore §2.5.1.1), so if this is nil an assertion that has one is refused, and one that accepts every
	// condition ignores restrictions that the identity provider put on the assertion.
	//
	// It is called once the signature is verified and before the rest of the assertion is validated, for a login and for
	// the answer to a query, so that it returns nil doesn't mean that the assertion is accepted.
	ValidateCondition func(ctx context.Context, condition ExtensionCondition) error

	// ValidateRequestID allows you to override the default request ID validation.
	// If nil, the default request ID validation is used, and the assertion must answer the same request as the response.
	// What it returns is only about the response: the assertion must still answer one of possibleRequestIDs, or none if
	// AllowIDPInitiated is set.
	ValidateRequestID func(response saml.Response, possibleRequestIDs []string) error

	// MaxClockSkew is how far the clock of the identity provider may be behind or ahead of the clock of this service
	// provider. It is allowed for, in either direction, on every IssueInstant, NotBefore and NotOnOrAfter that the
	// identity provider states (SAML2Int SDP-G01). Zero means three minutes, and a negative value means none,
	// so that every time is checked exactly.
	MaxClockSkew time.Duration

	// MaxIssueDelay is the longest time between the IssueInstant of a message or an assertion and the time at which it
	// is received, so that an old one is not accepted. MaxClockSkew is allowed on top of it, at both ends: a message is
	// accepted from MaxClockSkew before its IssueInstant until MaxIssueDelay and MaxClockSkew after it. Defaults to
	// DefaultMaxIssueDelay, and must not be negative, as every message would be refused.
	MaxIssueDelay time.Duration

	// Clock gives the time of what the service provider issues, and the time at which what it receives must
	// be valid, including the certificates that signatures are verified with. If it is nil, it is that of the system.
	// A ReplayStore with a clock of its own must agree with it, as a MemoryReplayStore does when its Clock
	// is this one: see ReplayStore.
	Clock saml.Clock
}

// GetKey implements SigningConfigProvider.
func (c *Config) GetKey(_ context.Context) crypto.Signer {
	return c.Key
}

// GetCertificate implements SigningConfigProvider.
func (c *Config) GetCertificate(_ context.Context) *x509.Certificate {
	return c.Certificate
}

// GetIntermediates implements SigningConfigProvider.
func (c *Config) GetIntermediates(_ context.Context) []*x509.Certificate {
	return c.Intermediates
}

// GetAdditionalSigningCertificates implements SigningConfigProvider.
func (c *Config) GetAdditionalSigningCertificates(_ context.Context) []*x509.Certificate {
	return c.AdditionalSigningCertificates
}

// GetSignatureMethod implements SigningConfigProvider.
func (c *Config) GetSignatureMethod(_ context.Context) string {
	return c.SignatureMethod
}

// GetEncryptionCertificate implements DecryptionKeyConfigProvider.
func (c *Config) GetEncryptionCertificate(_ context.Context) *x509.Certificate {
	return c.EncryptionCertificate
}

// GetEncryptionKey implements DecryptionKeyConfigProvider.
func (c *Config) GetEncryptionKey(_ context.Context) crypto.PrivateKey {
	return c.EncryptionKey
}

// GetDecryptionKeys implements DecryptionKeyConfigProvider.
func (c *Config) GetDecryptionKeys(_ context.Context) []saml.DecryptionKey {
	return c.DecryptionKeys
}

// GetEntityID implements EndpointConfigProvider.
func (c *Config) GetEntityID(_ context.Context) string {
	return c.EntityID
}

// GetMetadataURL implements EndpointConfigProvider.
func (c *Config) GetMetadataURL(_ context.Context) url.URL {
	return c.MetadataURL
}

// GetAcsURL implements EndpointConfigProvider.
func (c *Config) GetAcsURL(_ context.Context) url.URL {
	return c.AcsURL
}

// GetSloURL implements EndpointConfigProvider.
func (c *Config) GetSloURL(_ context.Context) url.URL {
	return c.SloURL
}

// GetAssertionConsumerBindings implements EndpointConfigProvider.
func (c *Config) GetAssertionConsumerBindings(_ context.Context) []string {
	return c.AssertionConsumerBindings
}

// GetLogoutBindings implements EndpointConfigProvider.
func (c *Config) GetLogoutBindings(_ context.Context) []string {
	return c.LogoutBindings
}

// GetDefaultRedirectURI implements EndpointConfigProvider.
func (c *Config) GetDefaultRedirectURI(_ context.Context) string {
	return c.DefaultRedirectURI
}

// GetMetadataValidDuration implements EndpointConfigProvider.
func (c *Config) GetMetadataValidDuration(_ context.Context) time.Duration {
	return c.MetadataValidDuration
}

// GetIDPCertificate implements TrustConfigProvider.
func (c *Config) GetIDPCertificate(_ context.Context) *string {
	return c.IDPCertificate
}

// GetIDPCertificateFingerprint implements TrustConfigProvider.
func (c *Config) GetIDPCertificateFingerprint(_ context.Context) *string {
	return c.IDPCertificateFingerprint
}

// GetIDPCertificateFingerprintAlgorithm implements TrustConfigProvider.
func (c *Config) GetIDPCertificateFingerprintAlgorithm(_ context.Context) *string {
	return c.IDPCertificateFingerprintAlgorithm
}

// GetIDPArtifactSourceID implements TrustConfigProvider.
func (c *Config) GetIDPArtifactSourceID(_ context.Context) *[20]byte {
	return c.IDPArtifactSourceID
}

// GetSignatureVerifier implements TrustConfigProvider.
func (c *Config) GetSignatureVerifier(_ context.Context) SignatureVerifier {
	return c.SignatureVerifier
}

// GetSignatureMethods implements SignatureVerificationConfigProvider.
func (c *Config) GetSignatureMethods(_ context.Context) []string {
	return c.SignatureMethods
}

// GetDigestMethods implements SignatureVerificationConfigProvider.
func (c *Config) GetDigestMethods(_ context.Context) []string {
	return c.DigestMethods
}

// GetRequireExclusiveCanonicalization implements SignatureVerificationConfigProvider.
func (c *Config) GetRequireExclusiveCanonicalization(_ context.Context) bool {
	return c.RequireExclusiveCanonicalization
}

// GetMinimumSigningRSAKeySize implements SignatureVerificationConfigProvider.
func (c *Config) GetMinimumSigningRSAKeySize(_ context.Context) int {
	return c.MinimumSigningRSAKeySize
}

// GetIgnoreSigningCertificateValidityPeriod implements SignatureVerificationConfigProvider.
func (c *Config) GetIgnoreSigningCertificateValidityPeriod(_ context.Context) bool {
	return c.IgnoreSigningCertificateValidityPeriod
}

// GetContentEncryptionMethods implements EncryptionConfigProvider.
func (c *Config) GetContentEncryptionMethods(_ context.Context) []string {
	return c.ContentEncryptionMethods
}

// GetKeyTransportMethods implements EncryptionConfigProvider.
func (c *Config) GetKeyTransportMethods(_ context.Context) []string {
	return c.KeyTransportMethods
}

// GetKeyTransportDigestMethods implements EncryptionConfigProvider.
func (c *Config) GetKeyTransportDigestMethods(_ context.Context) []string {
	return c.KeyTransportDigestMethods
}

// GetAuthnNameIDFormat implements RequestConfigProvider.
func (c *Config) GetAuthnNameIDFormat(_ context.Context) saml.NameIDFormat {
	return c.AuthnNameIDFormat
}

// GetEncryptNameID implements RequestConfigProvider.
func (c *Config) GetEncryptNameID(_ context.Context) bool {
	return c.EncryptNameID
}

// GetForceAuthn implements RequestConfigProvider.
func (c *Config) GetForceAuthn(_ context.Context) *bool {
	return c.ForceAuthn
}

// GetRequestedAuthnContext implements RequestConfigProvider.
func (c *Config) GetRequestedAuthnContext(_ context.Context) *saml.RequestedAuthnContext {
	return c.RequestedAuthnContext
}

// GetScoping implements RequestConfigProvider.
func (c *Config) GetScoping(_ context.Context) *saml.Scoping {
	return c.Scoping
}

// GetRequestAcsByIndex implements RequestConfigProvider.
func (c *Config) GetRequestAcsByIndex(_ context.Context) bool {
	return c.RequestAcsByIndex
}

// GetAllowIDPInitiated implements ResponseConfigProvider.
func (c *Config) GetAllowIDPInitiated(_ context.Context) bool {
	return c.AllowIDPInitiated
}

// GetMaxAuthnAge implements ResponseConfigProvider.
func (c *Config) GetMaxAuthnAge(_ context.Context) time.Duration {
	return c.MaxAuthnAge
}

// GetIgnoreSessionNotOnOrAfter implements ResponseConfigProvider.
func (c *Config) GetIgnoreSessionNotOnOrAfter(_ context.Context) bool {
	return c.IgnoreSessionNotOnOrAfter
}

// GetAuthnContextEnforcer implements ResponseConfigProvider.
func (c *Config) GetAuthnContextEnforcer(_ context.Context) saml.AuthnContextEnforcer {
	return c.AuthnContextEnforcer
}

// GetValidateAudienceRestriction implements ResponseConfigProvider.
func (c *Config) GetValidateAudienceRestriction(_ context.Context) func(assertion *saml.Assertion) error {
	return c.ValidateAudienceRestriction
}

// GetValidateCondition implements ResponseConfigProvider.
func (c *Config) GetValidateCondition(_ context.Context) func(ctx context.Context, condition ExtensionCondition) error {
	return c.ValidateCondition
}

// GetValidateRequestID implements ResponseConfigProvider.
func (c *Config) GetValidateRequestID(_ context.Context) func(response saml.Response, possibleRequestIDs []string) error {
	return c.ValidateRequestID
}

// GetScriptNonce implements ResponseConfigProvider.
func (c *Config) GetScriptNonce(_ context.Context) func(r *http.Request) string {
	return c.ScriptNonce
}

// GetClock implements ClockConfigProvider.
func (c *Config) GetClock(_ context.Context) saml.Clock {
	return c.Clock
}

// GetMaxClockSkew implements ClockConfigProvider.
func (c *Config) GetMaxClockSkew(_ context.Context) time.Duration {
	return c.MaxClockSkew
}

// GetMaxIssueDelay implements ClockConfigProvider.
func (c *Config) GetMaxIssueDelay(_ context.Context) time.Duration {
	return c.MaxIssueDelay
}

// GetAllowInsecureArtifactResolution implements CompatibilityConfigProvider.
func (c *Config) GetAllowInsecureArtifactResolution(_ context.Context) bool {
	return c.AllowInsecureArtifactResolution
}

// GetAllowInsecureQuery implements CompatibilityConfigProvider.
func (c *Config) GetAllowInsecureQuery(_ context.Context) bool {
	return c.AllowInsecureQuery
}

// GetAllowInsecureIdentityProviderEndpoints implements CompatibilityConfigProvider.
func (c *Config) GetAllowInsecureIdentityProviderEndpoints(_ context.Context) bool {
	return c.AllowInsecureIdentityProviderEndpoints
}

// GetAllowLongRelayState implements CompatibilityConfigProvider.
func (c *Config) GetAllowLongRelayState(_ context.Context) bool {
	return c.AllowLongRelayState
}

// GetAllowUnsignedLogoutResponse implements CompatibilityConfigProvider.
func (c *Config) GetAllowUnsignedLogoutResponse(_ context.Context) bool {
	return c.AllowUnsignedLogoutResponse
}

// GetAllowExpiredIDPMetadata implements CompatibilityConfigProvider.
func (c *Config) GetAllowExpiredIDPMetadata(_ context.Context) bool {
	return c.AllowExpiredIDPMetadata
}

// GetAllowMissingResponseIssuer implements CompatibilityConfigProvider.
func (c *Config) GetAllowMissingResponseIssuer(_ context.Context) bool {
	return c.AllowMissingResponseIssuer
}

// GetAllowOtherNameIDFormat implements CompatibilityConfigProvider.
func (c *Config) GetAllowOtherNameIDFormat(_ context.Context) bool {
	return c.AllowOtherNameIDFormat
}

// GetAllowPlaintextNameID implements CompatibilityConfigProvider.
func (c *Config) GetAllowPlaintextNameID(_ context.Context) bool {
	return c.AllowPlaintextNameID
}

// GetAcceptDERSignatures implements CompatibilityConfigProvider.
func (c *Config) GetAcceptDERSignatures(_ context.Context) bool {
	return c.AcceptDERSignatures
}

// GetSendUnsignedAuthnRequests implements CompatibilityConfigProvider.
func (c *Config) GetSendUnsignedAuthnRequests(_ context.Context) bool {
	return c.SendUnsignedAuthnRequests
}

// GetHTTPClient implements HTTPClientConfigProvider.
func (c *Config) GetHTTPClient(_ context.Context) *http.Client {
	return c.HTTPClient
}

var (
	_ Configurator = (*Config)(nil)
)
