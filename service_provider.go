// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/base64binary"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/rsakey"
	"authelia.com/provider/saml/internal/xmlrv"
)

// NameIDFormat is the format of the id.
type NameIDFormat string

// Element returns an XML element representation of n.
func (n NameIDFormat) Element() *etree.Element {
	el := etree.NewElement("")
	el.SetText(string(n))

	return el
}

// ValidationContext is the signature validation context given to a SignatureVerifier. It is exported
// so that SignatureVerifier can be implemented outside of this module.
type ValidationContext = dsig.ValidationContext

// SignatureVerifier verifies a signature
//
// Can be implemented in order to override ServiceProvider's default
// way of verifying signatures.
type SignatureVerifier interface {
	VerifySignature(validationContext *ValidationContext, el *etree.Element) error
}

// ServiceProvider implements SAML Service provider.
//
// In SAML, service providers delegate responsibility for identifying
// clients to an identity provider. If you are writing an application
// that uses passwords (or whatever) stored somewhere else, then you
// are service provider.
//
// See the example directory for an example of a web application using
// the service provider interface.
type ServiceProvider struct {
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
	EncryptionKey         crypto.PrivateKey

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
	// The requirements, and the limit of four keys, are those of IdentityProviderConfig.DecryptionKeys, except that only
	// RSA keys are supported, and the key to decrypt with is chosen in the same way.
	DecryptionKeys []DecryptionKey

	// HTTPClient to use during SAML artifact resolution and for an AttributeQuery. It should have a timeout, as
	// the default of 30 seconds only applies when this is not set. Its CheckRedirect is not used because
	// redirects are not followed.
	HTTPClient *http.Client

	// IDPArtifactSourceID is the SourceID of the artifacts of the identity provider, by which an artifact says who
	// issued it (SAMLBind §3.6.4.2). An artifact with any other is refused without contacting the identity provider.
	// If it is nil, it is ArtifactSourceID of the entity ID in the metadata of the identity provider, as SAMLBind §3.6.4
	// recommends. Set it only for an identity provider that chose another.
	IDPArtifactSourceID *[20]byte

	// AllowInsecureArtifactResolution allows an artifact to be resolved at an ArtifactResolutionService whose URL is
	// plain http, on a host which is not loopback. By default such an artifact is refused.
	//
	// Enabling this is a risk. SAMLBind §3.6.5.2 leaves the protection of the exchange to the environment, and the
	// response holds an assertion, which anyone who can read it in transit sees unless it is encrypted. It is only meant
	// for testing, or for a network where something other than TLS provides that confidentiality.
	AllowInsecureArtifactResolution bool

	// AllowInsecureQuery allows an AttributeQuery, an AuthnQuery or an AssertionIDRequest to be sent to an endpoint whose
	// URL is plain http, on a host which is not loopback. By default such a request is not sent.
	//
	// Enabling this is a risk. A query names a principal, and the answer to any of them holds assertions about one, which
	// anyone who can read them in transit sees unless they are encrypted. It is only meant for testing, or for a network
	// where something other than TLS provides that confidentiality.
	AllowInsecureQuery bool

	// AllowInsecureIdentityProviderEndpoints allows a user to be sent to a SingleSignOnService or SingleLogoutService of
	// the identity provider whose URL is plain http, on a host which is not loopback. By default such an endpoint is used
	// as little as if the metadata did not have it, as SAMLProf §4.1.3.3 and §4.4.3.1 recommend TLS for these exchanges.
	//
	// Enabling this is a risk. Anyone who can read or change what is sent there can send the user to a page of their own
	// that asks for the password, and sees who logs in where. It is only meant for testing.
	AllowInsecureIdentityProviderEndpoints bool

	// AllowLongRelayState allows a request to be sent with a RelayState that is longer than MaxRelayStateLength, which
	// SAMLBind §3.4.3 and §3.5.3 forbid. An identity provider may refuse or truncate it. A LogoutResponse returns the
	// RelayState of its request whatever its length, as §3.1.1 requires.
	AllowLongRelayState bool

	// AllowUnsignedLogoutResponse accepts a LogoutResponse on the front channel that has no signature. SAMLProf
	// §4.4.4.2 requires that the identity provider authenticates itself, which on the HTTP-Redirect and HTTP-POST bindings
	// only a signature does (SAMLBind §3.4.5.2 and §3.5.5.2). It is for an identity provider that can't be made to sign it, such as Keycloak when Sign documents is off for the client and its administrator won't turn it on.
	//
	// Anyone who knows the ID of the LogoutRequest, such as the user, can then make the answer. All that it can do is say
	// that the logout which was asked for succeeded, or that it didn't, so end the session at the service provider before
	// the LogoutRequest is sent, as samlsp does. A LogoutResponse that has a signature is still refused if that isn't valid.
	// A LogoutRequest must always be signed.
	AllowUnsignedLogoutResponse bool

	// AcceptDERSignatures accepts an ECDSA signature of the identity provider whose value is the DER encoding of r and s,
	// as well as one that is r||s. It applies to every signature the service provider verifies, except one that a
	// SignatureVerifier does.
	//
	// XML Signature 1.1 §6.4.3 requires r||s, so unset, a signature in DER is refused. Some implementations write DER all
	// the same, among them OpenSAML on the HTTP-Redirect and HTTP-POST-SimpleSign bindings. The encoding doesn't change
	// which keys and algorithms are accepted. What the service provider signs is always r||s.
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

	// IDPMetadata is the metadata from the identity provider. It isn't used once its validUntil has passed, see
	// AllowExpiredIDPMetadata, so metadata that has one needs an IDPMetadataProvider, or an application that replaces
	// it in time. ParseIdentityProviderMetadata parses and checks it.
	IDPMetadata *EntityDescriptor

	// IDPMetadataProvider, if it isn't nil, gives the metadata of the identity provider, and IDPMetadata isn't used. An
	// IdentityProviderMetadataResolver is one, which loads the metadata and keeps it fresh.
	IDPMetadataProvider IdentityProviderMetadataProvider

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
	// certificate.
	// If this field is specified, IDPCertificateFingerprint must also be specified, and IDPCertificate must not be specified.
	IDPCertificateFingerprintAlgorithm *string

	// IDPCertificate to use as idp public certificate. If this field is specified, IDPCertificateFingerprint and
	// IDPCertificateFingerprintAlgorithm must not be specified.
	IDPCertificate *string

	// AuthnNameIDFormat is the Format in the NameIDPolicy of authentication requests, and the NameIDFormat in the metadata.
	// If it is empty, neither has one and the identity provider chooses, as SAML2Int SDP-SP04 recommends.
	//
	// The NameID of an assertion that answers a request must have the same Format, other than unspecified, which any
	// identifier satisfies (SAMLCore §3.4.1.1, errata E15). One that hasn't is refused with ErrNameIDPolicyNotMet, see
	// AllowOtherNameIDFormat. An assertion that answers no request, which AllowIDPInitiated accepts, may have any.
	AuthnNameIDFormat NameIDFormat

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
	// the identity provider must not send (SAMLCore §3.4.1.1). It is for an identity provider that ignores the encrypted
	// format, or that encrypts the whole assertion instead.
	//
	// Warning: unless the assertion is encrypted, the browser and anything else that the response passes through can read
	// the identifier.
	AllowPlaintextNameID bool

	// ContentEncryptionMethods lists the identifiers of the block ciphers that the service provider decrypts an
	// EncryptedAssertion, an EncryptedID or an EncryptedAttribute with, and anything encrypted with one that isn't
	// listed is refused before any key is decrypted. The supported algorithms are AES-128, AES-192 and AES-256,
	// each in GCM and in CBC mode, and empty means all of them.
	//
	// Triple DES, "http://www.w3.org/2001/04/xmlenc#tripledes-cbc", is only decrypted if it is listed, together with every
	// other algorithm that is to be. SAMLConformance §4.2 requires implementations to have it. It is for an identity
	// provider that can't encrypt with anything else.
	//
	// Warning: Triple DES is disallowed for encryption since 2024 (NIST SP 800-131A). Its block of 64 bits leaks plaintext
	// when much is encrypted with one key, and as the metadata lists it, an identity provider may choose it over AES.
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
	// RSA PKCS #1 v1.5, "http://www.w3.org/2001/04/xmlenc#rsa-1_5", is only decrypted if it is listed, together with every
	// other algorithm that is to be, whether or not xmlenc.PKCS1v15 is registered. SAMLConformance §4.2 requires
	// implementations to have it. It is for an identity provider that can't use RSA-OAEP.
	//
	// Warning: whoever can have many ciphertexts decrypted, and can tell which of them had valid padding, such as by the
	// time it takes, can decrypt any message to the key (Bleichenbacher). It is therefore only decrypted when a signature
	// that verified covers it, as for CBC above, also with content in GCM mode. That leaves whoever can sign as the
	// identity provider. Use an EncryptionKey for this service provider alone, that signs nothing and is used nowhere else.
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

	// ForceAuthn allows you to force re-authentication of users even if the user
	// has a SSO session at the IdP. Whoever delivers the request can take it out unless the identity provider requires a
	// signature, so the assertion is held to it too: one that states an older authentication than MaxAuthnAge allows is
	// refused with ErrAuthnTooOld.
	ForceAuthn *bool

	// MaxAuthnAge is the longest time between the AuthnInstant of an assertion, which is when the user authenticated at the
	// identity provider, and the time at which the assertion is received. MaxClockSkew is allowed on top of it. An
	// assertion with no AuthnStatement that is recent enough is refused with ErrAuthnTooOld, whether or not the
	// response is solicited. Zero means MaxIssueDelay when ForceAuthn is true, and otherwise no limit. Set it if a user
	// may take longer than that to complete a login. It must not be negative, as every assertion would be refused.
	MaxAuthnAge time.Duration

	// RequestedAuthnContext allow you to specify the requested authentication
	// context in authentication requests. Whoever delivers the request can take it out unless the identity provider
	// requires a signature, so the assertion is held to it too: one with no AuthnStatement that satisfies it, by
	// AuthnContextEnforcer, is refused with ErrAuthnContextMismatch, whether or not the response is solicited.
	RequestedAuthnContext *RequestedAuthnContext

	// AuthnContextEnforcer decides whether an assertion satisfies RequestedAuthnContext, and isn't used without one. If it
	// is nil, a DefaultAuthnContextEnforcer without a ranking is used, which needs the context to be one of those that
	// are requested, and which nothing satisfies with the better comparison. Set one with a Strength to accept a stronger
	// context with the minimum or better comparison, or one of your own for an identity provider that states another
	// context than it was asked for.
	AuthnContextEnforcer AuthnContextEnforcer

	// Scoping is sent with every AuthnRequest if it is set: the identity providers that are accepted, how far the
	// request may be proxied, and on whose behalf it is made (SAMLCore §3.4.1.2).
	Scoping *Scoping

	// AllowIdpInitiated.
	AllowIDPInitiated bool

	// DefaultRedirectURI where untracked requests (as of IDPInitiated) are redirected to.
	DefaultRedirectURI string

	// SignatureVerifier, if non-nil, allows you to implement an alternative way
	// to verify signatures. A signature whose algorithms SignatureMethods and DigestMethods don't allow is
	// refused before it is given one.
	SignatureVerifier SignatureVerifier

	// RequireExclusiveCanonicalization is the IdentityProvider field of the same name: when it is set, every XML
	// signature that the service provider verifies (on a Response, Assertion, ArtifactResponse, LogoutRequest,
	// LogoutResponse, and the rest) must use exclusive canonicalization (SAMLCore §5.4.3 and §5.4.4), and is
	// refused otherwise. It is held to before a SignatureVerifier is used, as the rest of the SAML profile is. It
	// doesn't apply to a signature on the HTTP-Redirect binding, which isn't an XML signature, or to the metadata
	// of the identity provider, which a MetadataVerifier verifies with a field of its own.
	RequireExclusiveCanonicalization bool

	// IgnoreSigningCertificateValidityPeriod is the IdentityProvider field of the same name: when it is set, a
	// signature of the identity provider is verified with the key of its certificate even if that certificate is
	// expired or not yet valid, as the Metadata Interoperability Profile expects (MetaIOP §2.5.1 and §2.6.1). It
	// applies to XML signatures and to those of the HTTP-Redirect binding, to the certificates of IDPMetadata, and
	// to the one that IDPCertificate or IDPCertificateFingerprint gives. It doesn't apply to the certificates of a
	// MetadataVerifier. The ValidationContext that a SignatureVerifier is given has it set, but a SignatureVerifier
	// that doesn't use that context to verify the signature has to see to the validity period itself.
	IgnoreSigningCertificateValidityPeriod bool

	// SignatureMethods lists the identifiers of the signature algorithms that the service provider accepts on what
	// it receives: the SignatureMethod of the XML signature of a Response, an Assertion, an ArtifactResponse and a
	// LogoutResponse, and the SigAlg of a LogoutResponse signed on the HTTP-Redirect binding. A message signed with
	// an algorithm that isn't listed is refused as one whose signature is invalid. The supported algorithms are RSA
	// and ECDSA, each with SHA-1, SHA-256, SHA-384 or SHA-512, and empty means all of them but those with SHA-1,
	// which is no longer collision resistant (RFC 6194). To accept SHA-1 from an identity provider that can't sign
	// with anything else, list every algorithm to accept, with "http://www.w3.org/2000/09/xmldsig#rsa-sha1" or
	// "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1" among them, and list the SHA-1 digest in DigestMethods.
	// An identifier that isn't supported is an error, which refuses every signed message. They are the
	// IdentityProvider fields of the same name, and have no effect on SignatureMethod, which is what the service
	// provider signs with, or on the MetadataVerifier of a MetadataResolver, which has lists of its own.
	//
	// ML-DSA is supported too, and only accepted if it is listed: "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44",
	// "#ml-dsa-65" or "#ml-dsa-87" of the same namespace, which are the identifiers of an Internet-Draft and may change.
	SignatureMethods []string

	// DigestMethods lists the identifiers of the digest algorithms that the service provider accepts in the XML
	// signature of what it receives, and is used like SignatureMethods. Every Reference of a signature must name
	// one of them. The supported digests are SHA-1, SHA-256, SHA-384 and SHA-512, and empty means all of them but
	// SHA-1, which is "http://www.w3.org/2000/09/xmldsig#sha1". It doesn't apply to a signature on the
	// HTTP-Redirect binding, which has no digest of its own, or to KeyTransportDigestMethods, which is for
	// encryption.
	DigestMethods []string

	// SignatureMethod is the signature algorithm for what the service provider signs: its authentication requests, logout
	// messages, artifact resolution requests, queries and metadata. If it is empty, a message is signed with the first
	// alg:SigningMethod in the metadata of the identity provider that Key can be used with, and the first alg:DigestMethod,
	// but never with SHA-1 (Metadata Profile for Algorithm Support §2.5). For metadata, and an identity provider that lists
	// none of them, the default for Key is used, which is RSA-SHA256, or ECDSA with the hash that matches the curve. An
	// ML-DSA key has no default.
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

	// SendUnsignedAuthnRequests sends an AuthnRequest without a signature, although SAMLCore §3.4.1 says that it SHOULD be
	// signed, and makes the metadata say that they aren't. Without it each is signed if Key is set. Only set it for an
	// identity provider that refuses a signed request, for example as it can't be given Certificate. Without a signature
	// anybody can make a request that is taken for one of this service provider, and can change what one asks for, such
	// as ForceAuthn or the RequestedAuthnContext, on its way through the browser. It doesn't apply to other messages.
	SendUnsignedAuthnRequests bool

	// LogoutBindings are the bindings that the metadata lists a SingleLogoutService at SloURL for. If it is empty the
	// metadata lists none. HandleLogoutRequest serves HTTPRedirectBinding, HTTPPostBinding,
	// HTTPPostSimpleSignBinding and SOAPBinding.
	LogoutBindings []string

	// RequestAcsByIndex has an AuthnRequest name the AssertionConsumerService by its index in Metadata, in an
	// AssertionConsumerServiceIndex, instead of by AcsURL and the binding of the response, which are mutually exclusive
	// with it (SAMLCore §3.4.1). The identity provider must have the metadata of this service provider, with the indexes that
	// Metadata gives. The response is still only accepted at AcsURL.
	RequestAcsByIndex bool

	// ScriptNonce, if it is not nil, returns the nonce of the script that submits the form of a page which HandleLogoutRequest
	// or samlsp writes in answer to the request, or an empty string for none. It is for an application that is served with a
	// Content-Security-Policy of its own, which must allow the script by that nonce. The policy that the page is sent with
	// doesn't need it, as that allows the script by its hash. XHTML 1.0 has no nonce attribute, so the page isn't valid
	// XHTML with one.
	ScriptNonce func(r *http.Request) string

	// ValidateAudienceRestriction allows you to override the default audience validation
	// for an assertion. If nil, the default audience validation is used.
	ValidateAudienceRestriction func(assertion *Assertion) error

	// ValidateRequestID allows you to override the default request ID validation.
	// If nil, the default request ID validation is used.
	ValidateRequestID func(response Response, possibleRequestIDs []string) error

	// MaxClockSkew is how far the clock of the identity provider may be behind or ahead of the clock of this service
	// provider. It is allowed for, in either direction, on every IssueInstant, NotBefore and NotOnOrAfter that the
	// identity provider states (SAML2Int SDP-G01). Zero means three minutes, and a negative value means none,
	// so that every time is checked exactly.
	MaxClockSkew time.Duration

	// MaxIssueDelay is the longest time between the IssueInstant of a message or an assertion and the time at which it is
	// received, so that an old one is not accepted. MaxClockSkew is allowed on top of it, at both ends: a message is
	// accepted from MaxClockSkew before its IssueInstant until MaxIssueDelay and MaxClockSkew after it. Defaults to
	// DefaultMaxIssueDelay, and must not be negative, as every message would be refused.
	MaxIssueDelay time.Duration

	// Clock gives the time of what the service provider issues, and the time at which what it receives must
	// be valid, including the certificates that signatures are verified with. If it is nil, it is that of the system.
	// A ReplayStore with a clock of its own must agree with it, as a MemoryReplayStore does when its Clock
	// is this one: see ReplayStore.
	Clock Clock

	// ReplayStore records the ID of every assertion the service provider accepts until the assertion expires, so that
	// an assertion which is presented again is refused with ErrReplayed, on any binding and whether or not the response
	// is solicited (SAMLProf §4.1.4.5). Defaults to a MemoryReplayStore of DefaultMemoryReplayStoreCapacity, which is
	// private to this ServiceProvider: service providers that run as several instances, or that are made anew for each
	// request, must set a store that they share, or an assertion can be used once at each of them.
	//
	// It also records every artifact of the HTTP-Artifact binding before it is resolved, for MaxIssueDelay and twice
	// MaxClockSkew, so that each is resolved once whether or not that succeeds (SAMLBind §3.6.5.2). Anyone can make up an
	// artifact, so without a ReplayStore they have a MemoryReplayStore of their own, which doesn't take the place of
	// assertions. A store that is set should have room for both.
	ReplayStore ReplayStore

	// defaultReplayStore is the *MemoryReplayStore that replayStore makes when ReplayStore is not set, kept like the
	// IdentityProvider field of the same name.
	defaultReplayStore unsafe.Pointer

	// defaultArtifactReplayStore is the *MemoryReplayStore that artifactReplayStore makes when ReplayStore is not set.
	defaultArtifactReplayStore unsafe.Pointer
}

// clockSkew returns the clock skew that MaxClockSkew allows.
func (sp *ServiceProvider) clockSkew() clockSkew {
	return newClockSkew(sp.MaxClockSkew)
}

// now returns the time of the Clock.
func (sp *ServiceProvider) now() time.Time {
	return clockTime(sp.Clock)
}

// maxIssueDelay returns MaxIssueDelay, or DefaultMaxIssueDelay if it is not set.
func (sp *ServiceProvider) maxIssueDelay() time.Duration {
	if sp.MaxIssueDelay == 0 {
		return DefaultMaxIssueDelay
	}

	return sp.MaxIssueDelay
}

// Metadata returns the service provider metadata. It lists SignatureMethods and DigestMethods, or their defaults, as the
// algorithms that the service provider accepts.
func (sp *ServiceProvider) Metadata() *EntityDescriptor {
	validDuration := DefaultValidDuration
	if sp.MetadataValidDuration > 0 {
		validDuration = sp.MetadataValidDuration
	}

	authnRequestsSigned := sp.signsAuthnRequests()
	wantAssertionsSigned := true
	validUntil := RelaxedTime{Time: sp.now().Add(validDuration)}

	var keyDescriptors []KeyDescriptor

	// The signing key is first, as WSO2 Identity Server only imports the first key, and only if it is for signing. The key is
	// published even if SignatureMethod is empty, as an ArtifactResolve and logout messages are signed with it all the same.
	if sp.Certificate != nil && (sp.SignatureMethod != "" || !isNilPrivateKey(sp.Key)) {
		keyDescriptors = append(keyDescriptors, KeyDescriptor{
			Use: "signing",
			KeyInfo: KeyInfo{
				X509Data: X509Data{
					X509Certificates: []X509Certificate{
						{Data: base64.StdEncoding.EncodeToString(sp.Certificate.Raw)},
					},
				},
			},
		})
	}

	if descriptor, ok := sp.encryptionKeyDescriptor(); ok {
		keyDescriptors = append(keyDescriptors, descriptor)
	}

	sloEndpoints := make([]Endpoint, len(sp.LogoutBindings))
	for i, binding := range sp.LogoutBindings {
		sloEndpoints[i] = Endpoint{Binding: binding, Location: sp.SloURL.String()}

		// A response over SOAP comes back on the connection of the request.
		if binding != SOAPBinding {
			sloEndpoints[i].ResponseLocation = sp.SloURL.String()
		}
	}

	var nameIDFormats []NameIDFormat
	if sp.AuthnNameIDFormat != "" {
		nameIDFormats = append(nameIDFormats, sp.AuthnNameIDFormat)
	}

	metadata := &EntityDescriptor{
		EntityID:   firstSet(sp.EntityID, sp.MetadataURL.String()),
		ValidUntil: validUntil,

		SPSSODescriptors: []SPSSODescriptor{
			{
				SSODescriptor: SSODescriptor{
					RoleDescriptor: RoleDescriptor{
						ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
						KeyDescriptors:             keyDescriptors,
					},
					SingleLogoutServices: sloEndpoints,
					NameIDFormats:        nameIDFormats,
				},
				AuthnRequestsSigned:  &authnRequestsSigned,
				WantAssertionsSigned: &wantAssertionsSigned,

				AssertionConsumerServices: sp.assertionConsumerServices(),
			},
		},
	}

	// Metadata Profile for Algorithm Support §2.4. Nothing is listed when the lists can't be used, as every signed message
	// is then refused.
	if policy, err := sp.signaturePolicy(); err == nil {
		metadata.describeSignaturePolicy(policy)
	}

	return metadata
}

// assertionConsumerServices returns the endpoints that the metadata lists for responses.
func (sp *ServiceProvider) assertionConsumerServices() []IndexedEndpoint {
	return []IndexedEndpoint{
		{
			Binding:  HTTPPostBinding,
			Location: sp.AcsURL.String(),
			Index:    1,
		},
		{
			Binding:  HTTPArtifactBinding,
			Location: sp.AcsURL.String(),
			Index:    2,
		},
		{
			Binding:  HTTPPostSimpleSignBinding,
			Location: sp.AcsURL.String(),
			Index:    3,
		},
	}
}

// requestAcs has req name the AssertionConsumerService that receives the response on binding: by its location and binding,
// or by its index if RequestAcsByIndex is set. A request must not have both (SAMLCore §3.4.1).
func (sp *ServiceProvider) requestAcs(req *AuthnRequest, binding string) error {
	if !sp.RequestAcsByIndex {
		req.AssertionConsumerServiceURL, req.ProtocolBinding = sp.AcsURL.String(), binding

		return nil
	}

	for _, endpoint := range sp.assertionConsumerServices() {
		if endpoint.Binding == binding {
			req.AssertionConsumerServiceIndex = strconv.Itoa(endpoint.Index)

			return nil
		}
	}

	return fmt.Errorf("saml: the metadata has no AssertionConsumerService to request by index for the binding %q", binding)
}

// scriptNonce returns the nonce of ScriptNonce for r, or an empty string if it is not set.
func (sp *ServiceProvider) scriptNonce(r *http.Request) string {
	if sp.ScriptNonce == nil {
		return ""
	}

	return sp.ScriptNonce(r)
}

// MakeRedirectAuthenticationRequest creates a SAML authentication request using
// the HTTP-Redirect binding. It returns a URL that we will redirect the user to
// in order to start the auth process.
func (sp *ServiceProvider) MakeRedirectAuthenticationRequest(relayState string) (*url.URL, error) {
	sp, err := sp.withCurrentIDPMetadata()
	if err != nil {
		return nil, err
	}

	location := sp.GetSSOBindingLocation(HTTPRedirectBinding)
	if location == "" {
		return nil, sp.noIDPEndpoint("SingleSignOnService", HTTPRedirectBinding)
	}

	req, err := sp.MakeAuthenticationRequest(location, HTTPRedirectBinding, HTTPPostBinding)
	if err != nil {
		return nil, err
	}

	return req.Redirect(relayState, sp)
}

// Redirect returns a URL suitable for using the redirect binding with the request, which is signed in
// the query if the service provider has a signature method.
// It returns an error that matches ErrRelayStateTooLong for a relayState that CheckRelayState refuses.
func (r *AuthnRequest) Redirect(relayState string, sp *ServiceProvider) (*url.URL, error) {
	if err := sp.CheckRelayState(relayState); err != nil {
		return nil, err
	}

	// SAMLBind §3.4.4.1 requires any signature on the message to be removed, as it is signed in the query.
	unsigned := *r
	unsigned.Signature = nil

	return redirectURL(r.Destination, unsigned.Element(), relayState, sp)
}

// redirectURL returns a URL for the HTTP-Redirect binding which delivers the request, signed in the
// query if the service provider has a signature method, as SAMLBind §3.4.4.1 describes.
func redirectURL(destination string, message *etree.Element, relayState string, sp *ServiceProvider) (*url.URL, error) {
	var signingContext *dsig.SigningContext

	if sp != nil && sp.signsAuthnRequests() {
		var err error
		if signingContext, err = sp.messageSigningContext(destination); err != nil {
			return nil, err
		}
	}

	return redirectURLWithContext(destination, "SAMLRequest", message, relayState, signingContext)
}

// redirectURLWithContext returns a URL for the HTTP-Redirect binding which delivers the message, signed in
// the query with signingContext unless it is nil.
func redirectURLWithContext(destination, parameter string, message *etree.Element, relayState string, signingContext *dsig.SigningContext) (*url.URL, error) {
	if err := checkXMLCharacters(message); err != nil {
		return nil, err
	}

	var encoded strings.Builder

	base64Writer := base64.NewEncoder(base64.StdEncoding, &encoded)
	compressedWriter, _ := flate.NewWriter(base64Writer, 9)
	doc := etreeutils.NewDocumentWithRoot(message)

	if _, err := doc.WriteTo(compressedWriter); err != nil {
		return nil, err
	}

	if err := compressedWriter.Close(); err != nil {
		return nil, err
	}

	if err := base64Writer.Close(); err != nil {
		return nil, err
	}

	rv, err := url.Parse(destination)
	if err != nil {
		return nil, err
	}

	// We can't depend on Query().set() as order matters for signing. SAMLBind §3.4.4.1 signs only
	// these parameters, not any others that are already in the URL.
	query := parameter + "=" + url.QueryEscape(encoded.String())
	if relayState != "" {
		query += "&RelayState=" + url.QueryEscape(relayState)
	}

	if signingContext != nil {
		query += "&SigAlg=" + url.QueryEscape(signingContext.GetSignatureMethodIdentifier())

		sig, err := signingContext.SignString(query)
		if err != nil {
			return nil, err
		}

		query += "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig))
	}

	if rv.RawQuery != "" {
		query = rv.RawQuery + "&" + query
	}

	rv.RawQuery = query

	return rv, nil
}

// GetSSOBindingLocation returns URL for the IDP's Single Sign On Service binding
// of the specified type (HTTPRedirectBinding, HTTPPostBinding or HTTPPostSimpleSignBinding), or "" if there
// is none or CurrentIDPMetadata returns an error. One that is not https is passed over, unless
// AllowInsecureIdentityProviderEndpoints is set.
func (sp *ServiceProvider) GetSSOBindingLocation(binding string) string {
	metadata, err := sp.CurrentIDPMetadata()
	if err != nil {
		return ""
	}

	for _, idpSSODescriptor := range metadata.IDPSSODescriptors {
		for _, singleSignOnService := range idpSSODescriptor.SingleSignOnServices {
			if singleSignOnService.Binding == binding && sp.checkIDPEndpoint(singleSignOnService.Location) == nil {
				return singleSignOnService.Location
			}
		}
	}

	return ""
}

// GetArtifactBindingLocation returns URL for the IDP's Artifact binding of the
// specified type, or "" if there
// is none or CurrentIDPMetadata returns an error. If there are several, it is the first, but an artifact is resolved at
// the one that its EndpointIndex names.
func (sp *ServiceProvider) GetArtifactBindingLocation(binding string) string {
	metadata, err := sp.CurrentIDPMetadata()
	if err != nil {
		return ""
	}

	for _, idpSSODescriptor := range metadata.IDPSSODescriptors {
		for _, artifactResolutionService := range idpSSODescriptor.ArtifactResolutionServices {
			if artifactResolutionService.Binding == binding {
				return artifactResolutionService.Location
			}
		}
	}

	return ""
}

// GetSLOBindingLocation returns URL for the IDP's Single Log Out Service binding
// of the specified type (HTTPRedirectBinding, HTTPPostBinding or HTTPPostSimpleSignBinding), or "" if there
// is none or CurrentIDPMetadata returns an error. One that is not https is passed over, unless
// AllowInsecureIdentityProviderEndpoints is set.
func (sp *ServiceProvider) GetSLOBindingLocation(binding string) string {
	metadata, err := sp.CurrentIDPMetadata()
	if err != nil {
		return ""
	}

	for _, idpSSODescriptor := range metadata.IDPSSODescriptors {
		for _, singleLogoutService := range idpSSODescriptor.SingleLogoutServices {
			if singleLogoutService.Binding == binding && sp.checkIDPEndpoint(singleLogoutService.Location) == nil {
				return singleLogoutService.Location
			}
		}
	}

	return ""
}

// getIDPSigningCerts returns the certificates which we can use to verify things
// signed by the IDP in PEM format, or nil if no such certificate is found.
func (sp *ServiceProvider) getIDPSigningCerts() ([]*x509.Certificate, error) {
	metadata, err := sp.CurrentIDPMetadata()
	if err != nil {
		return nil, err
	}

	var keyDescriptors []KeyDescriptor
	for _, descriptor := range metadata.IDPSSODescriptors {
		keyDescriptors = append(keyDescriptors, descriptor.KeyDescriptors...)
	}

	certs, err := signingCertsOf(keyDescriptors)
	if err == nil && len(certs) == 0 {
		err = errors.New("cannot find any signing certificate in the IDP SSO descriptor")
	}

	return certs, err
}

// signingCertsOf returns the certificates of keyDescriptors that are for signing or for any use, which may be none.
func signingCertsOf(keyDescriptors []KeyDescriptor) ([]*x509.Certificate, error) {
	var certStrs []string

	for _, keyDescriptor := range keyDescriptors {
		switch keyDescriptor.Use {
		case "", "signing":
			for _, certificate := range keyDescriptor.KeyInfo.X509Data.X509Certificates {
				certStrs = append(certStrs, certificate.Data)
			}
		}
	}

	certs := make([]*x509.Certificate, len(certStrs))

	// cleanup whitespace.
	regex := regexp.MustCompile(`\s+`)
	for i, certStr := range certStrs {
		certStr = regex.ReplaceAllString(certStr, "")

		certBytes, err := base64.StdEncoding.DecodeString(certStr)
		if err != nil {
			return nil, fmt.Errorf("cannot parse certificate: %s", err)
		}

		parsedCert, err := x509.ParseCertificate(certBytes)
		if err != nil {
			return nil, err
		}

		if err = rsakey.Check(parsedCert.PublicKey); err != nil {
			return nil, fmt.Errorf("cannot use certificate: %w", err)
		}

		certs[i] = parsedCert
	}

	return certs, nil
}

func (sp *ServiceProvider) getCertBasedOnFingerprint(el *etree.Element) ([]*x509.Certificate, error) {
	x509CertEl := el.FindElement("./Signature/KeyInfo/X509Data/X509Certificate")
	if x509CertEl == nil {
		return nil, fmt.Errorf("cannot validate signature on %s: no certificate present", el.Tag)
	}

	if len(x509CertEl.Child) != 1 {
		return nil, fmt.Errorf("cannot validate signature on %s: x509 cert el child len != 1: %d", el.Tag, len(x509CertEl.Child))
	}

	x509CertElCharData, ok := x509CertEl.Child[0].(*etree.CharData)
	if !ok {
		return nil, fmt.Errorf("cannot validate signature on %s: x509 cert el first child not char data: %T", el.Tag, x509CertEl.Child[0])
	}

	cert, err := parseCert(x509CertElCharData.Data)
	if err != nil {
		return nil, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err)
	}

	finP, err := fingerprint(cert, *sp.IDPCertificateFingerprintAlgorithm)
	if err != nil {
		return nil, responseFailure(ErrServerError, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
	}

	if *sp.IDPCertificateFingerprint != finP {
		return nil, responseFailure(ErrUntrustedCertificate, fmt.Errorf("cannot validate signature on %s: fingerprint mismatch", el.Tag))
	}

	return []*x509.Certificate{cert}, nil
}

func parseCert(x509Data string) (*x509.Certificate, error) {
	certBytes, err := base64binary.Decode(x509Data)
	if err != nil {
		return nil, fmt.Errorf("parse cert, cannot base64 decode cert string: %w", err)
	}

	parsedCert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		return nil, fmt.Errorf("parse cert, cannot parse certificate: %w", err)
	}

	if err = rsakey.Check(parsedCert.PublicKey); err != nil {
		return nil, fmt.Errorf("parse cert, cannot use certificate: %w", err)
	}

	return parsedCert, nil
}

func fingerprint(cert *x509.Certificate, fingerprintAlgorithm string) (string, error) {
	switch fingerprintAlgorithm {
	case "http://www.w3.org/2001/04/xmlenc#sha256":
		fp := sha256.Sum256(cert.Raw)
		return fingerprintFormat(fp[:])
	case "http://www.w3.org/2001/04/xmlenc#sha512":
		fp := sha512.Sum512(cert.Raw)
		return fingerprintFormat(fp[:])
	default:
		return "", fmt.Errorf("fingerprint, unknown algorithm: %s", fingerprintAlgorithm)
	}
}

func fingerprintFormat(fp []byte) (string, error) {
	var buf bytes.Buffer

	for i, f := range fp {
		if i > 0 {
			_, err := fmt.Fprintf(&buf, ":")
			if err != nil {
				return "", fmt.Errorf("fingerprint format, print ':': %w", err)
			}
		}

		_, err := fmt.Fprintf(&buf, "%02X", f)
		if err != nil {
			return "", fmt.Errorf("fingerprint format, print bytes: %w", err)
		}
	}

	return buf.String(), nil
}

// MakeArtifactResolveRequest produces a new ArtifactResolve object to send to idpURL, the Location of the
// ArtifactResolutionService of the identity provider that the EndpointIndex of the artifact names.
//
// It is signed if the service provider has a Key, with SignatureMethod or the default for the key, as the identity
// provider must authenticate the sender before it returns a message that is meant for it (SAMLBind §3.6.5.2). Without a
// Key, HTTPClient must authenticate the service provider, such as with a TLS client certificate, which SAMLProf §4.1.4.4
// and §5.4.1 allow in place of the signature. The IdentityProvider of this package only accepts that when its
// SOAPRequesterAuthenticator does, such as a TLSClientCertificateAuthenticator, and otherwise requires the signature.
func (sp *ServiceProvider) MakeArtifactResolveRequest(idpURL, artifactID string) (*ArtifactResolve, error) {
	req := ArtifactResolve{
		ID:           fmt.Sprintf("id-%x", randomBytes(20)),
		IssueInstant: RelaxedTime{Time: sp.now()},
		Version:      "2.0",
		Issuer: &Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  firstSet(sp.EntityID, sp.MetadataURL.String()),
		},
		Destination: idpURL,
		Artifact:    artifactID,
	}

	if sp.SignatureMethod != "" || !isNilPrivateKey(sp.Key) {
		if err := sp.SignArtifactResolve(&req); err != nil {
			return nil, err
		}
	}

	return &req, nil
}

// MakeAuthenticationRequest produces a new AuthnRequest object to send to the idpURL
// that uses the specified binding (HTTPRedirectBinding, HTTPPostBinding or HTTPPostSimpleSignBinding). The response is requested on resultBinding.
// It returns an error that wraps ErrInsecureEndpoint if idpURL is not https, unless
// AllowInsecureIdentityProviderEndpoints is set.
func (sp *ServiceProvider) MakeAuthenticationRequest(idpURL string, binding string, resultBinding string) (*AuthnRequest, error) {
	if err := sp.checkIDPEndpoint(idpURL); err != nil {
		return nil, err
	}

	req := AuthnRequest{
		Destination:  idpURL,
		ID:           fmt.Sprintf("id-%x", randomBytes(20)),
		IssueInstant: RelaxedTime{Time: sp.now()},
		Version:      "2.0",
		Issuer: &Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  firstSet(sp.EntityID, sp.MetadataURL.String()),
		},
		NameIDPolicy:          sp.nameIDPolicy(),
		ForceAuthn:            sp.ForceAuthn,
		RequestedAuthnContext: sp.RequestedAuthnContext,
		Scoping:               sp.Scoping,
	}

	if err := sp.requestAcs(&req, resultBinding); err != nil {
		return nil, err
	}

	// We don't need to sign the XML document if the IDP uses HTTP-Redirect binding.
	if sp.signsAuthnRequests() && (binding == HTTPPostBinding || binding == HTTPPostSimpleSignBinding) {
		if err := sp.SignAuthnRequest(&req); err != nil {
			return nil, err
		}
	} else if err := checkXMLCharacters(req.Element()); err != nil {
		return nil, err
	}

	return &req, nil
}

// GetSigningContext returns the dsig.SigningContext that the service provider signs a message to the identity provider
// with, which has the algorithms that SignatureMethod describes.
func GetSigningContext(sp *ServiceProvider) (*dsig.SigningContext, error) {
	return sp.messageSigningContext("")
}

// messageSigningContext returns a context which signs a message to the identity provider with SignatureMethod. If that is
// empty it signs with the first alg:SigningMethod and alg:DigestMethod in the metadata of the identity provider that Key
// can be used with, as the Metadata Profile for Algorithm Support §2.5 requires, or the default for the key if there is
// none. SHA-1 is not chosen this way, as §2.6 warns of metadata that has a peer step down to a weaker algorithm. The
// algorithms are those of the role that has an endpoint at destination, which a message is sent to, or of the first
// IDPSSODescriptor if none has.
func (sp *ServiceProvider) messageSigningContext(destination string) (*dsig.SigningContext, error) {
	return sp.signingContextOf(destination, "")
}

// signingContextOf is messageSigningContext for a message with the element name message, which says which role it is
// for if more than one kind of role has an endpoint at destination. See identityProviderRole.
func (sp *ServiceProvider) signingContextOf(destination, message string) (*dsig.SigningContext, error) {
	signingContext, err := sp.defaultSigningContext()
	if err != nil || sp.SignatureMethod != "" {
		return signingContext, err
	}

	metadata, err := sp.CurrentIDPMetadata()
	if err != nil {
		return signingContext, nil
	}

	role := identityProviderRole(metadata, destination, message)
	if role == nil {
		return signingContext, nil
	}

	keys := []SigningKey{{Certificate: sp.Certificate}}

	if _, method, ok := negotiateSigningKey(metadata.SigningMethods(role), keys); ok {
		if err = signingContext.SetSignatureMethod(method); err != nil {
			return nil, err
		}
	}

	for _, listed := range metadata.DigestMethods(role) {
		if slices.Contains(negotiatedDigestMethods, listed.Algorithm) {
			return signingContext, signingContext.SetDigestMethod(listed.Algorithm)
		}
	}

	return signingContext, nil
}

// signsAuthnRequests returns whether the service provider signs an AuthnRequest, which it does whenever it can, as SAMLCore
// §3.4.1 recommends, unless SendUnsignedAuthnRequests is set.
func (sp *ServiceProvider) signsAuthnRequests() bool {
	return !sp.SendUnsignedAuthnRequests && (sp.SignatureMethod != "" || !isNilPrivateKey(sp.Key))
}

// defaultSigningContext returns a context which signs with SignatureMethod, or the default for the key if that is empty.
func (sp *ServiceProvider) defaultSigningContext() (*dsig.SigningContext, error) {
	if sp.SignatureMethod != "" || isNilPrivateKey(sp.Key) {
		return sp.signingContextWith(sp.SignatureMethod)
	}

	if method := dsig.DefaultSignatureMethod(sp.Key.Public()); method != "" {
		return sp.signingContextWith(method)
	}

	// The identifiers of ML-DSA are experimental, so it is not a default, but the key has only one.
	if public, ok := sp.Key.Public().(*mldsa.PublicKey); ok {
		return nil, fmt.Errorf("cannot sign: ServiceProvider.SignatureMethod must be set to %q to sign with the ML-DSA key of ServiceProvider.Key", dsig.MLDSASignatureMethod(public))
	}

	return nil, fmt.Errorf("cannot sign: ServiceProvider.Key is a %T, which is neither an RSA nor an ECDSA key", sp.Key)
}

// signingContextWith returns a context which signs with Key and the signature method, and whose signatures have
// Certificate and then each of Intermediates in their KeyInfo.
func (sp *ServiceProvider) signingContextWith(signatureMethod string) (*dsig.SigningContext, error) {
	// A key that is a typed nil, such as the *rsa.PrivateKey of a failed parse, is not nil as an interface, and
	// panics when it is used.
	if isNilPrivateKey(sp.Key) {
		return nil, errors.New("cannot sign: ServiceProvider.Key is not set")
	}

	if sp.Certificate == nil {
		return nil, errors.New("cannot sign: ServiceProvider.Certificate is not set")
	}

	chain := make([][]byte, 0, 1+len(sp.Intermediates))

	chain = append(chain, sp.Certificate.Raw)
	for i, cert := range sp.Intermediates {
		if cert == nil {
			return nil, fmt.Errorf("cannot sign: ServiceProvider.Intermediates[%d] is nil", i)
		}

		chain = append(chain, cert.Raw)
	}

	public := sp.Key.Public()

	method, ok := dsig.LookupSignatureMethod(signatureMethod)
	if !ok {
		return nil, fmt.Errorf("invalid signing method %s", signatureMethod)
	}

	if !method.IsFor(public) {
		return nil, fmt.Errorf("signature method %s requires an %s key, not %T", signatureMethod, method.PublicKeyAlgorithm, sp.Key)
	}

	signingContext, err := dsig.NewSigningContext(sp.Key, chain)
	if err != nil {
		return nil, err
	}

	signingContext.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList(canonicalizerPrefixList)
	if err := signingContext.SetSignatureMethod(signatureMethod); err != nil {
		return nil, err
	}

	return signingContext, nil
}

// SignArtifactResolve adds the `Signature` element to the `ArtifactResolve`. It signs with SignatureMethod, or the default
// for the type of Key if that is empty.
func (sp *ServiceProvider) SignArtifactResolve(req *ArtifactResolve) error {
	signingContext, err := sp.messageSigningContext(req.Destination)
	if err != nil {
		return err
	}

	_, err = signMessageEnveloped(signingContext, req)

	return err
}

// SignAuthnRequest adds the `Signature` element to the `AuthnRequest`.
func (sp *ServiceProvider) SignAuthnRequest(req *AuthnRequest) error {
	signingContext, err := sp.messageSigningContext(req.Destination)
	if err != nil {
		return err
	}

	_, err = signMessageEnveloped(signingContext, req)

	return err
}

// MakePostAuthenticationRequest creates a SAML authentication request using
// the HTTP-POST binding. It returns HTML text representing an HTML form that
// can be sent presented to a browser to initiate the login process.
func (sp *ServiceProvider) MakePostAuthenticationRequest(relayState string) ([]byte, error) {
	if err := sp.CheckRelayState(relayState); err != nil {
		return nil, err
	}

	sp, err := sp.withCurrentIDPMetadata()
	if err != nil {
		return nil, err
	}

	location := sp.GetSSOBindingLocation(HTTPPostBinding)
	if location == "" {
		return nil, sp.noIDPEndpoint("SingleSignOnService", HTTPPostBinding)
	}

	req, err := sp.MakeAuthenticationRequest(location, HTTPPostBinding, HTTPPostBinding)
	if err != nil {
		return nil, err
	}

	return req.Post(relayState), nil
}

// Post returns an HTML form suitable for using the HTTP-POST binding with the request. It is for the body of a page, which
// SAMLBind §3.5.4 requires to be XHTML. The caller must check relayState with ServiceProvider.CheckRelayState.
func (r *AuthnRequest) Post(relayState string) []byte {
	return r.PostWithNonce(relayState, "")
}

// PostWithNonce is like Post, and puts nonce on the script that submits the form, for a page with a
// Content-Security-Policy that allows scripts by nonce. There is no nonce attribute if it is empty.
func (r *AuthnRequest) PostWithNonce(relayState, nonce string) []byte {
	return postMessageForm("SAMLRequest", r.Destination, r.Element(), relayState, nonce)
}

// AssertionAttributes is a list of AssertionAttribute.
type AssertionAttributes []AssertionAttribute

// Get returns the assertion attribute whose Name or FriendlyName
// matches name, or nil if no matching attribute is found.
func (aa AssertionAttributes) Get(name string) *AssertionAttribute {
	for _, attr := range aa {
		if attr.Name == name {
			return &attr
		}

		if attr.FriendlyName == name {
			return &attr
		}
	}

	return nil
}

// AssertionAttribute represents an attribute of the user extracted from
// a SAML Assertion.
type AssertionAttribute struct {
	FriendlyName string
	Name         string
	Value        string
}

// InvalidResponseError is the error produced by ParseResponse, and by the validation of a LogoutResponse, when it fails.
// The underlying error is in PrivateErr. Response is the response as it was
// known at the time validation failed. Now is the time that was used to validate
// time-dependent parts of the assertion.
//
// When the identity provider answered with a status that is not a success, PrivateErr is the StatusError that
// StatusErrorFromStatus returns, which [errors.As] finds through Unwrap and which matches ErrReceivedStatus. Its
// TopLevelField and SecondLevelField are the status codes of the identity provider, such as StatusNoPassive, by
// which a service provider can tell a request that was refused from one that failed. The StatusMessage and the
// StatusDetail of the identity provider are in its debug message, as they are text of another party.
//
// Every other failure is a StatusError as well, which [errors.Is] tells apart:
//
//   - ErrMalformedRequest: the message can't be read.
//   - ErrSignatureRequired: there is no signature where one is required.
//   - ErrInvalidSignature: a signature is not valid. It may also match ErrCertificateNotCurrent, or
//     ErrUntrustedCertificate, which is only a hint.
//   - ErrDecryptionFailed: the assertion, or a part of it, can't be decrypted.
//   - ErrIssuerMismatch: it is from another identity provider.
//   - ErrDestinationMismatch: its Destination or Recipient is another one.
//   - ErrInResponseToMismatch: it is not the response to one of the requests that are possible.
//   - ErrResponseExpired and ErrResponseNotYetValid: it is too old, or from the future.
//   - ErrAudienceMismatch: the assertion is for another service provider.
//   - ErrAuthnContextMismatch: the user did not authenticate in the way that RequestedAuthnContext asks for.
//   - ErrAuthnTooOld: the user authenticated longer ago than MaxAuthnAge or ForceAuthn allows.
//   - ErrReplayed: the assertion was accepted before, or the artifact was received before.
//   - ErrArtifactResolution: the artifact can't be exchanged for the message.
//   - ErrInvalidResponse: it is not valid in another way, such as without an assertion.
//   - ErrServerError: the service provider is not configured, has no current metadata of the identity provider, or its
//     ReplayStore failed, so that it isn't known whether the message is valid.
//
// An assertion with several bearer confirmations, none of which holds, matches the error of each.
//
// The StatusError has the codes that this package gives to the failure, so check for ErrReceivedStatus before its
// TopLevelField or SecondLevelField is taken for what the identity provider answered. None of it is for the user agent:
// the reason that a message was refused helps whoever is trying to have a forged one accepted.
type InvalidResponseError struct {
	PrivateErr error
	Response   string
	Now        time.Time
}

// Unwrap returns PrivateErr, for [errors.Is] and [errors.As]. Error still discloses nothing of it.
func (ivr *InvalidResponseError) Unwrap() error {
	return ivr.PrivateErr
}

// Error implements the error interface. The private error is deliberately not
// disclosed.
func (ivr *InvalidResponseError) Error() string {
	return "Authentication failed"
}

// ParseResponse extracts the SAML IDP response received in req, resolves
// artifacts when necessary, validates it, and returns the verified assertion.
//
// A posted response with a SigAlg or Signature field is one of the HTTP-POST-SimpleSign binding (SimpleSign §2.10). It
// is refused if that signature isn't valid, whatever else is signed. As the signature covers the whole message, with the
// RelayState, the assertions need not be signed themselves, but an XML signature that is present must be valid too. The
// keys are those for the HTTP-Redirect binding, and a KeyInfo field is ignored. SignatureVerifier does not apply to it.
func (sp *ServiceProvider) ParseResponse(req *http.Request, possibleRequestIDs []string) (*Assertion, error) {
	if artifactID := req.Form.Get("SAMLart"); artifactID != "" {
		return sp.handleArtifactRequest(req.Context(), artifactID, possibleRequestIDs)
	}

	return sp.parseResponseHTTP(req, possibleRequestIDs)
}

func (sp *ServiceProvider) handleArtifactRequest(ctx context.Context, artifactID string, possibleRequestIDs []string) (*Assertion, error) {
	retErr := &InvalidResponseError{Now: sp.now()}

	// The copy of the service provider that is made next has the store for assertions as its ReplayStore.
	store := sp.artifactReplayStore()

	sp, err := sp.withCurrentIDPMetadata()
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrServerError, err)
		return nil, retErr
	}

	artifact, err := sp.receiveArtifact(artifactID)
	if err != nil {
		retErr.PrivateErr = fmt.Errorf("invalid artifact: %w", err)
		return nil, retErr
	}

	if err = sp.consumeArtifact(ctx, store, artifact.Artifact); err != nil {
		retErr.PrivateErr = replayFailure(err)
		return nil, retErr
	}

	artifactResolveRequest, err := sp.MakeArtifactResolveRequest(artifact.location, artifactID)
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrServerError, fmt.Errorf("cannot generate artifact resolution request: %w", err))
		return nil, retErr
	}

	responseBody, err := sp.postSOAP(ctx, artifact.location, artifactResolveRequest.SoapRequest(), ErrArtifactResolution)
	if err != nil {
		retErr.PrivateErr = fmt.Errorf("cannot resolve artifact: %w", err)
		return nil, retErr
	}

	currentURL, err := url.Parse(artifact.location)
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrServerError, err)
		return nil, retErr
	}

	assertion, err := sp.parseXMLArtifactResponse(ctx, responseBody, possibleRequestIDs, artifactResolveRequest.ID, *currentURL)
	if err != nil {
		return nil, err
	}

	return assertion, nil
}

func (sp *ServiceProvider) parseResponseHTTP(req *http.Request, possibleRequestIDs []string) (*Assertion, error) {
	retErr := &InvalidResponseError{
		Now: sp.now(),
	}

	rawResponseBuf, err := base64.StdEncoding.DecodeString(req.PostForm.Get("SAMLResponse"))
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, fmt.Errorf("cannot parse base64: %w", err))
		return nil, retErr
	}

	detached := detachedSignature{simple: readSimpleSignature(req.PostForm), message: rawResponseBuf, relayState: req.PostForm.Get("RelayState")}

	assertion, err := sp.parseXMLResponse(req.Context(), rawResponseBuf, detached, possibleRequestIDs, *req.URL)
	if err != nil {
		return nil, err
	}

	return assertion, nil
}

// ParseXMLArtifactResponse validates the SAML Artifact resolver response
// and returns the verified assertion.
//
// This function handles verifying the digital signature, and verifying
// that the specified conditions and properties are met.
//
// If the function fails it will return an InvalidResponseError whose
// properties are useful in describing which part of the parsing process
// failed. However, to discourage inadvertent disclosure the diagnostic
// information, the Error() method returns a static string.
//
// The assertion is returned once. The same one again, in whatever response, is refused with an error that matches
// ErrReplayed, as ServiceProvider.ReplayStore describes. ParseResponse gives the store the context of its request,
// which this function has none of.
func (sp *ServiceProvider) ParseXMLArtifactResponse(soapResponseXML []byte, possibleRequestIDs []string, artifactRequestID string, currentURL url.URL) (*Assertion, error) {
	return sp.parseXMLArtifactResponse(context.Background(), soapResponseXML, possibleRequestIDs, artifactRequestID, currentURL)
}

func (sp *ServiceProvider) parseXMLArtifactResponse(ctx context.Context, soapResponseXML []byte, possibleRequestIDs []string, artifactRequestID string, currentURL url.URL) (*Assertion, error) {
	now := sp.now()
	retErr := &InvalidResponseError{
		Response: string(soapResponseXML),
		Now:      now,
	}

	artifactResponseEl, err := parseSOAPResponse(soapResponseXML, "ArtifactResponse")
	if err != nil {
		retErr.PrivateErr = err
		return nil, retErr
	}

	return sp.parseArtifactResponse(ctx, artifactResponseEl, possibleRequestIDs, artifactRequestID, now, currentURL)
}

func (sp *ServiceProvider) parseArtifactResponse(ctx context.Context, artifactResponseEl *etree.Element, possibleRequestIDs []string, artifactRequestID string, now time.Time, currentURL url.URL) (*Assertion, error) {
	retErr := &InvalidResponseError{
		Now:      now,
		Response: elementToString(artifactResponseEl),
	}

	sp, err := sp.withCurrentIDPMetadata()
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrServerError, err)
		return nil, retErr
	}

	metadata := sp.IDPMetadata

	receivedArtifactResponseEl := artifactResponseEl
	signatureRequirement := signatureRequired

	// SAMLCore §3.2.2: nothing in a response whose signature is invalid may be relied on.
	switch verifiedEl, err := sp.verifySignature(artifactResponseEl); err {
	case nil:
		artifactResponseEl = verifiedEl
		signatureRequirement = signatureNotRequired
	case errSignatureElementNotPresent:
	default:
		retErr.PrivateErr = err
		return nil, retErr
	}

	{
		var artifactResponse ArtifactResponse
		if err := unmarshalElement(artifactResponseEl, &artifactResponse); err != nil {
			retErr.PrivateErr = responseFailure(ErrMalformedRequest, err)
			return nil, retErr
		}

		if artifactResponse.InResponseTo != artifactRequestID {
			retErr.PrivateErr = responseFailure(ErrInResponseToMismatch, fmt.Errorf("`InResponseTo` does not match the artifact request ID (expected %s)", artifactRequestID))
			return nil, retErr
		}

		if err := sp.checkResponseInstant("response", artifactResponse.IssueInstant.Time, now); err != nil {
			retErr.PrivateErr = err
			return nil, retErr
		}

		if artifactResponse.Issuer != nil && artifactResponse.Issuer.Value != metadata.EntityID {
			retErr.PrivateErr = responseFailure(ErrIssuerMismatch, fmt.Errorf("response Issuer does not match the IDP metadata (expected %q)", metadata.EntityID))
			return nil, retErr
		}

		if artifactResponse.Status.StatusCode.Value != StatusSuccess {
			retErr.PrivateErr = StatusErrorFromStatus(artifactResponse.Status)
			return nil, retErr
		}
	}

	responseEl, err := findOneChild(artifactResponseEl, "urn:oasis:names:tc:SAML:2.0:protocol", "Response")
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrInvalidResponse, err)
		return nil, retErr
	}

	receivedResponseEl, err := findOneChild(receivedArtifactResponseEl, "urn:oasis:names:tc:SAML:2.0:protocol", "Response")
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrInvalidResponse, err)
		return nil, retErr
	}

	assertion, err := sp.parseResponse(ctx, responseEl, receivedResponseEl, possibleRequestIDs, now, signatureRequirement, currentURL)
	if err != nil {
		retErr.PrivateErr = err
		return nil, retErr
	}

	return assertion, nil
}

// ParseXMLResponse parses and validates the SAML IDP response and
// returns the verified assertion.
//
// This function handles decrypting the message, verifying the digital
// signature on the assertion, and verifying that the specified conditions
// and properties are met.
//
// If the function fails it will return an InvalidResponseError whose
// properties are useful in describing which part of the parsing process
// failed. However, to discourage inadvertent disclosure the diagnostic
// information, the Error() method returns a static string.
//
// The assertion is returned once. The same one again, in whatever response, is refused with an error that matches
// ErrReplayed, as ServiceProvider.ReplayStore describes. ParseResponse gives the store the context of its request,
// which this function has none of.
func (sp *ServiceProvider) ParseXMLResponse(decodedResponseXML []byte, possibleRequestIDs []string, currentURL url.URL) (*Assertion, error) {
	return sp.parseXMLResponse(context.Background(), decodedResponseXML, detachedSignature{}, possibleRequestIDs, currentURL)
}

// parseXMLResponse is ParseXMLResponse for a response that detached is the signature of, if it is present.
func (sp *ServiceProvider) parseXMLResponse(ctx context.Context, decodedResponseXML []byte, detached detachedSignature, possibleRequestIDs []string, currentURL url.URL) (*Assertion, error) {
	now := sp.now()

	var err error

	retErr := &InvalidResponseError{
		Now:      now,
		Response: string(decodedResponseXML),
	}

	// ensure that the response XML is well-formed before we parse it.
	if err := xmlrv.Validate(decodedResponseXML); err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, fmt.Errorf("invalid xml: %w", err))
		return nil, retErr
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(decodedResponseXML); err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, err)
		return nil, retErr
	}

	if doc.Root() == nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, errors.New("invalid xml: no root"))
		return nil, retErr
	}

	requirement := signatureRequired

	if detached.present() {
		if sp, err = sp.withCurrentIDPMetadata(); err != nil {
			retErr.PrivateErr = responseFailure(ErrServerError, err)
			return nil, retErr
		}

		if err = sp.verifyDetachedSignature(detached, "SAMLResponse"); err != nil {
			retErr.PrivateErr = err
			return nil, retErr
		}

		requirement = signatureOfBinding
	}

	assertion, err := sp.parseResponse(ctx, doc.Root(), doc.Root(), possibleRequestIDs, now, requirement, currentURL)
	if err != nil {
		retErr.PrivateErr = err
		return nil, retErr
	}

	return assertion, nil
}

type signatureRequirement int

// validateXMLResponse validates the SAML IDP response and returns
// the verified assertion.
//
// This function handles decrypting the message, verifying the digital
// signature on the assertion, and verifying that the specified conditions
// and properties are met.
//
// With signatureNotRequired the signature of the ArtifactResponse that holds the Response has verified, and
// responseEl is from the content that it covers. receivedEl is the same Response as it was received, which its own
// signature and those of its assertions are verified on (see receivedChildren), and is otherwise responseEl.
//
//nolint:gocyclo // Complexity is inherent to the specification being implemented.
func (sp *ServiceProvider) parseResponse(ctx context.Context, responseEl, receivedEl *etree.Element, possibleRequestIDs []string, now time.Time, signatureRequirement signatureRequirement, currentURL url.URL) (*Assertion, error) {
	sp, err := sp.withCurrentIDPMetadata()
	if err != nil {
		return nil, responseFailure(ErrServerError, err)
	}

	metadata := sp.IDPMetadata

	// destinationRequired is whether the signature of the Response is what authenticates it, and not that of an
	// ArtifactResponse.
	destinationRequired := signatureRequirement == signatureOfBinding
	if signatureRequirement == signatureOfBinding {
		signatureRequirement = signatureNotRequired
	}

	// SAMLCore §3.2.2 has a signature that is present be verified, also where that of an ArtifactResponse covers the
	// Response, and nothing in a Response whose signature is invalid be relied on. So it is refused here, before any
	// of it is used. Without a signature its assertions must be signed, or be covered by that of the ArtifactResponse.
	switch verifiedEl, err := sp.verifySignature(receivedEl); err {
	case nil:
		if signatureRequirement == signatureRequired {
			responseEl = verifiedEl
			signatureRequirement = signatureNotRequired
			destinationRequired = true
		}
	case errSignatureElementNotPresent:
	default:
		return nil, err
	}

	// validate request attributes.
	{
		var response Response
		if err := unmarshalElement(responseEl, &response); err != nil {
			return nil, responseFailure(ErrMalformedRequest, fmt.Errorf("cannot unmarshal response: %w", err))
		}

		// If the response is *not* signed, the Destination may be omitted.
		if destinationRequired || response.Destination != "" {
			// Per section 3.4.5.2 of the SAML spec, Destination must match the location at which the response was received, i.e. currentURL.
			// Historically, we checked against the SP's ACS URL instead of currentURL, which is usually the same but may differ in query params.
			// To mitigate the risk of switching to comparing against currentURL, we still allow it if the ACS URL matches, even if the current URL doesn't.
			if response.Destination != currentURL.String() && response.Destination != sp.AcsURL.String() {
				return nil, responseFailure(ErrDestinationMismatch, fmt.Errorf("`Destination` does not match requested URL or AcsURL (destination %q, requested %q, acs %q)", untrustedValue(response.Destination), currentURL.String(), sp.AcsURL.String()))
			}
		}

		if err := sp.validateRequestID(response, possibleRequestIDs); err != nil {
			return nil, err
		}

		if err := sp.checkResponseInstant("response", response.IssueInstant.Time, now); err != nil {
			return nil, err
		}

		if response.Issuer != nil && response.Issuer.Value != metadata.EntityID {
			return nil, responseFailure(ErrIssuerMismatch, fmt.Errorf("response Issuer does not match the IDP metadata (expected %q)", metadata.EntityID))
		}

		if response.Status.StatusCode.Value != StatusSuccess {
			return nil, StatusErrorFromStatus(response.Status)
		}
	}

	encryptedAssertionEls, err := findChildren(responseEl, "urn:oasis:names:tc:SAML:2.0:assertion", "EncryptedAssertion")
	if err != nil {
		return nil, responseFailure(ErrMalformedRequest, err)
	}

	assertionEls, receivedAssertionEls, err := receivedChildren(responseEl, receivedEl, samlAssertionNamespace, "Assertion")
	if err != nil {
		return nil, responseFailure(ErrMalformedRequest, err)
	}

	// Nothing has authenticated a Response whose assertions still need a signature: neither a signature of its own
	// nor one of an ArtifactResponse around it. Each of its assertions would be decrypted, which is an RSA
	// decryption, and have its signature verified, all for a message that anyone can send. A Response carries one
	// assertion in practice, and only the first that is valid is returned, so one with more is refused before any
	// of them is looked at. SAMLProf §4.1.4.2 allows more, but other implementations refuse them unsigned too, and
	// an assertion beside the one that is signed is a way to wrap a signature.
	if signatureRequirement == signatureRequired {
		if n := len(encryptedAssertionEls) + len(assertionEls); n > 1 {
			return nil, responseFailure(ErrInvalidResponse, fmt.Errorf("an unsigned Response must contain exactly one Assertion or EncryptedAssertion, not %d", n))
		}
	}

	// The signature of the Response, or of the ArtifactResponse that holds it, has now verified if no signature
	// is required of the assertions, and responseEl is then the content that it covers. Only then does a signature
	// cover the EncryptedAssertions in it, as that of an assertion is inside the ciphertext.
	covered := signatureRequirement == signatureNotRequired

	var (
		errs       []error
		assertions []Assertion
	)

	for _, encryptedAssertionEl := range encryptedAssertionEls {
		assertion, err := sp.parseEncryptedAssertion(encryptedAssertionEl, possibleRequestIDs, now, signatureRequirement, covered)
		if err == nil {
			err = sp.validateAuthentication(ctx, assertion, now)
		}

		if err != nil {
			errs = append(errs, err)
			continue
		}

		assertions = append(assertions, *assertion)
	}

	for i, assertionEl := range assertionEls {
		assertion, err := sp.parseAssertion(assertionEl, receivedAssertionEls[i], possibleRequestIDs, now, signatureRequirement)
		if err == nil {
			err = sp.validateAuthentication(ctx, assertion, now)
		}

		if err != nil {
			errs = append(errs, err)
			continue
		}

		assertions = append(assertions, *assertion)
	}

	if len(assertions) == 0 {
		if len(errs) > 0 {
			return nil, errs[0]
		}

		return nil, responseFailure(ErrInvalidResponse, errors.New("expected at least one valid Assertion, none found"))
	}

	// if we have at least one assertion, return the first one. It is almost universally true that valid responses
	// contain only one assertion. This is less that fully correct, but we didn't realize that there could be more
	// than one assertion at the time of establishing the public interface of ParseXMLResponse(), so for compatibility
	// we return the first one.
	assertion := &assertions[0]

	// Only the assertion that is returned is used. A replay of it is refused, and not passed over for another one in
	// the same Response, as the Response has then been used.
	if err := sp.checkReplay(ctx, assertion); err != nil {
		return nil, replayFailure(err)
	}

	return assertion, nil
}

func (sp *ServiceProvider) validateRequestID(response Response, possibleRequestIDs []string) error {
	if sp.ValidateRequestID != nil {
		return responseFailure(ErrInResponseToMismatch, sp.ValidateRequestID(response, possibleRequestIDs))
	}

	requestIDvalid := false
	if sp.AllowIDPInitiated && response.InResponseTo == "" {
		requestIDvalid = true
	} else {
		for _, possibleRequestID := range possibleRequestIDs {
			if response.InResponseTo == possibleRequestID {
				requestIDvalid = true
			}
		}
	}

	if !requestIDvalid {
		return responseFailure(ErrInResponseToMismatch, fmt.Errorf("`InResponseTo` does not match any of the possible request IDs (expected %v)", possibleRequestIDs))
	}

	return nil
}

// parseEncryptedAssertion decrypts and parses the assertion of encryptedAssertionEl. With covered a signature that
// verified covers encryptedAssertionEl: that of the Response it is in, or of the ArtifactResponse that holds the
// Response. Otherwise only a block cipher in GCM mode is decrypted, as the signature of the assertion is inside the
// ciphertext and can only be verified once it is decrypted.
func (sp *ServiceProvider) parseEncryptedAssertion(encryptedAssertionEl *etree.Element, possibleRequestIDs []string, now time.Time, signatureRequirement signatureRequirement, covered bool) (*Assertion, error) {
	assertionEl, err := sp.decryptAssertion(encryptedAssertionEl, covered)
	if err != nil {
		return nil, err
	}

	return sp.parseAssertion(assertionEl, assertionEl, possibleRequestIDs, now, signatureRequirement)
}

// decryptAssertion returns the Assertion that encryptedAssertionEl holds, with covered as parseEncryptedAssertion
// describes it.
func (sp *ServiceProvider) decryptAssertion(encryptedAssertionEl *etree.Element, covered bool) (*etree.Element, error) {
	decrypter, err := sp.elementDecrypter(covered)
	if err != nil {
		return nil, responseFailure(ErrServerError, err)
	}

	// An EncryptedAssertion holds an Assertion (SAMLCore §2.3.4). Another element is refused as decryptElement
	// describes, which for CBC is with the error of a ciphertext whose padding is not valid.
	assertionEl, err := decrypter.decryptElement(encryptedAssertionEl, "Assertion")
	if err != nil {
		return nil, responseFailure(ErrDecryptionFailed, fmt.Errorf("failed to decrypt EncryptedAssertion: %w", err))
	}

	return assertionEl, nil
}

// encryptionPolicy returns the algorithms the service provider decrypts with, or an error if it is configured with
// an algorithm that is not supported. No key wrap is allowed, as the service provider decrypts with an RSA key and
// doesn't agree keys with ECDH-ES.
func (sp *ServiceProvider) encryptionPolicy() (*encryptionPolicy, error) {
	policy, err := newEncryptionPolicy("ServiceProvider", true, sp.ContentEncryptionMethods, sp.KeyTransportMethods, sp.KeyTransportDigestMethods, nil)
	if err != nil {
		return nil, err
	}

	policy.keyWraps = nil

	return policy, nil
}

// CheckEncryptionKeys returns an error unless EncryptionCertificate, EncryptionKey and DecryptionKeys are valid: each
// certificate has its private key and the other way round, the key is an RSA key of at least 2048 bits (SAML2Int
// SDP-MD06), the private key is that of the certificate, and the certificate allows key encipherment if it has a key
// usage extension. The validity period of a certificate is not checked. There are no more than four DecryptionKeys.
// Certificate and Key are not checked when they are used for encryption, except that an RSA key longer than
// MaximumRSAKeySize is refused.
//
// A service provider with keys that are not valid decrypts nothing, and its Metadata has no encryption key, so that an
// identity provider might send it assertions in plaintext. An application should call this when it is configured.
func (sp *ServiceProvider) CheckEncryptionKeys() error {
	_, _, err := sp.encryptionKeys()

	return err
}

// encryptionKeys returns the key that the identity provider is to encrypt to, which is nil if there is none, and every
// key that the service provider decrypts with, that one first.
func (sp *ServiceProvider) encryptionKeys() (published *decryptionKey, keys []decryptionKey, err error) {
	return encryptionKeyConfig{
		owner:          "ServiceProvider",
		certificate:    sp.EncryptionCertificate,
		key:            sp.EncryptionKey,
		decryptionKeys: sp.DecryptionKeys,
		fallback:       sp.signingKeyForDecryption,
		rsaOnly:        true,
	}.keys()
}

// signingKeyForDecryption returns Certificate, which may be nil, and Key as a key to decrypt with, if Key can decrypt.
// xmlenc refuses one that is not an RSA key.
func (sp *ServiceProvider) signingKeyForDecryption() (decryptionKey, bool) {
	key, ok := sp.Key.(crypto.Decrypter)
	if !ok || isNilPrivateKey(sp.Key) {
		return decryptionKey{}, false
	}

	return decryptionKey{certificate: sp.Certificate, key: key}, true
}

// encryptionKeyDescriptor returns the KeyDescriptor which publishes the key that the identity provider is to encrypt
// to, with exactly the algorithms that are decrypted, if there is one. One that nothing can be decrypted with must not
// be published: decryption requires an RSA key, and valid keys and algorithms. Only the one key is published, and
// never one of DecryptionKeys, as a peer may encrypt to any that it finds (Metadata Interoperability Profile §2.6.1).
func (sp *ServiceProvider) encryptionKeyDescriptor() (KeyDescriptor, bool) {
	published, _, err := sp.encryptionKeys()
	if err != nil || published == nil || published.certificate == nil {
		return KeyDescriptor{}, false
	}

	if _, ok := published.certificate.PublicKey.(*rsa.PublicKey); !ok {
		return KeyDescriptor{}, false
	}

	policy, err := sp.encryptionPolicy()
	if err != nil {
		return KeyDescriptor{}, false
	}

	return KeyDescriptor{
		Use: "encryption",
		KeyInfo: KeyInfo{
			X509Data: X509Data{
				X509Certificates: []X509Certificate{
					{Data: base64.StdEncoding.EncodeToString(published.certificate.Raw)},
				},
			},
		},
		EncryptionMethods: policy.encryptionMethods(published.agreesKeys()),
	}, true
}

// elementDecrypter returns the decrypter of the elements which are encrypted to the service provider, with the key
// that its metadata publishes and then its DecryptionKeys. If the keys are not valid it decrypts with none of them. It
// only accepts the algorithms of its encryptionPolicy. With covered a signature that verified covers what is decrypted,
// or the caller has authenticated it otherwise; without it only a block cipher in GCM mode is decrypted (errata
// E93). The policy must be valid.
func (sp *ServiceProvider) elementDecrypter(covered bool) (elementDecrypter, error) {
	policy, err := sp.encryptionPolicy()
	if err != nil {
		return elementDecrypter{}, err
	}

	_, keys, err := sp.encryptionKeys()
	if err != nil {
		return elementDecrypter{}, err
	}

	return elementDecrypter{keys: keys, recipient: firstSet(sp.EntityID, sp.MetadataURL.String()), policy: policy, uncovered: !covered}, nil
}

// parseAssertion verifies the signature of an assertion, if it has one, and then parses and validates the assertion.
// SAMLCore §2.3.3 has a signature that is present be verified, and the contents of an assertion whose signature is
// invalid not be relied on, and §5.3 has only an assertion without a signature inherit that of the message around it. So
// with signatureNotRequired, when the signature of the Response or ArtifactResponse covers assertionEl, a signature of
// its own may be absent but not invalid.
//
// receivedEl is the same assertion as it was received, which its signature is verified on (see receivedChildren).
func (sp *ServiceProvider) parseAssertion(assertionEl, receivedEl *etree.Element, possibleRequestIDs []string, now time.Time, signatureRequirement signatureRequirement) (*Assertion, error) {
	assertionEl, err := sp.verifyAssertion(assertionEl, receivedEl, signatureRequirement, sp.getIDPSigningCerts)
	if err != nil {
		return nil, err
	}

	encrypted := hasEncryptedNameID(assertionEl)

	assertion, err := sp.openAssertion(assertionEl)
	if err != nil {
		return nil, err
	}

	if err := sp.validateAssertion(assertion, possibleRequestIDs, now); err != nil {
		return nil, err
	}

	if err := sp.validateNameIDPolicy(assertion, possibleRequestIDs, now, encrypted); err != nil {
		return nil, err
	}

	return assertion, nil
}

// hasEncryptedNameID returns whether the Subject of assertionEl, whose parts are not decrypted yet, has an EncryptedID.
func hasEncryptedNameID(assertionEl *etree.Element) bool {
	subjectEl, err := findChild(assertionEl, samlAssertionNamespace, "Subject")
	if err != nil || subjectEl == nil {
		return false
	}

	encryptedEl, err := findChild(subjectEl, samlAssertionNamespace, "EncryptedID")

	return err == nil && encryptedEl != nil
}

// validateNameIDPolicy checks that the identifier of an assertion which answers a request is as the NameIDPolicy of the
// request has it (SAMLCore §3.4.1.1, errata E15). encrypted is whether the assertion had it as an EncryptedID. It answers
// a request if a bearer confirmation that is valid, which is the only kind that the assertion is accepted for, is in
// response to one of possibleRequestIDs. The encrypted format asks for an EncryptedID as EncryptNameID does, and says
// nothing of the format of the identifier that is encrypted.
func (sp *ServiceProvider) validateNameIDPolicy(assertion *Assertion, possibleRequestIDs []string, now time.Time, encrypted bool) error {
	solicited := slices.ContainsFunc(assertion.Subject.SubjectConfirmations, func(confirmation SubjectConfirmation) bool {
		data := confirmation.SubjectConfirmationData

		return confirmation.Method == bearerSubjectConfirmationMethod && data != nil && data.InResponseTo != "" &&
			sp.validateBearerSubjectConfirmation(confirmation, possibleRequestIDs, now) == nil
	})
	if !solicited {
		return nil
	}

	if sp.EncryptNameID || sp.AuthnNameIDFormat == EncryptedNameIDFormat {
		if !encrypted && !sp.AllowPlaintextNameID {
			return responseFailure(ErrNameIDPolicyNotMet, errors.New("the assertion Subject has no EncryptedID, which was requested"))
		}

		return nil
	}

	format := sp.nameIDFormat()
	if format == "" || sp.AllowOtherNameIDFormat || assertion.Subject.NameID == nil {
		return nil
	}

	if assertion.Subject.NameID.Format != format {
		return responseFailure(ErrNameIDPolicyNotMet, fmt.Errorf("the Format of the NameID is %q and %q was requested", assertion.Subject.NameID.Format, format))
	}

	return nil
}

// verifyAssertion verifies the signature of an assertion as parseAssertion describes, and returns the assertion as a
// signature covers it. The signature is one of the role whose certificates roleCerts returns, as for
// verifySignatureOfRole.
func (sp *ServiceProvider) verifyAssertion(assertionEl, receivedEl *etree.Element, signatureRequirement signatureRequirement, roleCerts func() ([]*x509.Certificate, error)) (*etree.Element, error) {
	verifiedEl, err := sp.verifySignatureOfRole(receivedEl, roleCerts)

	switch {
	case signatureRequirement == signatureNotRequired && (err == nil || err == errSignatureElementNotPresent):
		// assertionEl is already from the content that a signature covers.
	case err != nil:
		return nil, err
	default:
		assertionEl = verifiedEl
	}

	return assertionEl, nil
}

// openAssertion decrypts the parts of an assertion that verifyAssertion returned, and parses it.
func (sp *ServiceProvider) openAssertion(assertionEl *etree.Element) (*Assertion, error) {
	// SAMLCore §6.2: an encrypted NameID or Attribute was encrypted before the assertion was signed, so it is
	// decrypted after the signature is verified, from the content that the signature covers. A signature that
	// verified now covers the whole of assertionEl: its own, or else that of the Response or ArtifactResponse, which
	// covers it directly or through the ciphertext of the EncryptedAssertion it was decrypted from. So every part is
	// covered, also one in CBC mode.
	if err := sp.decryptAssertionParts(assertionEl); err != nil {
		return nil, err
	}

	// parse the assertion we just validated.
	var assertion Assertion
	if err := unmarshalElement(assertionEl, &assertion); err != nil {
		return nil, responseFailure(ErrMalformedRequest, err)
	}

	return &assertion, nil
}

// decryptAssertionParts replaces each EncryptedID in the Subject of assertionEl and in its SubjectConfirmations
// with the NameID it holds (SAMLCore §2.2.4), and each EncryptedAttribute in its AttributeStatements with the
// Attribute it holds (SAMLCore §2.7.3.2), in the same place. The assertion that is parsed from it is then the
// same as one which was sent with them in plaintext. An EncryptedID which holds anything but a NameID isn't
// supported, and neither is a BaseID, see checkIdentifier.
//
// It must only be given an assertion that a verified signature covers, as parseAssertion does.
func (sp *ServiceProvider) decryptAssertionParts(assertionEl *etree.Element) error {
	subjectEls, err := findChildren(assertionEl, samlAssertionNamespace, "Subject")
	if err != nil {
		return responseFailure(ErrMalformedRequest, err)
	}

	// SAMLCore §2.3.3: the schema has no more than one. The identifiers of several would be read as that of the last.
	if len(subjectEls) > 1 {
		return responseFailure(ErrInvalidResponse, errors.New("the Assertion has more than one Subject"))
	}

	for _, subjectEl := range subjectEls {
		confirmationEls, err := findChildren(subjectEl, samlAssertionNamespace, "SubjectConfirmation")
		if err != nil {
			return responseFailure(ErrMalformedRequest, err)
		}

		for _, parentEl := range append([]*etree.Element{subjectEl}, confirmationEls...) {
			if err = checkIdentifier(parentEl); err != nil {
				return responseFailure(ErrInvalidResponse, err)
			}

			if err = sp.decryptChildElements(parentEl, "EncryptedID", "NameID"); err != nil {
				return err
			}
		}
	}

	statementEls, err := findChildren(assertionEl, samlAssertionNamespace, "AttributeStatement")
	if err != nil {
		return responseFailure(ErrMalformedRequest, err)
	}

	for _, statementEl := range statementEls {
		if err = sp.decryptChildElements(statementEl, "EncryptedAttribute", "Attribute"); err != nil {
			return err
		}
	}

	return nil
}

// checkIdentifier returns an error unless parentEl, a Subject or a SubjectConfirmation, has no more than one
// identifier, where the schema has an optional choice of one (SAMLCore §2.4.1, §2.4.1.1), and that isn't a BaseID. A
// BaseID has a type that an extension of SAML defines (§2.2.1), so what it identifies isn't known. It is refused,
// because an assertion about a principal that can't be told would otherwise look like one that identifies nobody,
// which is allowed.
func checkIdentifier(parentEl *etree.Element) error {
	var found []string

	for _, tag := range []string{"BaseID", "NameID", "EncryptedID"} {
		els, err := findChildren(parentEl, samlAssertionNamespace, tag)
		if err != nil {
			return err
		}

		for range els {
			found = append(found, tag)
		}
	}

	switch {
	case len(found) > 1:
		return fmt.Errorf("the %s has more than one identifier: %s", parentEl.Tag, strings.Join(found, ", "))
	case len(found) == 1 && found[0] == "BaseID":
		return fmt.Errorf("the %s is identified with a BaseID, which is not supported", parentEl.Tag)
	}

	return nil
}

// decryptChildElements replaces each child of parentEl which is the SAML encrypted element named encryptedTag with
// the element named tag that it holds. A parentEl with nothing to decrypt is accepted whether or not the
// encryptionPolicy is valid.
func (sp *ServiceProvider) decryptChildElements(parentEl *etree.Element, encryptedTag, tag string) error {
	encryptedEls, err := findChildren(parentEl, samlAssertionNamespace, encryptedTag)
	if err != nil || len(encryptedEls) == 0 {
		return responseFailure(ErrMalformedRequest, err)
	}

	decrypter, err := sp.elementDecrypter(true)
	if err != nil {
		return responseFailure(ErrServerError, err)
	}

	for _, encryptedEl := range encryptedEls {
		plainEl, err := decrypter.decryptElement(encryptedEl, tag)
		if err != nil {
			return responseFailure(ErrDecryptionFailed, fmt.Errorf("failed to decrypt %s: %w", encryptedTag, err))
		}

		index := encryptedEl.Index()
		parentEl.RemoveChildAt(index)
		parentEl.InsertChildAt(index, plainEl)
	}

	return nil
}

// DecryptNameID returns the NameID that an EncryptedID element holds (SAMLCore §2.2.4), decrypted with EncryptionKey, or
// Key if it is not set, or one of DecryptionKeys. It is for an EncryptedID that ParseResponse doesn't see, such as that of a LogoutRequest the identity provider sent
// (SAMLCore §3.7.1). The caller must first verify the signature of the message, and pass the EncryptedID of the
// content that the signature covers (SAMLCore §6.2, errata E93), as it is decrypted as one that is covered, also in
// CBC mode. Only the algorithms of ContentEncryptionMethods, KeyTransportMethods and KeyTransportDigestMethods are
// decrypted. The error may describe why decryption failed, and must not be sent to the peer.
func (sp *ServiceProvider) DecryptNameID(encryptedID *etree.Element) (*NameID, error) {
	if encryptedID == nil {
		return nil, errors.New("there is no EncryptedID")
	}

	decrypter, err := sp.elementDecrypter(true)
	if err != nil {
		return nil, err
	}

	return decrypter.decryptNameID(encryptedID)
}

// idpElementEncrypter returns the encrypter of elements to the identity provider: to the first key in its metadata
// that is for encryption, or else the first that is for any use, which it can encrypt to, with the algorithms
// negotiated from the EncryptionMethods of that key (SAMLProfiles §4.4.5, SAMLMeta §2.4.1.1). The key is an RSA
// key, which the key is transported to with RSA-OAEP, or an elliptic curve key on P-256, P-384 or P-521, with which
// a key is agreed by ECDH-ES.
func (sp *ServiceProvider) idpElementEncrypter() (*elementEncrypter, error) {
	metadata, err := sp.CurrentIDPMetadata()
	if err != nil {
		return nil, fmt.Errorf("cannot encrypt to the identity provider without its metadata: %w", err)
	}

	var keyDescriptors []KeyDescriptor
	for _, descriptor := range metadata.IDPSSODescriptors {
		keyDescriptors = append(keyDescriptors, descriptor.KeyDescriptors...)
	}

	return encrypterTo(metadata.EntityID, keyDescriptors)
}

// encrypterTo is idpElementEncrypter for the keyDescriptors of a role of the identity provider with that entity ID.
func encrypterTo(entityID string, keyDescriptors []KeyDescriptor) (*elementEncrypter, error) {
	policy, err := newEncryptionPolicy("ServiceProvider", false, nil, nil, nil, nil)
	if err != nil {
		return nil, err
	}

	for _, use := range []string{"encryption", ""} {
		for _, keyDescriptor := range keyDescriptors {
			if keyDescriptor.Use != use {
				continue
			}

			cert, err := parseCert(firstCertificateData(keyDescriptor))
			if err != nil {
				continue
			}

			if !isEncryptableKey(cert.PublicKey) {
				continue
			}

			encrypter, err := policy.encrypterFor(keyDescriptor.EncryptionMethods, Issuance{}, cert.PublicKey)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", entityID, err)
			}

			return &elementEncrypter{certificate: cert, encrypter: encrypter, recipient: entityID}, nil
		}
	}

	return nil, fmt.Errorf("the identity provider %q has no encryption key in its metadata that can be encrypted to", entityID)
}

// validateAssertion checks that the conditions specified in assertion match
// the requirements to accept. If validation fails, it returns an error describing
// the failure. (The digital signature on the assertion is not checked -- this
// should be done before calling this function).
func (sp *ServiceProvider) validateAssertion(assertion *Assertion, possibleRequestIDs []string, now time.Time) error {
	if err := sp.validateAssertionIssue(assertion, now); err != nil {
		return err
	}

	if err := sp.validateSubjectConfirmations(assertion, possibleRequestIDs, now); err != nil {
		return err
	}

	return sp.validateConditions(assertion, now)
}

// validateAuthentication checks that the user authenticated in the way that RequestedAuthnContext asks for, and as recently
// as MaxAuthnAge or ForceAuthn does. An AuthnRequest need not be signed, and an unsolicited response has none, so the
// identity provider may never have been asked for either. One AuthnStatement must meet both, as an old authentication with
// a strong context and a recent one with a weak context are not a recent one with a strong context.
func (sp *ServiceProvider) validateAuthentication(ctx context.Context, assertion *Assertion, now time.Time) error {
	maxAge, limited := sp.maxAuthnAge()
	if !limited && sp.RequestedAuthnContext == nil {
		return nil
	}

	if len(assertion.AuthnStatements) == 0 {
		return responseFailure(ErrInvalidResponse, errors.New("the assertion has no AuthnStatement"))
	}

	var errs []error

	for _, statement := range assertion.AuthnStatements {
		err := sp.validateAuthnStatement(ctx, statement, maxAge, limited, now)
		if err == nil {
			return nil
		}

		errs = append(errs, err)
	}

	return errs[0]
}

// validateAuthnStatement is validateAuthentication for one AuthnStatement, whose age is only checked if limited is set.
func (sp *ServiceProvider) validateAuthnStatement(ctx context.Context, statement AuthnStatement, maxAge time.Duration, limited bool, now time.Time) error {
	if limited && sp.clockSkew().pastValidity(statement.AuthnInstant.Add(maxAge), now) {
		return responseFailure(ErrAuthnTooOld, fmt.Errorf("the user authenticated at %s, which is longer than %s ago", statement.AuthnInstant.Time, maxAge))
	}

	if sp.RequestedAuthnContext == nil {
		return nil
	}

	session, err := assertedSession(Session{CreateTime: statement.AuthnInstant.Time, Index: statement.SessionIndex}, statement.AuthnContext)
	if err != nil {
		return responseFailure(ErrAuthnContextMismatch, err)
	}

	enforcer := sp.AuthnContextEnforcer
	if enforcer == nil {
		enforcer = DefaultAuthnContextEnforcer{}
	}

	if err := enforcer.SatisfiesAuthnContext(ctx, sp.Metadata(), sp.RequestedAuthnContext, session); err != nil {
		return responseFailure(ErrAuthnContextMismatch, err)
	}

	return nil
}

// maxAuthnAge returns the longest time since the user authenticated that an assertion is accepted for, and whether there
// is any limit.
func (sp *ServiceProvider) maxAuthnAge() (maxAge time.Duration, limited bool) {
	switch {
	case sp.MaxAuthnAge != 0:
		return sp.MaxAuthnAge, true
	case sp.ForceAuthn != nil && *sp.ForceAuthn:
		return sp.maxIssueDelay(), true
	default:
		return 0, false
	}
}

// validateAssertionIssue checks that the identity provider issued the assertion, and did so recently.
func (sp *ServiceProvider) validateAssertionIssue(assertion *Assertion, now time.Time) error {
	if err := sp.checkResponseInstant("assertion", assertion.IssueInstant.Time, now); err != nil {
		return err
	}

	return sp.validateAssertionIssuer(assertion)
}

// validateAssertionIssuer checks that the identity provider issued the assertion.
func (sp *ServiceProvider) validateAssertionIssuer(assertion *Assertion) error {
	metadata, err := sp.CurrentIDPMetadata()
	if err != nil {
		return responseFailure(ErrServerError, err)
	}

	if assertion.Issuer.Value != metadata.EntityID {
		return responseFailure(ErrIssuerMismatch, fmt.Errorf("issuer is not %q", metadata.EntityID))
	}

	return nil
}

// validateConditions checks that the assertion is valid now, and for this service provider.
func (sp *ServiceProvider) validateConditions(assertion *Assertion, now time.Time) error {
	if assertion.Conditions != nil {
		if sp.clockSkew().beforeValidity(assertion.Conditions.NotBefore.Time, now) {
			return responseFailure(ErrResponseNotYetValid, errors.New("assertion Conditions is not yet valid"))
		}

		if sp.clockSkew().pastValidity(assertion.Conditions.NotOnOrAfter.Time, now) {
			return responseFailure(ErrResponseExpired, errors.New("assertion Conditions is expired"))
		}
	}

	return sp.validateAudienceRestriction(assertion)
}

func (sp *ServiceProvider) validateSubjectConfirmations(assertion *Assertion, possibleRequestIDs []string, now time.Time) error {
	if assertion.Subject == nil {
		return responseFailure(ErrInvalidResponse, errors.New("assertion Subject does not contain a bearer SubjectConfirmation"))
	}

	var failures confirmationErrors

	for _, subjectConfirmation := range assertion.Subject.SubjectConfirmations {
		if subjectConfirmation.Method != bearerSubjectConfirmationMethod {
			continue
		}

		err := sp.validateBearerSubjectConfirmation(subjectConfirmation, possibleRequestIDs, now)
		if err == nil {
			return nil
		}

		if !slices.ContainsFunc(failures, func(failure error) bool { return failure.Error() == err.Error() }) {
			failures = append(failures, err)
		}
	}

	if len(failures) == 0 {
		return responseFailure(ErrInvalidResponse, errors.New("assertion Subject does not contain a bearer SubjectConfirmation"))
	}

	return failures
}

func (sp *ServiceProvider) validateBearerSubjectConfirmation(subjectConfirmation SubjectConfirmation, possibleRequestIDs []string, now time.Time) error {
	data := subjectConfirmation.SubjectConfirmationData
	if data == nil {
		return responseFailure(ErrInvalidResponse, errors.New("assertion SubjectConfirmation does not contain SubjectConfirmationData"))
	}

	if !sp.AllowIDPInitiated || data.InResponseTo != "" {
		if !slices.Contains(possibleRequestIDs, data.InResponseTo) {
			return responseFailure(ErrInResponseToMismatch, fmt.Errorf("assertion SubjectConfirmation one of the possible request IDs (%v)", possibleRequestIDs))
		}
	}

	if data.Recipient != sp.AcsURL.String() {
		return responseFailure(ErrDestinationMismatch, fmt.Errorf("assertion SubjectConfirmation Recipient is not %s", sp.AcsURL.String()))
	}

	if sp.clockSkew().pastValidity(data.NotOnOrAfter.Time, now) {
		return responseFailure(ErrResponseExpired, errors.New("assertion SubjectConfirmationData is expired"))
	}

	return nil
}

func (sp *ServiceProvider) validateAudienceRestriction(assertion *Assertion) error {
	if sp.ValidateAudienceRestriction != nil {
		if err := sp.ValidateAudienceRestriction(assertion); err != nil {
			return responseFailure(ErrAudienceMismatch, fmt.Errorf("audience restriction validation failed: %w", err))
		}

		return nil
	}

	if assertion.Conditions == nil || len(assertion.Conditions.AudienceRestrictions) == 0 {
		return responseFailure(ErrAudienceMismatch, errors.New("assertion Conditions does not contain an AudienceRestriction"))
	}

	audience := firstSet(sp.EntityID, sp.MetadataURL.String())

	for _, audienceRestriction := range assertion.Conditions.AudienceRestrictions {
		if !slices.ContainsFunc(audienceRestriction.Audiences, func(a Audience) bool { return a.Value == audience }) {
			return responseFailure(ErrAudienceMismatch, fmt.Errorf("assertion Conditions AudienceRestriction does not contain %q", audience))
		}
	}

	return nil
}

// signaturePolicy returns the algorithms the service provider accepts a signature with, and whether it requires
// exclusive canonicalization, or an error if it is configured with an algorithm it can't verify.
func (sp *ServiceProvider) signaturePolicy() (*signaturePolicy, error) {
	policy, err := newSignaturePolicy("ServiceProvider", sp.SignatureMethods, sp.DigestMethods, sp.RequireExclusiveCanonicalization)
	if err != nil {
		return nil, err
	}

	policy.ignoreCertificateValidityPeriod = sp.IgnoreSigningCertificateValidityPeriod
	policy.acceptDERSignatures = sp.AcceptDERSignatures
	policy.clock = sp.Clock

	return policy, nil
}

// validateSignature returns nil iff the Signature embedded in the element is valid.
func (sp *ServiceProvider) validateSignature(el *etree.Element) error {
	_, err := sp.verifySignature(el)
	return err
}

// verifySignature checks the Signature embedded in the element and returns the content to use.
//
// That is what the signature covers rather than el, which can differ. For example, exclusive
// canonicalization omits unused namespace declarations, while encoding/xml matches attributes against
// xmlns:name. A SignatureVerifier doesn't return this content, so el is returned after it succeeds and
// unmarshalElement is left to remove those declarations.
func (sp *ServiceProvider) verifySignature(el *etree.Element) (*etree.Element, error) {
	return sp.verifySignatureOfRole(el, sp.getIDPSigningCerts)
}

// verifySignatureOfRole is verifySignature for a role of the identity provider whose signing certificates in its metadata
// are what roleCerts returns. They are only used if no certificate or fingerprint is configured.
//
//nolint:gocyclo // Complexity is inherent to the specification being implemented.
func (sp *ServiceProvider) verifySignatureOfRole(el *etree.Element, roleCerts func() ([]*x509.Certificate, error)) (*etree.Element, error) {
	sigEl, err := findChild(el, "http://www.w3.org/2000/09/xmldsig#", "Signature")
	if err != nil {
		return nil, responseFailure(ErrInvalidSignature, err)
	}

	if sigEl == nil {
		return nil, errSignatureElementNotPresent
	}

	// This is also for a certificate that is configured, as the entity ID and the endpoints are those of the metadata.
	if _, err = sp.CurrentIDPMetadata(); err != nil {
		return nil, responseFailure(ErrServerError, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
	}

	var certs []*x509.Certificate
	if sp.IDPCertificateFingerprint == nil && sp.IDPCertificateFingerprintAlgorithm == nil && sp.IDPCertificate == nil {
		certs, err = roleCerts()
		if err != nil {
			return nil, responseFailure(ErrServerError, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
		}
	}

	if sp.IDPCertificateFingerprint != nil && sp.IDPCertificateFingerprintAlgorithm != nil && sp.IDPCertificate == nil {
		certs, err = sp.getCertBasedOnFingerprint(el)
		if err != nil {
			err = fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err)
			if errors.Is(err, ErrServerError) {
				return nil, err
			}

			return nil, responseFailure(ErrInvalidSignature, err)
		}
	}

	if sp.IDPCertificateFingerprint == nil && sp.IDPCertificateFingerprintAlgorithm == nil && sp.IDPCertificate != nil {
		cert, err := parseCert(*sp.IDPCertificate)
		if err != nil {
			return nil, responseFailure(ErrServerError, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
		}

		certs = append(certs, cert)
	}

	if len(certs) == 0 {
		return nil, responseFailure(ErrServerError, fmt.Errorf("cannot validate signature on %s: saml config not set up properly, specify either idp metadata url, fingerprints or actual certificate", el.Tag))
	}

	policy, err := sp.signaturePolicy()
	if err != nil {
		return nil, responseFailure(ErrServerError, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
	}

	validationContext, detached, err := signatureValidationContext(el, certs, policy)
	if err != nil {
		return nil, responseFailure(ErrInvalidSignature, err)
	}

	if sp.SignatureVerifier != nil {
		// A SignatureVerifier needn't hold the signature to the SAML profile as Validate does, so it is done here.
		if err := validationContext.CheckSignatureProfile(detached); err != nil {
			return nil, responseFailure(ErrInvalidSignature, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
		}

		// A SignatureVerifier may not look at the algorithms of the context, so they are held to here.
		if err := policy.acceptsSignatureAlgorithms(sigEl); err != nil {
			return nil, responseFailure(ErrInvalidSignature, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
		}

		if err := sp.SignatureVerifier.VerifySignature(validationContext, detached); err != nil {
			return nil, responseFailure(ErrInvalidSignature, err)
		}

		return el, nil
	}

	verified, err := validationContext.Validate(detached)
	if err != nil {
		return nil, envelopedSignatureFailure(validationContext, detached, certs, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
	}

	return verified, nil
}

// signatureValidationContext returns the context for validating the signature on el with the given
// certificates and the algorithms of the policy, and the element to pass to it.
func signatureValidationContext(el *etree.Element, certs []*x509.Certificate, policy *signaturePolicy) (*dsig.ValidationContext, *etree.Element, error) {
	certificateStore := dsig.MemoryX509CertificateStore{
		Roots: certs,
	}

	validationContext := dsig.NewDefaultValidationContext(&certificateStore)

	validationContext.IdAttribute = "ID"
	validationContext.SignatureMethods = policy.signatureMethods
	validationContext.DigestMethods = policy.digestMethods
	validationContext.RequireExclusiveCanonicalization = policy.requireExclusiveCanonicalization
	validationContext.IgnoreCertificateValidityPeriod = policy.ignoreCertificateValidityPeriod
	validationContext.AcceptDERSignatures = policy.acceptDERSignatures
	validationContext.Clock = dsig.NewFakeClockAt(clockTime(policy.clock))

	// Some messages have a KeyInfo with no certificate, such as one with an RSAKeyValue. Validate doesn't use the
	// KeyInfo, but a SignatureVerifier may, and one that expects a certificate there should fall back to the
	// trusted certificates instead.
	if el.FindElement("./Signature/KeyInfo/X509Data/X509Certificate") == nil {
		if sigEl := el.FindElement("./Signature"); sigEl != nil {
			if keyInfo := sigEl.FindElement("KeyInfo"); keyInfo != nil {
				sigEl.RemoveChild(keyInfo)
			}
		}
	}

	ctx, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot validate signature on %s: %v", el.Tag, err)
	}

	ctx, err = ctx.SubContext(el)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot validate signature on %s: %v", el.Tag, err)
	}

	// A message may have any number of elements: SAMLCore §2.7.3.1 has no limit to the values of an Attribute, for
	// one. The copy made here takes time linear in the size of the message, as parsing it did, and dsig still limits
	// the elements of the SignedInfo, which it verifies before it canonicalizes the message.
	detached, err := etreeutils.NSDetatch(ctx.WithoutLimit(), el)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot validate signature on %s: %v", el.Tag, err)
	}

	return validationContext, detached, nil
}

// SignLogoutRequest adds the `Signature` element to the `LogoutRequest`. It replaces the one that is there, and signs
// with SignatureMethod, or the default for the type of Key if that is empty.
func (sp *ServiceProvider) SignLogoutRequest(req *LogoutRequest) error {
	signingContext, err := sp.messageSigningContext(req.Destination)
	if err != nil {
		return err
	}

	_, err = signMessageEnveloped(signingContext, req)

	return err
}

// MakeLogoutRequest is MakeSessionLogoutRequest for a NameID with the value nameID, the format of AuthnNameIDFormat and
// the entity IDs of both providers as its qualifiers if the format defines them, and for no session index. Such a
// request only ends the session if that is the NameID that the identity provider asserted, and if it doesn't need the
// index, which SAMLProf §4.4.4.1 requires. Use MakeSessionLogoutRequest if the assertion is at hand.
func (sp *ServiceProvider) MakeLogoutRequest(idpURL, nameID string) (*LogoutRequest, error) {
	metadata, err := sp.CurrentIDPMetadata()
	if err != nil {
		return nil, err
	}

	identifier := NameID{Format: sp.nameIDFormat(), Value: nameID}
	if nameIDFormatDefinesQualifiers(identifier.Format) {
		identifier.NameQualifier = metadata.EntityID
		identifier.SPNameQualifier = firstSet(sp.EntityID, sp.MetadataURL.String())
	}

	return sp.MakeSessionLogoutRequest(idpURL, identifier)
}

// MakeSessionLogoutRequest produces a new LogoutRequest object for idpURL, the Location of a SingleLogoutService of the
// identity provider. The nameID must be the one of the assertion that the session was made from, with all of its
// attributes, and sessionIndexes those of its AuthnStatements, of which there must be at least one (SAMLProf §4.4.4.1).
// With EncryptNameID it identifies the principal with an EncryptedID in place of the NameID. It is signed if the service
// provider has a Key, with SignatureMethod or the default for the key. It returns an error that wraps ErrInsecureEndpoint
// if idpURL is not https, unless AllowInsecureIdentityProviderEndpoints is set.
func (sp *ServiceProvider) MakeSessionLogoutRequest(idpURL string, nameID NameID, sessionIndexes ...string) (*LogoutRequest, error) {
	if err := sp.checkIDPEndpoint(idpURL); err != nil {
		return nil, err
	}

	sp, err := sp.withCurrentIDPMetadata()
	if err != nil {
		return nil, err
	}

	req := LogoutRequest{
		ID:           fmt.Sprintf("id-%x", randomBytes(20)),
		IssueInstant: RelaxedTime{Time: sp.now()},
		Version:      "2.0",
		Destination:  idpURL,
		Issuer: &Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  firstSet(sp.EntityID, sp.MetadataURL.String()),
		},
		NameID: &nameID,
	}

	for _, index := range sessionIndexes {
		req.SessionIndexes = append(req.SessionIndexes, SessionIndex{Value: index})
	}

	// SAMLCore §6.2: the NameID is encrypted first, and the signature is then calculated over the message
	// which contains the EncryptedID.
	if sp.EncryptNameID {
		encrypter, err := sp.idpElementEncrypter()
		if err != nil {
			return nil, err
		}

		if req.EncryptedID, err = encrypter.encryptNameID(req.NameID); err != nil {
			return nil, fmt.Errorf("cannot encrypt the NameID: %w", err)
		}

		req.NameID = nil
	}

	if sp.signsLogoutMessages() {
		if err := sp.SignLogoutRequest(&req); err != nil {
			return nil, err
		}
	} else if err := checkXMLCharacters(req.Element()); err != nil {
		return nil, err
	}

	return &req, nil
}

// MakeRedirectLogoutRequest creates a SAML authentication request using
// the HTTP-Redirect binding. It returns a URL that we will redirect the user to
// in order to start the auth process.
func (sp *ServiceProvider) MakeRedirectLogoutRequest(nameID, relayState string) (*url.URL, error) {
	sp, err := sp.withCurrentIDPMetadata()
	if err != nil {
		return nil, err
	}

	location := sp.GetSLOBindingLocation(HTTPRedirectBinding)
	if location == "" {
		return nil, sp.noIDPEndpoint("SingleLogoutService", HTTPRedirectBinding)
	}

	req, err := sp.MakeLogoutRequest(location, nameID)
	if err != nil {
		return nil, err
	}

	return req.Redirect(relayState, sp)
}

// Redirect returns a URL suitable for using the redirect binding with the request, which is signed in
// the query if the service provider has a Key, with SignatureMethod or the default for the key.
// It returns an error that matches ErrRelayStateTooLong for a relayState that CheckRelayState refuses.
func (r *LogoutRequest) Redirect(relayState string, sp *ServiceProvider) (*url.URL, error) {
	if err := sp.CheckRelayState(relayState); err != nil {
		return nil, err
	}

	// SAMLBind §3.4.4.1 requires any signature on the message to be removed, as it is signed in the query.
	unsigned := *r
	unsigned.Signature = nil

	return logoutRedirectURL(r.Destination, "SAMLRequest", unsigned.Element(), relayState, sp)
}

// MakePostLogoutRequest creates a SAML authentication request using
// the HTTP-POST binding. It returns HTML text representing an HTML form that
// can be sent presented to a browser to initiate the logout process.
func (sp *ServiceProvider) MakePostLogoutRequest(nameID, relayState string) ([]byte, error) {
	if err := sp.CheckRelayState(relayState); err != nil {
		return nil, err
	}

	sp, err := sp.withCurrentIDPMetadata()
	if err != nil {
		return nil, err
	}

	location := sp.GetSLOBindingLocation(HTTPPostBinding)
	if location == "" {
		return nil, sp.noIDPEndpoint("SingleLogoutService", HTTPPostBinding)
	}

	req, err := sp.MakeLogoutRequest(location, nameID)
	if err != nil {
		return nil, err
	}

	return req.Post(relayState), nil
}

// Post returns an HTML form suitable for using the HTTP-POST binding with the request. It is for the body of a page, which
// SAMLBind §3.5.4 requires to be XHTML. The caller must check relayState with ServiceProvider.CheckRelayState.
func (r *LogoutRequest) Post(relayState string) []byte {
	return r.PostWithNonce(relayState, "")
}

// PostWithNonce is like Post, and puts nonce on the script that submits the form, for a page with a
// Content-Security-Policy that allows scripts by nonce. There is no nonce attribute if it is empty.
func (r *LogoutRequest) PostWithNonce(relayState, nonce string) []byte {
	return postMessageForm("SAMLRequest", r.Destination, r.Element(), relayState, nonce)
}

// MakeLogoutResponse produces a new LogoutResponse object for idpURL and logoutRequestID. It returns an error that wraps
// ErrInsecureEndpoint if idpURL is not https, unless AllowInsecureIdentityProviderEndpoints is set.
func (sp *ServiceProvider) MakeLogoutResponse(idpURL, logoutRequestID string) (*LogoutResponse, error) {
	if err := sp.checkIDPEndpoint(idpURL); err != nil {
		return nil, err
	}

	response := sp.newLogoutResponse(idpURL, logoutRequestID, Status{StatusCode: StatusCode{Value: StatusSuccess}})

	if sp.signsLogoutMessages() {
		if err := sp.SignLogoutResponse(response); err != nil {
			return nil, err
		}
	} else if err := checkXMLCharacters(response.Element()); err != nil {
		return nil, err
	}

	return response, nil
}

// MakeRedirectLogoutResponse creates a SAML LogoutResponse using
// the HTTP-Redirect binding. It returns a URL that we will redirect the user to
// for LogoutResponse.
func (sp *ServiceProvider) MakeRedirectLogoutResponse(logoutRequestID, relayState string) (*url.URL, error) {
	sp, err := sp.withCurrentIDPMetadata()
	if err != nil {
		return nil, err
	}

	_, location := sp.logoutResponseEndpoint(HTTPRedirectBinding)
	if location == "" {
		return nil, sp.noIDPEndpoint("SingleLogoutService", HTTPRedirectBinding)
	}

	resp, err := sp.MakeLogoutResponse(location, logoutRequestID)
	if err != nil {
		return nil, err
	}

	return resp.Redirect(relayState, sp)
}

// Redirect returns a URL suitable for using the redirect binding with the LogoutResponse, which is
// signed in the query if the service provider has a Key, with SignatureMethod or the default for the key.
func (r *LogoutResponse) Redirect(relayState string, sp *ServiceProvider) (*url.URL, error) {
	// SAMLBind §3.4.4.1 requires any signature on the message to be removed, as it is signed in the query.
	unsigned := *r
	unsigned.Signature = nil

	return logoutRedirectURL(r.Destination, "SAMLResponse", unsigned.Element(), relayState, sp)
}

// MakePostLogoutResponse creates a SAML LogoutResponse using
// the HTTP-POST binding. It returns HTML text representing an HTML form that
// can be sent presented to a browser for LogoutResponse.
func (sp *ServiceProvider) MakePostLogoutResponse(logoutRequestID, relayState string) ([]byte, error) {
	sp, err := sp.withCurrentIDPMetadata()
	if err != nil {
		return nil, err
	}

	_, location := sp.logoutResponseEndpoint(HTTPPostBinding)
	if location == "" {
		return nil, sp.noIDPEndpoint("SingleLogoutService", HTTPPostBinding)
	}

	resp, err := sp.MakeLogoutResponse(location, logoutRequestID)
	if err != nil {
		return nil, err
	}

	return resp.Post(relayState), nil
}

// Post returns an HTML form suitable for using the HTTP-POST binding with the LogoutResponse. It is for the body of a page,
// which SAMLBind §3.5.4 requires to be XHTML.
func (r *LogoutResponse) Post(relayState string) []byte {
	return r.PostWithNonce(relayState, "")
}

// PostWithNonce is like Post, and puts nonce on the script that submits the form, for a page with a
// Content-Security-Policy that allows scripts by nonce. There is no nonce attribute if it is empty.
func (r *LogoutResponse) PostWithNonce(relayState, nonce string) []byte {
	return postMessageForm("SAMLResponse", r.Destination, r.Element(), relayState, nonce)
}

// SignLogoutResponse adds the `Signature` element to the `LogoutResponse`. It replaces the one that is there, and signs
// with SignatureMethod, or the default for the type of Key if that is empty.
func (sp *ServiceProvider) SignLogoutResponse(resp *LogoutResponse) error {
	signingContext, err := sp.messageSigningContext(resp.Destination)
	if err != nil {
		return err
	}

	_, err = signMessageEnveloped(signingContext, resp)

	return err
}

// nameIDPolicy returns the NameIDPolicy of an authentication request. AllowCreate SHOULD be true unless it means something
// to the service provider, and MUST NOT be used with the transient format (SAMLCore §3.4.1.1, errata E14).
func (sp *ServiceProvider) nameIDPolicy() *NameIDPolicy {
	format := sp.nameIDFormat()
	if sp.EncryptNameID {
		format = string(EncryptedNameIDFormat)
	}

	policy := &NameIDPolicy{}
	if format != "" {
		policy.Format = &format
	}

	if format != string(TransientNameIDFormat) {
		allowCreate := true
		policy.AllowCreate = &allowCreate
	}

	return policy
}

// nameIDFormat returns AuthnNameIDFormat, or "" for the unspecified format, which is what leaving out the Format means.
func (sp *ServiceProvider) nameIDFormat() string {
	if sp.AuthnNameIDFormat == UnspecifiedNameIDFormat {
		return ""
	}

	return string(sp.AuthnNameIDFormat)
}

// ValidateLogoutResponseRequest validates the LogoutResponse content from the request. See
// ValidateLogoutResponseForm for possibleRequestIDs, and for ErrPartialLogout, which a valid response may return.
func (sp *ServiceProvider) ValidateLogoutResponseRequest(req *http.Request, possibleRequestIDs []string) error {
	parameters, err := redirectParameters(req.URL.RawQuery)
	if err != nil {
		return &InvalidResponseError{Now: sp.now(), PrivateErr: responseFailure(ErrMalformedRequest, err)}
	}

	if parameters["SAMLResponse"] != "" {
		return sp.ValidateLogoutResponseRedirect(req.URL, possibleRequestIDs)
	}

	if err = req.ParseForm(); err != nil {
		return &InvalidResponseError{Now: sp.now(), PrivateErr: responseFailure(ErrMalformedRequest, fmt.Errorf("unable to parse form: %w", err))}
	}

	return sp.validateLogoutResponseForm(req.PostForm, possibleRequestIDs)
}

// ValidateLogoutResponseForm returns a nil error if the logout response is valid and everything was logged out. It returns
// ErrPartialLogout, which is not an InvalidResponseError, if the response is valid but the identity provider could not log
// the user out of every other service provider (SAMLCore §3.7.3.2). The request has then been answered, so stop accepting its
// ID, and tell the user that they may still be logged in elsewhere. It is for the HTTP-POST binding. Use
// ValidateLogoutResponseRequest for one that may be on the HTTP-POST-SimpleSign binding, whose signature is in other
// fields of the form.
//
// The response must be in response to one of possibleRequestIDs, which are the IDs of the requests the
// caller has sent and not yet received a response to. Use MakeLogoutRequest to obtain the ID of a
// request, then send it with its Redirect or Post method. A caller should stop accepting an ID once it
// has been used, or a response can be replayed until it expires.
func (sp *ServiceProvider) ValidateLogoutResponseForm(postFormData string, possibleRequestIDs []string) error {
	return sp.validateLogoutResponseForm(url.Values{"SAMLResponse": {postFormData}}, possibleRequestIDs)
}

// validateLogoutResponseForm validates the logout response in the form, which is on the HTTP-POST-SimpleSign binding if
// it has a signature there, and otherwise on the HTTP-POST binding.
func (sp *ServiceProvider) validateLogoutResponseForm(form url.Values, possibleRequestIDs []string) error {
	retErr := &InvalidResponseError{
		Now: sp.now(),
	}

	rawResponseBuf, err := base64.StdEncoding.DecodeString(form.Get("SAMLResponse"))
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, fmt.Errorf("unable to parse base64: %w", err))
		return retErr
	}

	retErr.Response = string(rawResponseBuf)

	// TODO(ross): add test case for this (SLO does not have tests right now).
	if err := xmlrv.Validate(rawResponseBuf); err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, fmt.Errorf("response contains invalid XML: %w", err))
		return retErr
	}

	responseEl, err := rootElement(rawResponseBuf)
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, err)
		return retErr
	}

	sp, err = sp.withCurrentIDPMetadata()
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrServerError, fmt.Errorf("cannot validate signature on %s: %w", responseEl.Tag, err))
		return retErr
	}

	detached := detachedSignature{simple: readSimpleSignature(form), message: rawResponseBuf, relayState: form.Get("RelayState")}
	if detached.present() {
		if err = sp.verifyDetachedSignature(detached, "SAMLResponse"); err != nil {
			retErr.PrivateErr = err
			return retErr
		}
	}

	verifiedEl, err := sp.verifySignature(responseEl)

	switch {
	case err == nil:
	case err == errSignatureElementNotPresent && (detached.present() || sp.AllowUnsignedLogoutResponse):
		// The signature in the form covers the whole message.
		verifiedEl = responseEl
	default:
		retErr.PrivateErr = err
		return retErr
	}

	var resp LogoutResponse
	if err := unmarshalElement(verifiedEl, &resp); err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, err)
		return retErr
	}

	if err = sp.validateLogoutResponse(&resp, possibleRequestIDs); err != nil {
		retErr.PrivateErr = err
		return retErr
	}

	return partialLogout(&resp)
}

// ValidateLogoutResponseRedirect returns a nil error if the logout response in the query of the URL
// is valid. The URL must be as it was received, because the signature covers the query as it was sent.
// See ValidateLogoutResponseForm for possibleRequestIDs, and for ErrPartialLogout, which a valid response may return.
//
// The signature must be in the SigAlg and Signature parameters as SAMLBind §3.4.4.1 requires, or else
// embedded in the message, which that section does not allow but some identity providers send.
//
// URL Binding appears to be gzip / flate encoded
// See https://www.oasis-open.org/committees/download.php/20645/sstc-saml-tech-overview-2%200-draft-10.pdf  6.6.
func (sp *ServiceProvider) ValidateLogoutResponseRedirect(u *url.URL, possibleRequestIDs []string) error {
	retErr := &InvalidResponseError{
		Now: sp.now(),
	}

	parameters, err := redirectParameters(u.RawQuery)
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, err)
		return retErr
	}

	sp, err = sp.withCurrentIDPMetadata()
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrServerError, fmt.Errorf("cannot validate signature: %w", err))
		return retErr
	}

	_, hasSignature := parameters["Signature"]
	_, hasAlgorithm := parameters["SigAlg"]

	signedInQuery := hasSignature || hasAlgorithm
	if signedInQuery {
		if err = sp.verifyDetachedSignature(detachedSignature{redirectQuery: u.RawQuery}, "SAMLResponse"); err != nil {
			retErr.PrivateErr = err
			return retErr
		}
	}

	queryParameterData, err := url.QueryUnescape(parameters["SAMLResponse"])
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, fmt.Errorf("unable to parse SAMLResponse: %w", err))
		return retErr
	}

	rawResponseBuf, err := base64.StdEncoding.DecodeString(queryParameterData)
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, fmt.Errorf("unable to parse base64: %w", err))
		return retErr
	}

	retErr.Response = string(rawResponseBuf)

	gr, err := io.ReadAll(newSaferFlateReader(bytes.NewBuffer(rawResponseBuf)))
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, err)
		return retErr
	}

	if err := xmlrv.Validate(gr); err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, err)
		return retErr
	}

	verifiedEl, err := rootElement(gr)
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, err)
		return retErr
	}

	// A signature in the query covers the whole message, so all of it is verified content.
	if !signedInQuery {
		if verifiedEl, err = sp.verifyLogoutResponseSignature(verifiedEl); err != nil {
			retErr.PrivateErr = err
			return retErr
		}
	}

	var resp LogoutResponse
	if err := unmarshalElement(verifiedEl, &resp); err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, err)
		return retErr
	}

	if err = sp.validateLogoutResponse(&resp, possibleRequestIDs); err != nil {
		retErr.PrivateErr = err
		return retErr
	}

	return partialLogout(&resp)
}

// verifyLogoutResponseSignature returns the content that the signature embedded in a LogoutResponse covers, or all of el
// if it has none and AllowUnsignedLogoutResponse is set.
func (sp *ServiceProvider) verifyLogoutResponseSignature(el *etree.Element) (*etree.Element, error) {
	signedEl, err := sp.verifySignature(el)
	if err == errSignatureElementNotPresent && sp.AllowUnsignedLogoutResponse {
		return el, nil
	}

	return signedEl, err
}

// rootElement parses buf, which xmlrv must have validated, and returns its root element. The parser and xmlrv both
// accept a document that has none, such as an empty one or only a comment, which is refused here.
func rootElement(buf []byte) (*etree.Element, error) {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(buf); err != nil {
		return nil, err
	}

	if doc.Root() == nil {
		return nil, errors.New("invalid xml: no root")
	}

	return doc.Root(), nil
}

// detachedSigningCertificates returns the certificates which can verify a detachedSignature. A fingerprint
// selects from the certificates in the metadata, because a query has no certificate and the KeyInfo of a
// form, which is optional, is not read.
//
//nolint:gocyclo // Complexity is inherent to the specification being implemented.
func (sp *ServiceProvider) detachedSigningCertificates() ([]*x509.Certificate, error) {
	hasFingerprint := sp.IDPCertificateFingerprint != nil && sp.IDPCertificateFingerprintAlgorithm != nil

	if _, err := sp.CurrentIDPMetadata(); err != nil {
		return nil, fmt.Errorf("cannot validate signature: %w", err)
	}

	switch {
	case sp.IDPCertificate != nil && sp.IDPCertificateFingerprint == nil && sp.IDPCertificateFingerprintAlgorithm == nil:
		certificate, err := parseCert(*sp.IDPCertificate)
		if err != nil {
			return nil, fmt.Errorf("cannot validate signature: %w", err)
		}

		return []*x509.Certificate{certificate}, nil
	case sp.IDPCertificate == nil && sp.IDPCertificateFingerprint == nil && sp.IDPCertificateFingerprintAlgorithm == nil:
		return sp.getIDPSigningCerts()
	case sp.IDPCertificate == nil && hasFingerprint:
		certificates, err := sp.getIDPSigningCerts()
		if err != nil {
			return nil, err
		}

		matching := make([]*x509.Certificate, 0, len(certificates))
		for _, certificate := range certificates {
			value, err := fingerprint(certificate, *sp.IDPCertificateFingerprintAlgorithm)
			if err != nil {
				return nil, fmt.Errorf("cannot validate signature: %w", err)
			}

			if value == *sp.IDPCertificateFingerprint {
				matching = append(matching, certificate)
			}
		}

		if len(matching) == 0 {
			return nil, errors.New("cannot validate signature: fingerprint mismatch")
		}

		return matching, nil
	default:
		return nil, errors.New("cannot validate signature: saml config not set up properly, specify either idp metadata url, fingerprints or actual certificate")
	}
}

// partialLogout returns ErrPartialLogout if resp, which is valid, says that another session participant may still be logged
// in (SAMLCore §3.7.3.2), and otherwise nil.
func partialLogout(resp *LogoutResponse) error {
	if code := resp.Status.StatusCode.StatusCode; code != nil && code.Value == StatusPartialLogout {
		return ErrPartialLogout
	}

	return nil
}

// validateLogoutResponse validates the LogoutResponse fields. Returns a nil error if the LogoutResponse is valid.
func (sp *ServiceProvider) validateLogoutResponse(resp *LogoutResponse, possibleRequestIDs []string) error {
	if resp.Destination != sp.SloURL.String() {
		return responseFailure(ErrDestinationMismatch, fmt.Errorf("`Destination` does not match SloURL (expected %q)", sp.SloURL.String()))
	}

	if err := sp.checkResponseInstant("response", resp.IssueInstant.Time, sp.now()); err != nil {
		return err
	}

	metadata, err := sp.CurrentIDPMetadata()
	if err != nil {
		return responseFailure(ErrServerError, err)
	}

	if resp.Issuer == nil || resp.Issuer.Value != metadata.EntityID {
		return responseFailure(ErrIssuerMismatch, fmt.Errorf("issuer does not match the IDP metadata (expected %q)", metadata.EntityID))
	}
	// Logout is always in response to a request, so unlike a Response there is no unsolicited form.
	if resp.InResponseTo == "" || !slices.Contains(possibleRequestIDs, resp.InResponseTo) {
		return responseFailure(ErrInResponseToMismatch, fmt.Errorf("`InResponseTo` does not match any of the possible request IDs (expected %v)", possibleRequestIDs))
	}

	if resp.Status.StatusCode.Value != StatusSuccess {
		return fmt.Errorf("status code was not %s: %w", StatusSuccess, StatusErrorFromStatus(resp.Status))
	}

	return nil
}

func firstSet(a, b string) string {
	if a == "" {
		return b
	}

	return a
}

// findChildren returns all the elements matching childNS/childTag that are direct children of parentEl.
func findChildren(parentEl *etree.Element, childNS string, childTag string) ([]*etree.Element, error) {
	var (
		rv        []*etree.Element
		parentCtx *etreeutils.NSContext
	)

	for _, childEl := range parentEl.ChildElements() {
		if childEl.Tag != childTag {
			continue
		}

		// The context of parentEl is the same for every child, so it is built once, for the first that may match.
		if parentCtx == nil {
			ctx, err := etreeutils.NSBuildParentContext(parentEl)
			if err != nil {
				return nil, err
			}

			if ctx, err = ctx.SubContext(parentEl); err != nil {
				return nil, err
			}

			parentCtx = &ctx
		}

		ctx, err := parentCtx.SubContext(childEl)
		if err != nil {
			return nil, err
		}

		ns, err := ctx.LookupPrefix(childEl.Space)
		if err != nil {
			return nil, fmt.Errorf("[%s]:%s cannot find prefix %s: %v", childNS, childTag, childEl.Space, err)
		}

		if ns != childNS {
			continue
		}

		rv = append(rv, childEl)
	}

	return rv, nil
}

// receivedChildren returns the children of coveredEl with the namespace and tag, and the same elements as they were
// received. coveredEl is receivedEl, or the content of it that a signature covers.
//
// A signature on a child has to be verified as it was received. Exclusive canonicalization, which the content that a
// signature covers is the output of, leaves out a namespace declaration that no name uses, but the signature of a child
// may cover one that is declared outside the child, with inclusive canonicalization or a PrefixList (Exclusive XML
// Canonicalization §3). Canonicalization keeps every element and their order, so the children match by position.
func receivedChildren(coveredEl, receivedEl *etree.Element, childNS, childTag string) (covered, received []*etree.Element, err error) {
	if covered, err = findChildren(coveredEl, childNS, childTag); err != nil {
		return nil, nil, err
	}

	if received, err = findChildren(receivedEl, childNS, childTag); err != nil {
		return nil, nil, err
	}

	if len(covered) != len(received) {
		return nil, nil, fmt.Errorf("the signature of the %s covers %d of its %d %s elements", receivedEl.Tag, len(covered), len(received), childTag)
	}

	return covered, received, nil
}

// findOneChild finds the specified child element. Returns an error if the element doesn't exist.
func findOneChild(parentEl *etree.Element, childNS string, childTag string) (*etree.Element, error) {
	children, err := findChildren(parentEl, childNS, childTag)
	if err != nil {
		return nil, err
	}

	switch len(children) {
	case 0:
		return nil, fmt.Errorf("cannot find %s:%s element", childNS, childTag)
	case 1:
		return children[0], nil
	default:
		return nil, fmt.Errorf("expected exactly one %s:%s element", childNS, childTag)
	}
}

// findChild finds the specified child element. Returns (nil, nil) of the element doesn't exist.
func findChild(parentEl *etree.Element, childNS string, childTag string) (*etree.Element, error) {
	children, err := findChildren(parentEl, childNS, childTag)
	if err != nil {
		return nil, err
	}

	switch len(children) {
	case 0:
		return nil, nil
	case 1:
		return children[0], nil
	default:
		return nil, fmt.Errorf("expected at most one %s:%s element", childNS, childTag)
	}
}

func elementToBytes(el *etree.Element) ([]byte, error) {
	ctx, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		return nil, err
	}

	if ctx, err = ctx.SubContext(el); err != nil {
		return nil, err
	}

	doc := etreeutils.NewDocumentWithRoot(el.Copy())

	// Only what's in scope at el is copied, for the prefixes that el and its descendants use. A
	// declaration elsewhere in the document, or below el, must not change the namespace of anything
	// else. Those below el stay with their descendants, so a prefix may not be in scope here.
	for _, childEl := range append([]*etree.Element{el}, el.FindElements(".//*")...) {
		if childEl.Space == "xml" {
			continue
		}

		uri, err := ctx.LookupPrefix(childEl.Space)

		if _, undeclared := errors.AsType[etreeutils.ErrUndeclaredNSPrefix](err); undeclared {
			continue
		}

		if err != nil {
			return nil, err
		}

		key := "xmlns:" + childEl.Space
		if childEl.Space == "" {
			// A context with no default namespace reports the XML namespace for this prefix.
			if uri == etreeutils.XMLNamespace {
				continue
			}

			key = "xmlns"
		}

		if doc.Root().SelectAttr(key) == nil {
			doc.Root().CreateAttr(key, uri)
		}
	}

	return doc.WriteToBytes()
}

// unmarshalElement serializes el into v by serializing el and then parsing it with [xml.Unmarshal].
func unmarshalElement(el *etree.Element, v interface{}) error {
	buf, err := elementToBytes(el)
	if err != nil {
		return err
	}

	// This has to follow elementToBytes, which adds declarations to the root of the subtree.
	doc := etreeutils.NewDocument()
	if err := doc.ReadFromBytes(buf); err != nil {
		return err
	}

	doc.SetRoot(removeUnusedNamespaceDeclarations(doc.Root()))

	if buf, err = doc.WriteToBytes(); err != nil {
		return err
	}

	return xml.Unmarshal(buf, v)
}

// removeUnusedNamespaceDeclarations returns a copy of el without the namespace declarations that its
// elements and attributes don't use.
//
// Exclusive canonicalization omits these, so a signature doesn't cover them. They must be removed
// before using encoding/xml, which also matches a struct's attributes against xmlns:name.
func removeUnusedNamespaceDeclarations(el *etree.Element) *etree.Element {
	stripped := el.Copy()
	stripUnusedNamespaceDeclarations(stripped)

	return stripped
}

// stripUnusedNamespaceDeclarations modifies el, and returns the prefixes that it uses but doesn't declare.
func stripUnusedNamespaceDeclarations(el *etree.Element) map[string]struct{} {
	used := map[string]struct{}{}
	if el.Space != "" {
		used[el.Space] = struct{}{}
	}

	for _, attr := range el.Attr {
		if attr.Space != "" && attr.Space != "xmlns" {
			used[attr.Space] = struct{}{}
		}
	}

	for _, child := range el.ChildElements() {
		// An enveloped signature doesn't cover itself, so using a prefix in there doesn't bring a
		// declaration of it under the signature. This has to be checked first, while child can still
		// resolve its namespace.
		signature := child.Tag == "Signature" && child.NamespaceURI() == dsig.Namespace
		childUsed := stripUnusedNamespaceDeclarations(child)

		if signature {
			continue
		}

		for prefix := range childUsed {
			used[prefix] = struct{}{}
		}
	}

	declared := make([]etree.Attr, 0, len(el.Attr))

	declared = append(declared, el.Attr...)
	for _, attr := range declared {
		if attr.Space != "xmlns" {
			continue
		}

		if _, ok := used[attr.Key]; ok {
			delete(used, attr.Key)
		} else {
			el.RemoveAttr(attr.FullKey())
		}
	}

	return used
}

func elementToString(el *etree.Element) string {
	buf, err := elementToBytes(el)
	if err != nil {
		return ""
	}

	return string(buf)
}
