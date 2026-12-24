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

// IdentityProviderConfig is an IdentityProviderConfigurator with a field for each setting, which are the same for every
// request.
//
// You must provide at least one key that signs, in SigningKeys.
//
// You must provide an implementation of the SessionProvider which
// handles the actual authentication (i.e. prompting for a username
// and password).
//
// It must not be changed while it is in use.
type IdentityProviderConfig struct {
	// SigningKeys are the keys that the identity provider signs with, in order of preference, and those that the
	// metadata only publishes. The key that a message to a service provider is signed with is:
	//
	//  1. the one that the IssuancePolicy names for the service provider, with Issuance.SigningKeyID;
	//  2. or else the first that can be used with the signature method that the IssuancePolicy chooses for it;
	//  3. or else the first that can be used with the first of the alg:SigningMethod elements in the metadata of the
	//     service provider that any key can be used with, with a key of a size that it allows;
	//  4. or else the first, with the first of its SignatureMethods.
	//
	// A key that is PublishOnly is never selected. What the IssuancePolicy chooses is used or the message is not sent.
	// The metadata is signed with the first key. The keys are read once for everything that answers one request, so the
	// Response and the Assertion in it are signed with the same key while the keys are being changed.
	//
	// The metadata publishes the certificate of every key, each in its own KeyDescriptor, as the Metadata
	// Interoperability Profile §2.5 describes:
	//
	//	Signing or transport authentication keys intended for future use MAY be included as a means
	//	of preparing for migration from an older to a newer key (i.e., key rollover). Once an
	//	allowable period of time has elapsed (with this period dependent on deployment-specific
	//	policies), the older key can be removed, completing the change. Expired keys (those not in
	//	use anymore by an entity, for reasons other than compromise) SHOULD be removed once the
	//	rollover process to a new key (or keys) has been completed.
	//
	// To change the key without downtime, add the next one as PublishOnly until every service provider has refreshed the
	// metadata. Then have it sign, by putting it first, and keep the previous one as PublishOnly until nothing that it
	// signed can still be in flight. A service provider that doesn't refresh the metadata can be kept on the previous key
	// by its ID, while that key still signs. A compromised key MUST be removed at once instead.
	//
	// See CheckSigningKeys for what is required of them. They are never used for encryption, see EncryptionCertificate.
	SigningKeys []SigningKey

	// Observer is told of each operation, when it starts and when it ends, and of each warning, as Observer describes. If
	// it is nil the events are logged with [slog.Default], so that a failure is never silent. One that is set replaces that,
	// so use Observers with a SlogObserver to keep the log.
	Observer Observer

	// MessageObserver, if it is not nil, is shown each SAML message that is received from or sent to a service
	// provider, as XML, as MessageObserver describes. It is for troubleshooting: the messages hold the personal data
	// of users. When it is nil no message is serialized for it.
	MessageObserver MessageObserver

	// ExposeDebug adds the debug message of a StatusError to the SAML response that reports it, as a Debug
	// element in the namespace StatusDetailDebugNamespace within the StatusDetail. It is off by default and is
	// for finding a fault with a service provider that is being set up, not for production: the debug message
	// holds text of the request, and the response is signed by the identity provider and carried by the
	// browser of the user, so whoever can send a request can have text of their choosing signed. The debug
	// message is never added for a requester that is not established, and is always given to the Observer.
	ExposeDebug bool

	// HTTPErrorHandler, if it is not nil, answers a request that failed and can't be answered with a SAML
	// response, because it failed before the endpoint for one was chosen from the metadata of the service
	// provider. It must write the response, for which err.HTTPStatus is the status, and is where an application
	// renders its own error page. The debug message of err is untrusted text and must not be shown as it is.
	// The default writes the HTTP status and its text, and nothing of the error. It is not used on the SOAP
	// binding, where such a request gets a SOAP fault.
	HTTPErrorHandler func(w http.ResponseWriter, r *http.Request, err *StatusError)

	// EncryptionCertificate and EncryptionKey are the key pair that service providers encrypt to, which the
	// metadata publishes in the KeyDescriptor for encryption, with the algorithms that the identity provider
	// accepts. What is encrypted to an identity provider is the EncryptedID of a LogoutRequest, ManageNameIDRequest
	// or NameIDMappingRequest and the NewEncryptedID of a ManageNameIDRequest. The signing keys are published for
	// signing only, whatever these are.
	//
	// The key is an RSA key of at least 2048 bits, whose key is transported to it with RSA-OAEP, or an elliptic
	// curve key on P-256, P-384 or P-521, with which a key is agreed by ECDH-ES (XML Encryption 1.1 §5.6.4).
	//
	// An RSA key may be an *rsa.PrivateKey or any other crypto.Decrypter, such as a key in a hardware security
	// module, which is given *rsa.OAEPOptions with the digest and the hash of the MGF1 mask generation function
	// that the sender chose, and no label. The two hashes differ for RSA-OAEP-MGF1P with a digest other than
	// SHA-1. If the key can't decrypt with every combination, set KeyTransportMethods and
	// KeyTransportDigestMethods to those it can, so that the metadata lists no other.
	//
	// An elliptic curve key may be an *ecdsa.PrivateKey, an *ecdh.PrivateKey, or any other xmlenc.KeyAgreer, such
	// as a key in a hardware security module, which is given the ephemeral public key of the sender. The metadata
	// lists ECDH-ES and the KeyWrapMethods for it, and the identity provider accepts ConcatKDF with SHA-256,
	// SHA-384 or SHA-512, and no other key derivation.
	//
	// The key must not be a signing key, which is that of one of SigningKeys, and a signing key is never used in its place. If they are nil, the metadata lists no encryption key, and a service
	// provider must identify the principal in plaintext. See CheckEncryptionKeys for what is required of them, and
	// DecryptionKeys for how to change them.
	EncryptionCertificate *x509.Certificate
	EncryptionKey         crypto.PrivateKey

	// DecryptionKeys are further key pairs which the identity provider decrypts with, and which the metadata never
	// publishes. They allow the encryption key to be changed without downtime, also when several instances serve
	// one entity:
	//
	//  1. Add the next key pair here, on every instance. Nothing is encrypted to it yet.
	//  2. Make it EncryptionCertificate and EncryptionKey, and move the previous pair here. What a service provider
	//     encrypts to either key is decrypted, whichever metadata it holds.
	//  3. Remove the previous pair once no service provider can still hold the metadata that published it, which
	//     is ValidDuration after the switch for those that refresh it, and no message encrypted to it can still
	//     arrive. A compromised key MUST be removed at once instead.
	//
	// The next certificate is not published ahead of the switch, as a SigningKey that is PublishOnly is, because
	// a service provider may encrypt to any encryption key that it finds in the metadata (Metadata
	// Interoperability Profile §2.6.1), so a key must be decrypted with before it is published, not after.
	//
	// A signing key may be listed here, unlike as EncryptionCertificate, as metadata of an identity provider that
	// used one key for both may still be held by a service provider, for as long as in step 3.
	//
	// Only the keys of the type that an EncryptedKey is for are tried: elliptic curve keys for one with an
	// AgreementMethod, and RSA keys otherwise. Of those, the key is chosen by its KeyInfo, or the RecipientKeyInfo of
	// its AgreementMethod, when that identifies the certificate of one or more of these keys or of the encryption
	// key: by the certificate, its subject key identifier, its digest, its
	// subject, or its RSA key, or by a KeyName that is its subject or the common name of its subject. Otherwise
	// each key is tried. Every key that is chosen is used, also after one has decrypted, so that the time taken
	// doesn't depend on which key a message was encrypted to or on whether it was encrypted to any of them. There
	// can be four of them at most. One whose certificate is EncryptionCertificate or repeats is left out.
	DecryptionKeys []DecryptionKey

	// MaxClockSkew is how far the clock of another party may be behind or ahead of the clock of this identity
	// provider. It is allowed for, in either direction, wherever a time that another party stated is checked: an
	// IssueInstant, a NotOnOrAfter, the validUntil of metadata, and the validity of an encryption certificate
	// (SAML2Int SDP-G01). Zero means three minutes, and a negative value means none, so that every time is
	// checked exactly.
	//
	// SAML2Int SDP-G01 requires a deployment to allow between three and five minutes. The value is not held to that
	// range, as a deployment whose parties share a clock may want less, and one whose peers keep time badly may need
	// more. Outside the range the deployment is outside the profile.
	//
	// A MetadataVerifier and a ServiceProviderMetadataResolver that the identity provider is given metadata by have a
	// MaxClockSkew of their own.
	MaxClockSkew time.Duration

	// MaxIssueDelay is the longest time between the IssueInstant of a message and the time at which it is
	// received, so that an old one is not accepted. MaxClockSkew is allowed on top of it, at both ends: a message is
	// accepted from MaxClockSkew before its IssueInstant until MaxIssueDelay and MaxClockSkew after it. Defaults to
	// DefaultMaxIssueDelay, and must not be negative, as every message would be refused.
	//
	// An AuthnRequest has a limit of its own, MaxAuthnRequestAge, and an assertion AssertionLifetime, which both default
	// to it.
	MaxIssueDelay time.Duration

	// Clock gives the time of what the identity provider issues, and the time at which what it receives must
	// be valid, including the certificates that signatures are verified with. If it is nil, it is that of the system.
	// A ReplayStore or an ArtifactStore with a clock of its own must agree with it, as a MemoryReplayStore does when its Clock
	// is this one: see ReplayStore.
	//
	// A MetadataVerifier and a ServiceProviderMetadataResolver that the identity provider is given metadata by have a
	// Clock of their own.
	Clock Clock

	// MaxAuthnRequestAge is the oldest AuthnRequest that will be accepted, which must allow for a
	// SessionProvider that re-presents the request after a login form. Defaults to MaxIssueDelay. MaxClockSkew
	// is allowed on top of it, as for every other message: a request is accepted from MaxClockSkew before its
	// IssueInstant until MaxAuthnRequestAge and MaxClockSkew after it (SAML2Int SDP-G01). The ID of a request
	// that was answered stays in the ReplayStore until then, and MaxClockSkew longer.
	//
	// It is independent of AssertionLifetime: MaxAuthnRequestAge bounds the time from the issue of the request to
	// the response, and AssertionLifetime the time from the response to its delivery at the service provider. An
	// assertion always takes its validity from the clock of the identity provider when it is made, so an old
	// request does not shorten it.
	MaxAuthnRequestAge time.Duration

	// AssertionLifetime is how long after it is made that an assertion states it is valid, in both the
	// NotOnOrAfter of its Conditions and the NotOnOrAfter of its bearer SubjectConfirmationData. Defaults to
	// MaxIssueDelay, and must not be negative. NotBefore is MaxClockSkew before the assertion is made, to allow for
	// a service provider whose clock is behind. The window from NotBefore to NotOnOrAfter must be at least a
	// millisecond, the precision these times are written to, or no assertion is issued, as NotBefore could otherwise
	// be written equal to NotOnOrAfter; that can only happen when MaxClockSkew is negative.
	//
	// SAMLProf §4.1.4.2 requires the bearer SubjectConfirmationData to contain "a NotOnOrAfter attribute that limits
	// the window during which the assertion can be delivered", and SAMLSecurity §6.4.1 recommends that the
	// NotBefore and NotOnOrAfter of SSO assertions "SHOULD have the shortest possible validity period consistent
	// with successful communication of the assertion from Identity Provider to Service Provider site", which "is
	// typically on the order of a few minutes". Both are set from this one value because a Web SSO assertion is
	// only used when it is delivered, and SAMLProf §4.1.4.3 requires the service provider to check both. A service
	// provider may also refuse an assertion whose IssueInstant is older than its own limit, as this package's
	// ServiceProvider does with MaxIssueDelay, so a longer lifetime may not be honoured.
	//
	// It is only used by DefaultAssertionMaker, for the assertions of single sign-on. An assertion that answers an
	// AttributeQuery or AuthnQuery is not delivered by the browser, and is valid for MaxIssueDelay.
	AssertionLifetime time.Duration

	MetadataURL     url.URL
	SSOURL          url.URL
	LoginURL        url.URL
	LogoutURL       url.URL
	SessionProvider SessionProvider
	AssertionMaker  AssertionMaker
	ValidDuration   *time.Duration

	// LogoutResultHandler completes the HTTP request at the end of a logout which StartLogout began. If it is nil, the
	// browser is redirected to the return URL.
	LogoutResultHandler LogoutResultHandler

	// ParallelLogoutHandler, when it is set, makes every logout that is propagated on the front channel parallel:
	// every participant is sent its LogoutRequest at once from a page that the handler writes, rather than one after
	// the other through the browser, which is the default. See ParallelLogoutHandler for when that works.
	ParallelLogoutHandler ParallelLogoutHandler

	// ParallelLogoutPolicy, if it is set with a ParallelLogoutHandler, chooses the participants of a parallel logout
	// that are sent their LogoutRequest from the page of the handler. Every other participant reached on the front
	// channel is visited in turn through the browser once the page has finished, as without a ParallelLogoutHandler.
	// If it is nil every such participant is sent its request from the page.
	ParallelLogoutPolicy ParallelLogoutPolicy

	// ResponseFormTemplate renders the form of a message that is posted to a service provider in SAMLResponse, with an
	// IdpAuthnRequestForm. It must post SAMLResponse and RelayState, and on the HTTP-POST-SimpleSign binding SigAlg and
	// Signature, as IdpAuthnRequestForm describes. Defaults to a form which does.
	ResponseFormTemplate *template.Template

	// ResponseFormWriter, if it is not nil, writes the page that posts the Response to an AuthnRequest, or one of
	// ServeIDPInitiated, in place of ResponseFormTemplate. It is for an application that renders the form in a page of its
	// own, or sets headers such as a Content-Security-Policy. The form must post what ResponseFormTemplate must, and
	// nothing in the Response may change. It is also called for a Response that reports an error, which has no assertion.
	//
	// WriteResponse calls it from PublishResponse, so it isn't called with an assertion once a logout of the session has
	// begun, and with the headers already set that stop the page from being cached (SAMLBind §3.5.5.1). It isn't called on the
	// HTTP-Artifact binding, for the SOAP envelope of the Enhanced Client or Proxy profile, or for a logout message or a
	// ManageNameIDResponse, which MessageFormWriter writes.
	//
	// An error must wrap ErrResponseNotBuilt if nothing was written, and the request is then answered with an error
	// instead. After any other error nothing more is written.
	ResponseFormWriter func(w http.ResponseWriter, req *IdpAuthnRequest, form IdpAuthnRequestForm) error

	// MessageFormWriter, if it is not nil, writes the page that posts every other message that the identity provider
	// sends through the browser on the HTTP-POST or HTTP-POST-SimpleSign binding, in place of ResponseFormTemplate and
	// LogoutRequestFormTemplate: a LogoutRequest that propagates a logout, the LogoutResponse to a LogoutRequest, and
	// the ManageNameIDResponse to a ManageNameIDRequest. r is the request of the browser that the page answers. It is
	// for an application that renders the form in a page of its own, or sets headers such as a Content-Security-Policy
	// with a nonce for each request. The page must post the form as MessageForm describes, and nothing in it may change.
	//
	// It is called with the headers already set that stop the page from being cached (SAMLBind §3.5.5.1), and for a
	// LogoutRequest once the LogoutState that it belongs to has been saved.
	//
	// An error must wrap ErrResponseNotBuilt if nothing was written. A response is then answered with an HTTP error
	// instead, and a LogoutRequest fails its participant and every other pending one, so that the logout is finished
	// at once, as when the request can't be signed. After any other error nothing more is written.
	MessageFormWriter func(w http.ResponseWriter, r *http.Request, form MessageForm) error

	// LogoutRequestFormTemplate renders the HTTP-POST form of a LogoutRequest, with an IdpLogoutRequestForm.
	// It must post SAMLRequest and RelayState, and on the HTTP-POST-SimpleSign binding SigAlg and Signature. Defaults to
	// a form which does.
	LogoutRequestFormTemplate *template.Template

	// SOAPLogoutURL is the single logout service on the SOAP binding, which ServeSOAPLogout handles. When it is set
	// and there is a LogoutSessionProvider, the metadata lists it. It may share its path
	// with LogoutURL, as Handler tells the two apart by the Content-Type, and with the other services on the
	// SOAP binding, which Handler tells apart by the message in the envelope.
	SOAPLogoutURL url.URL

	// ECPURL is the single sign-on service on the SOAP binding, which ServeECP handles for the Enhanced Client or
	// Proxy profile. When it is set and the SessionProvider implements ECPSessionProvider, the metadata lists it.
	// It may share its path with SSOURL, as Handler tells the two apart by the Content-Type, and with the other
	// services on the SOAP binding, which Handler tells apart by the message in the envelope.
	ECPURL url.URL

	// ManageNameIDURL is the name identifier management service on the HTTP-Redirect and HTTP-POST bindings,
	// which ServeManageNameID handles. When it is set and the NameIDProvider implements
	// NameIDManagementProvider, the metadata lists it.
	ManageNameIDURL url.URL

	// SOAPManageNameIDURL is the name identifier management service on the SOAP binding, which
	// ServeSOAPManageNameID handles. When it is set and the NameIDProvider implements
	// NameIDManagementProvider, the metadata lists it. It may share its path with ManageNameIDURL, as Handler
	// tells the two apart by the Content-Type, and with the other services on the SOAP binding, which Handler
	// tells apart by the message in the envelope.
	SOAPManageNameIDURL url.URL

	// NameIDMappingURL is the name identifier mapping service, on the SOAP binding, which ServeNameIDMapping
	// handles. When it is set, the NameIDProvider implements NameIDMappingProvider and there is a
	// NameIDMappingPolicy, the metadata lists it. It may share its path with the other services on the SOAP
	// binding, which Handler tells apart by the message in the envelope.
	NameIDMappingURL url.URL

	// NameIDMappingPolicy decides which requester may obtain the identifiers that a principal has at which
	// service provider, with a NameIDMappingRequest. Without one every such request is refused.
	NameIDMappingPolicy NameIDMappingPolicy

	// HTTPClient sends back-channel messages, such as a LogoutRequest over SOAP. Defaults to a client with a
	// 10 second timeout. A client that is set is copied, and the copy never follows a redirect, whatever its
	// CheckRedirect, and has the 10 second timeout if its Timeout is 0; its Transport is kept.
	HTTPClient *http.Client

	// EntityID is the entity identifier of the identity provider, which is the entityID of its metadata, the Issuer
	// of every assertion, response, logout request and logout response, and the NameQualifier of every NameID that
	// it asserts. SAML2Int SDP-G04 requires it to be an absolute URI of no more than 256 characters, and a message
	// is refused if it is not. Defaults to MetadataURL, which remains the URL at which the metadata is served
	// whatever the entity ID is.
	//
	// A MetadataConfigProvider may give another for each context. A logout then reaches a service provider in the
	// context that LogoutContext derives for it, as the identity provider has the entity ID there that the service
	// provider was asserted to by.
	EntityID string

	// MetadataInfo is what the metadata says about the identity provider for a federation and for users: its
	// UIInfo, organization, contacts, errorURL, scopes and entity attributes. Nothing of it is published by
	// default. See MetadataInfo for what SAML2Int requires. If it is not valid, SignedMetadata returns an error
	// and ServeMetadata responds with StatusInternalServerError; MetadataInfo.Validate checks it when the
	// application starts.
	MetadataInfo MetadataInfo

	// MetadataHook, if it is set, is called by Metadata with the metadata once it is complete, and may change
	// anything in it, for what has no setting: the RegistrationInfo of a federation, an extension in
	// Extensions.Other, or an endpoint that the application serves itself. SignedMetadata signs the result. The
	// hook is not checked, so it can publish metadata that the identity provider doesn't honour, and it must not
	// remove the keys or endpoints that are in use. It is called for every call of Metadata, and must be safe to
	// call from more than one goroutine.
	MetadataHook func(metadata *EntityDescriptor)

	// WantAuthnRequestsSigned requires every AuthnRequest to be signed, and is declared in the
	// metadata. A request is also required to be signed if the metadata of its service provider
	// sets AuthnRequestsSigned, and any signature that is present is always verified.
	WantAuthnRequestsSigned bool

	// NameIDPolicyEnforcer decides whether an assertion satisfies the NameIDPolicy of its request.
	// Defaults to DefaultNameIDPolicyEnforcer.
	NameIDPolicyEnforcer NameIDPolicyEnforcer

	// NameIDProvider issues the NameID of each assertion that DefaultAssertionMaker makes, and its
	// formats are advertised in the metadata. Defaults to DefaultNameIDProvider, which issues no
	// persistent identifiers: PersistentNameIDProvider and ManagedPersistentNameIDProvider do. One that
	// is a PairwiseIDProvider also supplies the pairwise-id attribute.
	NameIDProvider NameIDProvider

	// AttributeServiceURL is the attribute service on the SOAP binding, which ServeAttributeQuery handles.
	// When it is set and there is a QuerySessionProvider, the metadata has an
	// AttributeAuthorityDescriptor that lists it. Like AuthnQueryServiceURL and AssertionIDRequestServiceURL,
	// it may share its path with the other services on the SOAP binding, which Handler tells apart by the
	// message in the envelope.
	AttributeServiceURL url.URL

	// AuthnQueryServiceURL is the authentication query service on the SOAP binding, which ServeAuthnQuery
	// handles. When it is set and there is a QuerySessionProvider, the metadata has
	// an AuthnAuthorityDescriptor that lists it.
	AuthnQueryServiceURL url.URL

	// AssertionIDRequestServiceURL is the assertion ID request service on the SOAP binding, which
	// ServeAssertionIDRequest handles. When it and AssertionStore are set, the metadata lists it.
	AssertionIDRequestServiceURL url.URL

	// AssertionURIURL is the endpoint of the SAML URI binding (SAMLBind §3.7), which ServeAssertionURI
	// handles: a GET with a single ID parameter returns the assertion with that ID from the AssertionStore. It
	// must have no query string of its own (SAMLBind §3.7.5.1), and may share a path with
	// AssertionIDRequestServiceURL. When it, AssertionStore and URIRequesterAuthenticator are set, the
	// metadata lists it and Handler serves it.
	AssertionURIURL url.URL

	// URIRequesterAuthenticator names the service provider that sent a request to AssertionURIURL, as the URI
	// binding carries no signed message. Without it the URI binding is not served.
	URIRequesterAuthenticator URIRequesterAuthenticator

	// AuthnContextEnforcer decides whether the authentication of a session satisfies a
	// RequestedAuthnContext. Defaults to a DefaultAuthnContextEnforcer with no Strength, which only
	// accepts a class or declaration reference that the request lists, and never satisfies the better
	// comparison.
	AuthnContextEnforcer AuthnContextEnforcer

	// SubjectEnforcer decides whether an assertion matches the Subject of its request. Defaults to
	// DefaultSubjectEnforcer.
	SubjectEnforcer SubjectEnforcer

	// IncludeSessionNotOnOrAfter makes DefaultAssertionMaker state Session.ExpireTime as the SessionNotOnOrAfter of
	// the AuthnStatement, unless it is zero. SAMLCore §2.7.2 defines it as "a time instant at which the session
	// between the principal identified by the subject and the SAML authority issuing this statement MUST be
	// considered ended", and SAMLProf §4.1.4.3 requires that a service provider's security context "SHOULD be
	// discarded once this time is reached", so a service provider that honours it ends its own session when this
	// one ends. It is off by default because that is not what every deployment wants. When it is on, a session
	// that has already expired is refused rather than asserted, because the service provider would discard it at
	// once.
	IncludeSessionNotOnOrAfter bool

	// IssuancePolicy decides, for each service provider, which of the Response and the Assertion are signed, with
	// which signature and digest algorithms every message for it is signed, how long its assertions are valid,
	// whether they state SessionNotOnOrAfter, and which further audiences they name. Defaults to a
	// DefaultIssuancePolicy with no options set, which signs both with SignatureMethod and issues every assertion
	// with AssertionLifetime and IncludeSessionNotOnOrAfter. Whatever it decides, an assertion is signed for a
	// service provider whose metadata sets WantAssertionsSigned.
	//
	// For a service provider whose metadata lists the signature or digest algorithms it supports, as
	// alg:SigningMethod or alg:DigestMethod, the first of each that the identity provider can sign with is used in
	// place of SignatureMethod, unless the policy names another. See IssuanceRequest.Defaults.
	//
	// It also decides the content encryption and key transport algorithms that everything encrypted for a service
	// provider is encrypted with, in place of those negotiated from the EncryptionMethods of its key and within
	// ContentEncryptionMethods, KeyTransportMethods and KeyTransportDigestMethods, and whether an assertion is
	// encrypted as a whole: it can be refused to a service provider that has no encryption key, or sent unencrypted
	// to one that has. See Issuance.ContentEncryptionMethod and Issuance.AssertionEncryption.
	IssuancePolicy IssuancePolicy

	// EncryptionKeyEnforcer decides whether the encryption key of a service provider may be used, whether its
	// metadata gives the key as a certificate or as a ds:KeyValue (MetaIOP §2.6.1). Defaults to a
	// DefaultEncryptionKeyEnforcer with no options set, which refuses an RSA key shorter than 2048 bits, and a
	// certificate that is expired or not yet valid or has a KeyUsage extension without keyEncipherment.
	EncryptionKeyEnforcer EncryptionKeyEnforcer

	// AttributeReleasePolicy decides which attributes DefaultAssertionMaker and ServeAttributeQuery
	// state to each service provider. Defaults to DefaultAttributeReleasePolicy{}, which only releases
	// the attributes that the AttributeConsumingService of the request lists, and none if there is no
	// such service. It is not used by any other AssertionMaker.
	AttributeReleasePolicy AttributeReleasePolicy

	// ElementEncryptionPolicy decides which service providers are sent an EncryptedID that they didn't request,
	// and which attributes are sent as an EncryptedAttribute. Defaults to a DefaultElementEncryptionPolicy with
	// no options set, which encrypts neither. A request for the encrypted NameID format is always honoured.
	ElementEncryptionPolicy ElementEncryptionPolicy

	// AllowInsecureServiceProviderEndpoints allows responses to be sent to an endpoint of a service
	// provider whose URL is plain http, on a host which is not loopback. That is an
	// AssertionConsumerService, or the SingleLogoutService that a LogoutResponse is sent to. By
	// default such an endpoint is never selected, and a request which asks for one is refused.
	//
	// Enabling this is a risk. The assertions in a response are bearer tokens, so anyone who can
	// read one in transit can use it to log in as the user until it expires. SAMLSec §6.4.1 requires
	// confidentiality whenever a response passes between a site and the browser, SAMLProf §4.1.3.5
	// recommends TLS for the delivery of a Response to the service provider, and §4.4.3.4 does so
	// for a LogoutResponse. It is only meant for testing, or for a network where something other
	// than TLS provides that confidentiality.
	//
	// Loopback hosts, which are localhost, names ending in .localhost, 127.0.0.0/8 and ::1, are
	// always allowed over http, as the traffic never leaves the machine of the user and browsers
	// treat them as secure contexts. URLs which are not absolute http or https URLs with a host are
	// always refused. To decide for each service provider, leave this unset and have the
	// ServiceProviderProvider rewrite or remove the endpoints of the metadata it returns.
	AllowInsecureServiceProviderEndpoints bool

	// AllowLongRelayState allows ServeIDPInitiated to send a RelayState that is longer than MaxRelayStateLength, which
	// SAMLBind §3.5.3 and §3.6.3.1 forbid. The RelayState of a request is returned whatever its length, as §3.1.1 requires.
	AllowLongRelayState bool

	// ContentEncryptionMethods lists the identifiers of the block ciphers the identity provider may encrypt an
	// assertion, a NameID or an attribute with, and those it accepts an EncryptedID to be encrypted with. When the service provider lists content encryption algorithms for its key, the first of them
	// in its order of preference that is also listed here is used, and when it lists none the first one listed
	// here is used (Metadata Profile for Algorithm Support §2.5). The supported ciphers are AES-128-GCM,
	// AES-192-GCM, AES-256-GCM, AES-128-CBC, AES-192-CBC and AES-256-CBC, and empty means all of them in that
	// order, so that a service provider which lists none receives AES-128-GCM, one of the two block ciphers
	// that SAML2Int SDP-ALG01 requires to be used. A service provider that can only decrypt CBC must list it in
	// the EncryptionMethods of its key, or be given it by the ContentEncryptionMethod of the IssuancePolicy, which
	// is used whatever the service provider lists but must be listed here. The metadata
	// lists them for the encryption key of the identity provider with GCM first, as CBC doesn't protect the
	// integrity of what it encrypts (errata E93). KeyTransportMethods and KeyTransportDigestMethods restrict
	// what is accepted in the same way.
	ContentEncryptionMethods []string

	// KeyTransportMethods lists the identifiers of the key transport algorithms the identity provider may encrypt
	// the key of an assertion with, and is chosen from like ContentEncryptionMethods. The supported algorithms
	// are RSA-OAEP-MGF1P (XML Encryption §5.4.2) and the RSA-OAEP of XML Encryption 1.1 (§5.5.2), and empty
	// means both in that order, so that a service provider which lists none receives RSA-OAEP-MGF1P, the key
	// transport algorithm that SAML2Int SDP-ALG01 requires.
	//
	// ML-KEM, which only encrypts to a service provider that registered such a key, is allowed when this is empty.
	// A list allows it only with xmlenc.MLKEM768Algorithm or xmlenc.MLKEM1024Algorithm, beside at least one of
	// the RSA algorithms, and ContentEncryptionMethods must allow AES-256-GCM.
	KeyTransportMethods []string

	// KeyTransportDigestMethods lists the identifiers of the digests the identity provider may use for RSA-OAEP,
	// and for the MGF1 mask generation function of XML Encryption 1.1 RSA-OAEP. The first one is used when the
	// service provider lists no key transport algorithm. A key transport algorithm it lists without a digest or
	// mask generation function means the default of that algorithm, SHA-1 or MGF1 with SHA-1, and can't be used
	// unless SHA-1 is allowed. The supported digests are SHA-1, SHA-256, SHA-384 and SHA-512, and empty means all of them in
	// that order, so that a service provider which lists no key transport algorithm receives SHA-1, the key
	// transport digest that SAML2Int SDP-ALG01 requires. The legacy identifiers of SHA-256 and SHA-512 are
	// accepted, and the standard ones are written. SHA-384 has two standard identifiers, and either one allows both:
	// "http://www.w3.org/2001/04/xmldsig-more#sha384" (RFC 9231 §2.1.3), which is written, and
	// "http://www.w3.org/2001/04/xmlenc#sha384" (XML Encryption 1.1 §5.8.3), which is written to a service provider
	// that lists it.
	KeyTransportDigestMethods []string

	// KeyWrapMethods lists the identifiers of the symmetric key wrap algorithms (XML Encryption §5.6) that the
	// identity provider may wrap the key of an assertion with when it agrees that key with the elliptic curve key
	// of a service provider by ECDH-ES (XML Encryption 1.1 §5.6.4), and is chosen from like
	// ContentEncryptionMethods. The supported algorithms are AES Key Wrap with a 256-bit, a 192-bit or a 128-bit
	// key, and empty means all of them in that order. The agreed key is derived with ConcatKDF and SHA-256, which
	// XML Encryption 1.1 §5.4.1 requires every implementation to support. It has no effect on an RSA key.
	KeyWrapMethods []string

	// SignatureMethods lists the identifiers of the signature algorithms that the identity provider accepts on what
	// it receives: the SigAlg of a message signed on the HTTP-Redirect binding, and the SignatureMethod of the XML
	// signature of an AuthnRequest, a LogoutRequest, a LogoutResponse, a ManageNameIDRequest or its response, and
	// every message on the SOAP binding. A message signed with an algorithm that isn't listed is refused as one
	// whose signature is invalid. The supported algorithms are RSA and ECDSA, each with SHA-1, SHA-256, SHA-384 or
	// SHA-512, and empty means all of them but those with SHA-1, which is no longer collision resistant (RFC 6194)
	// and which the SAML V2.0 Metadata Profile for Algorithm Support and SAML2Int no longer allow. To accept SHA-1
	// from a service provider that can't sign with anything else, list every algorithm to accept, with
	// "http://www.w3.org/2000/09/xmldsig#rsa-sha1" or "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1" among
	// them, and list the SHA-1 digest in DigestMethods. An identifier that isn't supported is an error, which
	// refuses every signed message. It has no effect on SignatureMethod, which is what the identity provider signs
	// with, or on a MetadataVerifier, which has lists of its own.
	//
	// Empty also means ML-DSA from a service provider whose metadata has an ML-DSA signing key, with the parameter set of
	// that key. A list that isn't empty must name "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44", "#ml-dsa-65" or
	// "#ml-dsa-87" of the same namespace for that. These identifiers are those of an Internet-Draft and may change.
	//
	// The metadata lists them, or the default, as alg:SigningMethod in the Extensions of the EntityDescriptor, in
	// this order, which a service provider reads as the order of preference (Metadata Profile for Algorithm
	// Support §2.4). So list SHA-1 last if it must be accepted.
	SignatureMethods []string

	// DigestMethods lists the identifiers of the digest algorithms that the identity provider accepts in the XML
	// signature of what it receives, and is used like SignatureMethods. Every Reference of a signature must name
	// one of them. The supported digests are SHA-1, SHA-256, SHA-384 and SHA-512, and empty means all of them but
	// SHA-1, which is "http://www.w3.org/2000/09/xmldsig#sha1". It doesn't apply to a signature on the
	// HTTP-Redirect binding, which has no digest of its own, or to KeyTransportDigestMethods, which is for
	// encryption. The metadata lists them as alg:DigestMethod, as it does the SignatureMethods.
	DigestMethods []string

	// RequireExclusiveCanonicalization, when it is set, refuses an XML signature on what the identity provider
	// receives (an AuthnRequest, LogoutRequest, LogoutResponse, ArtifactResolve, AttributeQuery, AuthnQuery,
	// NameID management or mapping request, and any other message it verifies the enveloped signature of) unless
	// it uses exclusive canonicalization, with or without comments: as the CanonicalizationMethod of its SignedInfo,
	// and as the canonicalization transform of its Reference, which it must then have (SAMLCore §5.4.3 and
	// §5.4.4, which have exclusive canonicalization only as a SHOULD). It also refuses content in the Transforms
	// that the SAML profile has no use for. Unset, the inclusive canonicalizations of XML C14N 1.0 and 1.1 are also
	// accepted. What SAMLCore §5.4 requires, a single Reference to the ID of the signed element and no transforms
	// but the enveloped signature transform and canonicalization, is required whether it is set or not. It doesn't
	// apply to a signature on the HTTP-Redirect binding, which isn't an XML signature, or to a MetadataVerifier,
	// which has a field of its own.
	RequireExclusiveCanonicalization bool

	// IgnoreSigningCertificateValidityPeriod, when it is set, verifies a signature of a service provider with the
	// key of a certificate in its metadata even if that certificate is expired or not yet valid. It applies to
	// every signature the identity provider verifies: an XML signature, and one of the HTTP-Redirect and
	// HTTP-POST-SimpleSign bindings.
	//
	// Unset, such a certificate verifies nothing. That is a local policy, which SAMLMeta §2.4.1.1 (errata E69)
	// leaves to the discretion of the relying party. The Metadata Interoperability Profile has a consumer of
	// metadata not do so: a certificate is only a container for a key and may be expired (MetaIOP §2.5.1), and the
	// consumer MUST NOT make use of anything else in it (MetaIOP §2.6.1). A key is then withdrawn by removing it
	// from the metadata, so when this is set the metadata should be refreshed, or have a validUntil.
	//
	// The signature must still be made with a key of the metadata. The certificates that are encrypted to have
	// their own setting, DefaultEncryptionKeyEnforcer.IgnoreValidityPeriod.
	IgnoreSigningCertificateValidityPeriod bool

	// AcceptDERSignatures, when it is set, accepts an ECDSA signature of a service provider that is encoded in DER, as
	// well as one that is r||s. It applies to every signature the identity provider verifies: an XML signature, and
	// one of the HTTP-Redirect and HTTP-POST-SimpleSign bindings.
	//
	// XML Signature 1.1 §6.4.3 requires r||s, so unset, a signature in DER is refused. Some implementations write DER
	// all the same, among them those that sign with goxmldsig, and OpenSAML on the HTTP-Redirect and
	// HTTP-POST-SimpleSign bindings. The encoding doesn't change which keys and algorithms are accepted. What the
	// identity provider signs is always r||s.
	//
	// It is for every service provider. An IdentityProviderConfigurator of the application can accept DER from some only,
	// as GetAcceptDERSignatures is asked with a context that ServiceProviderFromContext returns the service provider of.
	AcceptDERSignatures bool

	// SigningKeyEnforcer decides whether a signature may be verified with a signing key of a service provider, whether
	// its metadata gives the key as a certificate or as a ds:KeyValue. Defaults to a DefaultSigningKeyEnforcer with no
	// options set, which refuses an RSA key shorter than 2048 bits and an elliptic curve key on a curve of fewer than 256
	// bits. It doesn't apply to SigningKeys, or to a MetadataVerifier or a TLSClientCertificateAuthenticator, the last of
	// which has a field of its own.
	SigningKeyEnforcer SigningKeyEnforcer

	// SOAPRequesterAuthenticator authenticates the service provider that sent a request on the SOAP binding which
	// is not signed: an ArtifactResolve, a LogoutRequest, a ManageNameIDRequest, a NameIDMappingRequest, an
	// AttributeQuery, an AuthnQuery or an AssertionIDRequest. The profiles let the requester authenticate itself by
	// the binding in place of a signature (SAMLBind §3.1.2.2), such as by the client certificate of mutual TLS,
	// which TLSClientCertificateAuthenticator matches to the metadata. A request that is signed is verified by its
	// signature, and this is not asked about it. Nil, the default, refuses every unsigned request on the binding as
	// one that must be signed.
	SOAPRequesterAuthenticator SOAPRequesterAuthenticator

	// LogoutNameIDValueOnly makes IdpLogoutRequest.MatchesSession compare only the NameID value and the session
	// indexes of a LogoutRequest, as earlier versions did, for service providers that don't echo the Format and
	// qualifiers of the NameID they were given. The value is compared with Session.NameID when
	// Session.NameIDFormat is set, and with the NameID recorded in a SessionParticipant of the requesting service
	// provider. It is off by default, which compares the whole identifier (SAMLCore §3.7.3.2).
	LogoutNameIDValueOnly bool

	// LogoutStateLifetime is how long the state of a logout that is spread over several requests remains valid. It
	// defaults to 5 minutes.
	LogoutStateLifetime time.Duration

	// UnsignedLogoutPolicy decides which service providers may send a LogoutRequest that is not signed. Nil, the
	// default, accepts none. One that is accepted ends no more than the session of the browser that sent it, as
	// UnsignedLogoutPolicy describes, and needs a LogoutSessionProvider that is a BrowserLogoutSessionProvider.
	UnsignedLogoutPolicy UnsignedLogoutPolicy

	// LogoutContext derives the context of the messages of a logout that the identity provider exchanges with the
	// service provider with serviceProviderEntityID, from ctx, the context of the request that the logout goes on
	// in. identityProviderEntityID is the entity ID that the service provider knows the identity provider by: that
	// of the LogoutParticipant, which the SessionParticipant recorded when the assertion was issued, or of the
	// LogoutOrigin. It is empty for a participant that was recorded without one.
	//
	// The context it returns is the one that the LogoutRequest to a participant is made, signed and sent in, on the
	// front channel, the back channel and in a parallel logout, and that its LogoutResponse is validated in. It is
	// also the one that the LogoutResponse to the service provider that started a logout is made in, when the logout
	// is finished in a later request. Each is asked of the configuration with that context, so a setting that
	// depends on the context, such as the EntityID, the LogoutURL or the SigningKeys, is that of the identity the
	// service provider knows. A LogoutRequest must have the requesting entity as its Issuer, and identify the
	// principal as the assertion that it issued did (SAMLProfiles §4.4.4.1, SAMLCore §3.3.4), so it must be made by
	// the identity provider that issued the assertion.
	//
	// Nil, the default, uses ctx for every service provider. A participant whose identityProviderEntityID is not
	// empty and is not the entity ID in the context that it gives is sent no LogoutRequest and is Skipped, and its
	// LogoutResponse is not accepted, as its service provider would refuse a request from another issuer.
	LogoutContext func(ctx context.Context, serviceProviderEntityID, identityProviderEntityID string) context.Context

	// ArtifactResolutionURL is the artifact resolution service on the SOAP binding, which
	// ServeArtifactResolution handles. It is not served if the storage has no ArtifactStore, which an
	// IdentityProviderStore always has. It may share its path with the other services on the SOAP binding, which
	// Handler tells apart by the message in the envelope. Setting it enables the HTTP-Artifact
	// binding for responses: the metadata lists the service, an AssertionConsumerService with the
	// HTTP-Artifact binding may be selected, and a request may name that binding as its ProtocolBinding. The
	// response then waits in the ArtifactStore while the browser takes an artifact to the service provider,
	// which resolves it here. It must be served over TLS, as SAMLProf §4.1.4.4 requires the exchange to be
	// confidential.
	ArtifactResolutionURL url.URL

	// ArtifactLifetime is how long an artifact can be resolved for after it is issued. Defaults to
	// DefaultArtifactLifetime.
	ArtifactLifetime time.Duration

	// ArtifactRedirectEncoding delivers an artifact in the query of a redirect to the assertion consumer
	// service (SAMLBind §3.6.3.2), instead of in a form that the browser posts to it (§3.6.3.3), which is the
	// default. An endpoint with the HTTP-Artifact binding must accept both. The form is the default because
	// it keeps the artifact out of the URL, and so out of the history of the browser, the logs of servers and
	// proxies, and the Referer header: an artifact is a bearer reference to the response until it is resolved.
	ArtifactRedirectEncoding bool

	// ArtifactFormTemplate renders the form, with an IdpAuthnRequestArtifact. Defaults to a form which
	// posts SAMLart and RelayState.
	ArtifactFormTemplate *template.Template
}

// GetSigningKeys implements SigningKeyConfigProvider.
func (c *IdentityProviderConfig) GetSigningKeys(_ context.Context) []SigningKey {
	return c.SigningKeys
}

// GetEncryptionCertificate implements DecryptionKeyConfigProvider.
func (c *IdentityProviderConfig) GetEncryptionCertificate(_ context.Context) *x509.Certificate {
	return c.EncryptionCertificate
}

// GetEncryptionKey implements DecryptionKeyConfigProvider.
func (c *IdentityProviderConfig) GetEncryptionKey(_ context.Context) crypto.PrivateKey {
	return c.EncryptionKey
}

// GetDecryptionKeys implements DecryptionKeyConfigProvider.
func (c *IdentityProviderConfig) GetDecryptionKeys(_ context.Context) []DecryptionKey {
	return c.DecryptionKeys
}

// GetObserver implements ErrorConfigProvider.
func (c *IdentityProviderConfig) GetObserver(_ context.Context) Observer {
	return c.Observer
}

// GetMessageObserver implements ErrorConfigProvider.
func (c *IdentityProviderConfig) GetMessageObserver(_ context.Context) MessageObserver {
	return c.MessageObserver
}

// GetExposeDebug implements ErrorConfigProvider.
func (c *IdentityProviderConfig) GetExposeDebug(_ context.Context) bool {
	return c.ExposeDebug
}

// GetHTTPErrorHandler implements ErrorConfigProvider.
func (c *IdentityProviderConfig) GetHTTPErrorHandler(_ context.Context) func(w http.ResponseWriter, r *http.Request, err *StatusError) {
	return c.HTTPErrorHandler
}

// GetClock implements ClockConfigProvider.
func (c *IdentityProviderConfig) GetClock(_ context.Context) Clock {
	return c.Clock
}

// GetMaxClockSkew implements ClockConfigProvider.
func (c *IdentityProviderConfig) GetMaxClockSkew(_ context.Context) time.Duration {
	return c.MaxClockSkew
}

// GetMaxIssueDelay implements ClockConfigProvider.
func (c *IdentityProviderConfig) GetMaxIssueDelay(_ context.Context) time.Duration {
	return c.MaxIssueDelay
}

// GetMaxAuthnRequestAge implements ClockConfigProvider.
func (c *IdentityProviderConfig) GetMaxAuthnRequestAge(_ context.Context) time.Duration {
	return c.MaxAuthnRequestAge
}

// GetMetadataURL implements EndpointConfigProvider.
func (c *IdentityProviderConfig) GetMetadataURL(_ context.Context) url.URL {
	return c.MetadataURL
}

// GetSSOURL implements EndpointConfigProvider.
func (c *IdentityProviderConfig) GetSSOURL(_ context.Context) url.URL {
	return c.SSOURL
}

// GetLoginURL implements EndpointConfigProvider.
func (c *IdentityProviderConfig) GetLoginURL(_ context.Context) url.URL {
	return c.LoginURL
}

// GetLogoutURL implements EndpointConfigProvider.
func (c *IdentityProviderConfig) GetLogoutURL(_ context.Context) url.URL {
	return c.LogoutURL
}

// GetSOAPLogoutURL implements EndpointConfigProvider.
func (c *IdentityProviderConfig) GetSOAPLogoutURL(_ context.Context) url.URL {
	return c.SOAPLogoutURL
}

// GetECPURL implements EndpointConfigProvider.
func (c *IdentityProviderConfig) GetECPURL(_ context.Context) url.URL {
	return c.ECPURL
}

// GetManageNameIDURL implements EndpointConfigProvider.
func (c *IdentityProviderConfig) GetManageNameIDURL(_ context.Context) url.URL {
	return c.ManageNameIDURL
}

// GetSOAPManageNameIDURL implements EndpointConfigProvider.
func (c *IdentityProviderConfig) GetSOAPManageNameIDURL(_ context.Context) url.URL {
	return c.SOAPManageNameIDURL
}

// GetNameIDMappingURL implements EndpointConfigProvider.
func (c *IdentityProviderConfig) GetNameIDMappingURL(_ context.Context) url.URL {
	return c.NameIDMappingURL
}

// GetAttributeServiceURL implements EndpointConfigProvider.
func (c *IdentityProviderConfig) GetAttributeServiceURL(_ context.Context) url.URL {
	return c.AttributeServiceURL
}

// GetAuthnQueryServiceURL implements EndpointConfigProvider.
func (c *IdentityProviderConfig) GetAuthnQueryServiceURL(_ context.Context) url.URL {
	return c.AuthnQueryServiceURL
}

// GetAssertionIDRequestServiceURL implements EndpointConfigProvider.
func (c *IdentityProviderConfig) GetAssertionIDRequestServiceURL(_ context.Context) url.URL {
	return c.AssertionIDRequestServiceURL
}

// GetAssertionURIURL implements EndpointConfigProvider.
func (c *IdentityProviderConfig) GetAssertionURIURL(_ context.Context) url.URL {
	return c.AssertionURIURL
}

// GetArtifactResolutionURL implements EndpointConfigProvider.
func (c *IdentityProviderConfig) GetArtifactResolutionURL(_ context.Context) url.URL {
	return c.ArtifactResolutionURL
}

// GetEntityID implements MetadataConfigProvider.
func (c *IdentityProviderConfig) GetEntityID(_ context.Context) string {
	return c.EntityID
}

// GetMetadataInfo implements MetadataConfigProvider.
func (c *IdentityProviderConfig) GetMetadataInfo(_ context.Context) MetadataInfo {
	return c.MetadataInfo
}

// GetMetadataHook implements MetadataConfigProvider.
func (c *IdentityProviderConfig) GetMetadataHook(_ context.Context) func(metadata *EntityDescriptor) {
	return c.MetadataHook
}

// GetValidDuration implements MetadataConfigProvider.
func (c *IdentityProviderConfig) GetValidDuration(_ context.Context) *time.Duration {
	return c.ValidDuration
}

// GetWantAuthnRequestsSigned implements MetadataConfigProvider.
func (c *IdentityProviderConfig) GetWantAuthnRequestsSigned(_ context.Context) bool {
	return c.WantAuthnRequestsSigned
}

// GetSessionProvider implements SessionConfigProvider.
func (c *IdentityProviderConfig) GetSessionProvider(_ context.Context) SessionProvider {
	return c.SessionProvider
}

// GetParallelLogoutHandler implements LogoutConfigProvider.
func (c *IdentityProviderConfig) GetParallelLogoutHandler(_ context.Context) ParallelLogoutHandler {
	return c.ParallelLogoutHandler
}

// GetLogoutResultHandler implements LogoutConfigProvider.
func (c *IdentityProviderConfig) GetLogoutResultHandler(_ context.Context) LogoutResultHandler {
	return c.LogoutResultHandler
}

// GetParallelLogoutPolicy implements LogoutConfigProvider.
func (c *IdentityProviderConfig) GetParallelLogoutPolicy(_ context.Context) ParallelLogoutPolicy {
	return c.ParallelLogoutPolicy
}

// GetLogoutNameIDValueOnly implements LogoutConfigProvider.
func (c *IdentityProviderConfig) GetLogoutNameIDValueOnly(_ context.Context) bool {
	return c.LogoutNameIDValueOnly
}

// GetLogoutStateLifetime implements LogoutConfigProvider.
func (c *IdentityProviderConfig) GetLogoutStateLifetime(_ context.Context) time.Duration {
	return c.LogoutStateLifetime
}

// GetLogoutContext implements LogoutConfigProvider.
func (c *IdentityProviderConfig) GetLogoutContext(_ context.Context) func(ctx context.Context, serviceProviderEntityID, identityProviderEntityID string) context.Context {
	return c.LogoutContext
}

// GetUnsignedLogoutPolicy implements LogoutConfigProvider.
func (c *IdentityProviderConfig) GetUnsignedLogoutPolicy(_ context.Context) UnsignedLogoutPolicy {
	return c.UnsignedLogoutPolicy
}

// GetURIRequesterAuthenticator implements QueryConfigProvider.
func (c *IdentityProviderConfig) GetURIRequesterAuthenticator(_ context.Context) URIRequesterAuthenticator {
	return c.URIRequesterAuthenticator
}

// GetAssertionMaker implements AssertionConfigProvider.
func (c *IdentityProviderConfig) GetAssertionMaker(_ context.Context) AssertionMaker {
	return c.AssertionMaker
}

// GetAssertionLifetime implements AssertionConfigProvider.
func (c *IdentityProviderConfig) GetAssertionLifetime(_ context.Context) time.Duration {
	return c.AssertionLifetime
}

// GetIncludeSessionNotOnOrAfter implements AssertionConfigProvider.
func (c *IdentityProviderConfig) GetIncludeSessionNotOnOrAfter(_ context.Context) bool {
	return c.IncludeSessionNotOnOrAfter
}

// GetAuthnContextEnforcer implements AssertionConfigProvider.
func (c *IdentityProviderConfig) GetAuthnContextEnforcer(_ context.Context) AuthnContextEnforcer {
	return c.AuthnContextEnforcer
}

// GetSubjectEnforcer implements AssertionConfigProvider.
func (c *IdentityProviderConfig) GetSubjectEnforcer(_ context.Context) SubjectEnforcer {
	return c.SubjectEnforcer
}

// GetAttributeReleasePolicy implements AssertionConfigProvider.
func (c *IdentityProviderConfig) GetAttributeReleasePolicy(_ context.Context) AttributeReleasePolicy {
	return c.AttributeReleasePolicy
}

// GetIssuancePolicy implements AssertionConfigProvider.
func (c *IdentityProviderConfig) GetIssuancePolicy(_ context.Context) IssuancePolicy {
	return c.IssuancePolicy
}

// GetNameIDProvider implements NameIDConfigProvider.
func (c *IdentityProviderConfig) GetNameIDProvider(_ context.Context) NameIDProvider {
	return c.NameIDProvider
}

// GetNameIDPolicyEnforcer implements NameIDConfigProvider.
func (c *IdentityProviderConfig) GetNameIDPolicyEnforcer(_ context.Context) NameIDPolicyEnforcer {
	return c.NameIDPolicyEnforcer
}

// GetNameIDMappingPolicy implements NameIDConfigProvider.
func (c *IdentityProviderConfig) GetNameIDMappingPolicy(_ context.Context) NameIDMappingPolicy {
	return c.NameIDMappingPolicy
}

// GetEncryptionKeyEnforcer implements EncryptionConfigProvider.
func (c *IdentityProviderConfig) GetEncryptionKeyEnforcer(_ context.Context) EncryptionKeyEnforcer {
	return c.EncryptionKeyEnforcer
}

// GetElementEncryptionPolicy implements EncryptionConfigProvider.
func (c *IdentityProviderConfig) GetElementEncryptionPolicy(_ context.Context) ElementEncryptionPolicy {
	return c.ElementEncryptionPolicy
}

// GetContentEncryptionMethods implements EncryptionConfigProvider.
func (c *IdentityProviderConfig) GetContentEncryptionMethods(_ context.Context) []string {
	return c.ContentEncryptionMethods
}

// GetKeyTransportMethods implements EncryptionConfigProvider.
func (c *IdentityProviderConfig) GetKeyTransportMethods(_ context.Context) []string {
	return c.KeyTransportMethods
}

// GetKeyTransportDigestMethods implements EncryptionConfigProvider.
func (c *IdentityProviderConfig) GetKeyTransportDigestMethods(_ context.Context) []string {
	return c.KeyTransportDigestMethods
}

// GetKeyWrapMethods implements EncryptionConfigProvider.
func (c *IdentityProviderConfig) GetKeyWrapMethods(_ context.Context) []string {
	return c.KeyWrapMethods
}

// GetSignatureMethods implements SignatureVerificationConfigProvider.
func (c *IdentityProviderConfig) GetSignatureMethods(_ context.Context) []string {
	return c.SignatureMethods
}

// GetDigestMethods implements SignatureVerificationConfigProvider.
func (c *IdentityProviderConfig) GetDigestMethods(_ context.Context) []string {
	return c.DigestMethods
}

// GetRequireExclusiveCanonicalization implements SignatureVerificationConfigProvider.
func (c *IdentityProviderConfig) GetRequireExclusiveCanonicalization(_ context.Context) bool {
	return c.RequireExclusiveCanonicalization
}

// GetIgnoreSigningCertificateValidityPeriod implements SignatureVerificationConfigProvider.
func (c *IdentityProviderConfig) GetIgnoreSigningCertificateValidityPeriod(_ context.Context) bool {
	return c.IgnoreSigningCertificateValidityPeriod
}

// GetAcceptDERSignatures implements SignatureVerificationConfigProvider.
func (c *IdentityProviderConfig) GetAcceptDERSignatures(_ context.Context) bool {
	return c.AcceptDERSignatures
}

// GetSigningKeyEnforcer implements SignatureVerificationConfigProvider.
func (c *IdentityProviderConfig) GetSigningKeyEnforcer(_ context.Context) SigningKeyEnforcer {
	return c.SigningKeyEnforcer
}

// GetSOAPRequesterAuthenticator implements SignatureVerificationConfigProvider.
func (c *IdentityProviderConfig) GetSOAPRequesterAuthenticator(_ context.Context) SOAPRequesterAuthenticator {
	return c.SOAPRequesterAuthenticator
}

// GetResponseFormTemplate implements ResponseConfigProvider.
func (c *IdentityProviderConfig) GetResponseFormTemplate(_ context.Context) *template.Template {
	return c.ResponseFormTemplate
}

// GetResponseFormWriter implements ResponseConfigProvider.
func (c *IdentityProviderConfig) GetResponseFormWriter(_ context.Context) func(w http.ResponseWriter, req *IdpAuthnRequest, form IdpAuthnRequestForm) error {
	return c.ResponseFormWriter
}

// GetMessageFormWriter implements ResponseConfigProvider.
func (c *IdentityProviderConfig) GetMessageFormWriter(_ context.Context) func(w http.ResponseWriter, r *http.Request, form MessageForm) error {
	return c.MessageFormWriter
}

// GetLogoutRequestFormTemplate implements ResponseConfigProvider.
func (c *IdentityProviderConfig) GetLogoutRequestFormTemplate(_ context.Context) *template.Template {
	return c.LogoutRequestFormTemplate
}

// GetAllowLongRelayState implements ResponseConfigProvider.
func (c *IdentityProviderConfig) GetAllowLongRelayState(_ context.Context) bool {
	return c.AllowLongRelayState
}

// GetAllowInsecureServiceProviderEndpoints implements ResponseConfigProvider.
func (c *IdentityProviderConfig) GetAllowInsecureServiceProviderEndpoints(_ context.Context) bool {
	return c.AllowInsecureServiceProviderEndpoints
}

// GetArtifactLifetime implements ArtifactConfigProvider.
func (c *IdentityProviderConfig) GetArtifactLifetime(_ context.Context) time.Duration {
	return c.ArtifactLifetime
}

// GetArtifactRedirectEncoding implements ArtifactConfigProvider.
func (c *IdentityProviderConfig) GetArtifactRedirectEncoding(_ context.Context) bool {
	return c.ArtifactRedirectEncoding
}

// GetArtifactFormTemplate implements ArtifactConfigProvider.
func (c *IdentityProviderConfig) GetArtifactFormTemplate(_ context.Context) *template.Template {
	return c.ArtifactFormTemplate
}

// GetHTTPClient implements HTTPClientConfigProvider.
func (c *IdentityProviderConfig) GetHTTPClient(_ context.Context) *http.Client {
	return c.HTTPClient
}

var (
	_ IdentityProviderConfigurator = (*IdentityProviderConfig)(nil)
)
