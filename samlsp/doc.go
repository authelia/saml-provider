// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// Package samlsp implements a SAML 2.0 service provider, a service that delegates the authentication of its users to an
// identity provider.
//
// Package [authelia.com/provider/saml] has the messages, the metadata, the errors and the other types that a service
// provider shares with an identity provider, and the references that the doc comments cite. Package
// [authelia.com/provider/saml/samlsp/middleware] provides middleware for the applications of a service provider, and
// package [authelia.com/provider/saml/samlidp] implements an identity provider.
//
// # Getting Started
//
// Most applications use the Middleware of package [authelia.com/provider/saml/samlsp/middleware], which serves the
// metadata, assertion consumer service and single logout service of the service provider, and requires a session for
// the handlers that it wraps. The example of its New function protects a handler. [Provider] is the service provider
// that the middleware is built on, for an application that handles the messages itself.
//
// Each service provider must have an X.509 key pair. You can generate your own with something like this:
//
//	openssl req -x509 -newkey rsa:2048 -keyout myservice.key -out myservice.cert -days 365 -nodes -subj "/CN=myservice.example.com"
//
// Then register the service provider with the identity provider, by giving it the metadata that the middleware serves
// at /saml/metadata. The flow of a login is then:
//
//  1. The user browses to a page that the middleware protects, such as /hello.
//  2. The middleware redirects the browser to the single sign-on service of the identity provider with an
//     AuthnRequest.
//  3. The identity provider authenticates the user, such as with a username and password.
//  4. The identity provider returns an HTML form that posts the Response to the assertion consumer service of the
//     service provider, /saml/acs, which is submitted automatically if JavaScript is enabled.
//  5. The middleware validates the response, issues a session cookie, and redirects the browser to the original URL.
//  6. This time there is a valid session, and the page is served.
//
// # Configuration
//
// A [Provider] has a Store, a [Storage], for the metadata of the identity provider and what it records, and a Config, a
// [Configurator], for its settings, like an [authelia.com/provider/saml/samlidp.Provider]. It asks both with the
// [context.Context] that each of its methods takes first, or that of the *[http.Request] it is given. [Store] and
// [Config] are the implementations with a field for each store and setting, as the example of [New] shows.
//
// Settings that differ by context: embed a Config or Store and replace the methods that differ, such as
// [Config.GetEntityID]. Each is composed of a small interface for each part, such as [EndpointConfigProvider]. The same
// context must always get the same answer. A storage whose GetIdentityProviderMetadata depends on the context serves an
// identity provider for each, with the settings that the configuration returns for that context.
//
// Settings against the specifications: those that give up something a specification requires or recommends, for an
// identity provider that can't be changed, are the [CompatibilityConfigProvider], and are all off by default.
//
// Default stores: the replay stores that are used when none is set belong to the Store, so every Provider made with one
// store shares them. A storage that returns no [saml.ReplayStore] has every assertion and artifact refused.
//
// # Messages and bindings
//
// What the SP sends through the browser is made in two steps. A Make function makes the message, a [saml.AuthnRequest],
// a [saml.LogoutRequest] or a [saml.LogoutResponse], for an endpoint of the IdP and signs it as that endpoint's binding
// needs: [Provider.MakeAuthenticationRequest], MakeLogoutRequest, MakeSessionLogoutRequest and MakeLogoutResponse take
// the location, and [Provider.MakeAuthenticationRequestForBinding], MakeLogoutRequestForBinding and
// MakeLogoutResponseForBinding find the one that the metadata of the IdP has for a binding, and say why if there is
// none. Then the function of that binding encodes any of them, as a [BrowserMessage]: [Provider.RedirectURL] returns
// the URL of HTTP Redirect, [Provider.PostForm] the form of HTTP POST, and [Provider.PostSimpleSignForm] that of HTTP
// POST "SimpleSign". Each refuses a RelayState of a request that is too long (see RelayState).
//
//	request, err := sp.MakeAuthenticationRequestForBinding(ctx, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
//	if err != nil {
//		return err
//	}
//
//	location, err := sp.RedirectURL(ctx, request, relayState)
//
// # Single Logout
//
// A [saml.LogoutRequest] of the IdP is accepted on the HTTP Redirect, HTTP POST, HTTP POST "SimpleSign" and SOAP
// bindings, and a logout can be started with any of them but SOAP.
//
// Receiving: [Provider.HandleLogoutRequest] validates the request, calls a function of the caller to end the sessions,
// and answers with a signed [saml.LogoutResponse]. The request must be signed on every binding (SAMLCore §3.7.3.1),
// current, not a replay, and have the Destination of SloURL, which only SOAP may omit. The answer is Responder if the
// function fails, as a session may remain. A front channel request that can't be trusted is not answered, and goes to
// the caller as an error.
//
// Middleware: package samlsp/middleware handles logout for an application, see its documentation.
//
// A caller that uses [Provider] alone must track the IDs of the requests it sends, and pass them when validating a
// LogoutResponse.
//
// A LogoutResponse on the front channel must be signed, as nothing else there authenticates the IdP (SAMLProf
// §4.4.4.2). [Config.AllowUnsignedLogoutResponse] accepts one that isn't, for an IdP that can't be made to sign it.
//
// Logout messages are signed whenever the SP has a Key, also if SignatureMethod is empty.
//
// A received HTTP Redirect logout message may also use an embedded XML signature instead of the SigAlg and Signature
// query parameters the binding requires. With a [SignatureVerifier], the query parameters are refused unless it is a
// [DetachedSignatureVerifier].
//
// # HTTP POST "SimpleSign"
//
// A [saml.Response], [saml.LogoutRequest] or [saml.LogoutResponse] that is posted with a SigAlg or Signature field is
// taken to be on this binding (SimpleSign §2.10). It must have both, and is refused if the signature isn't valid, even
// when it has an XML signature that is. An XML signature in it must be valid as well.
//
// The signature covers the whole message and the RelayState, so the assertions of a Response need not be signed
// themselves, as with an XML signature of the Response. The message must have a Destination (SimpleSign §2.4).
//
// The keys are those for HTTP Redirect. A [saml.KeyInfo] field is ignored, so IDPCertificateFingerprint only works if
// the certificate is in the metadata of the IdP. With a [SignatureVerifier], the signature is refused unless it is a
// [DetachedSignatureVerifier].
//
// Only ParseResponse, ValidateLogoutResponseRequest and HandleLogoutRequest see the fields of the form.
// ParseXMLResponse and ValidateLogoutResponseForm are given the message alone, and verify its XML signatures.
//
// The metadata lists an AssertionConsumerService for it, after those for HTTP POST and HTTP Artifact, unless
// [Config.AssertionConsumerBindings] is set without it.
// middleware.Middleware asks for a Response on it if ResponseBinding is set to it.
//
// [Provider.PostSimpleSignForm] sends a [saml.AuthnRequest], a [saml.LogoutRequest] or a [saml.LogoutResponse] on it.
// The message is also signed as on HTTP POST, for an IdP that ignores the fields. samlsp/middleware uses it for an IdP
// that has neither HTTP Redirect nor HTTP POST, or for a [saml.AuthnRequest] if Middleware.Binding is set to it.
//
// An AuthnRequest is signed whenever the SP has a Key, unless [Config.SendUnsignedAuthnRequests] is set (see "Signed
// requests" below). Otherwise it is still sent to the endpoint of this binding, with no SigAlg or Signature field.
// Logout messages are signed whenever the SP has a Key.
//
// # SOAP
//
// Used as a client to send [saml.ArtifactResolve], [saml.AttributeQuery], [saml.AuthnQuery] and
// [saml.AssertionIDRequest], and to receive a [saml.LogoutRequest].
//
// # Assertion Query/Request
//
// The SP can send each request of the assertion query and request protocol that the IdP serves (SAMLProf §6, SAMLCore
// §3.3). [Provider.QueryAttributes] sends a [saml.AttributeQuery] (§3.3.2.3) and returns the attributes of the
// principal that a [saml.NameID] names. [Provider.QueryAuthentications] sends a [saml.AuthnQuery] (§3.3.2.2) and
// returns the [saml.AuthnStatement] elements of the authentications of the principal that happened before, optionally
// of one SessionIndex and of a [saml.RequestedAuthnContext]. [Provider.RequestAssertions] sends a
// [saml.AssertionIDRequest] (§3.3.1) and returns the assertions with the given IDs. No answer says whether the
// principal is logged in, so none must ever start a session. The Make, Sign and ParseXML methods of each, such as
// MakeAuthnQuery, SignAuthnQuery and ParseXMLAuthnQueryResponse, are for an application that sends the request itself.
//
// Pass the NameID of the assertion that the user logged in with, with all of its attributes, such as that of a
// middleware.SAMLSession. With EncryptNameID it is sent as an EncryptedID, encrypted to the key of the role it is sent
// to.
//
// Each is sent on the SOAP binding to an endpoint in the metadata of the IdP: an AttributeQuery to the AttributeService
// of a [saml.AttributeAuthorityDescriptor], an AuthnQuery to the AuthnQueryService of a
// [saml.AuthnAuthorityDescriptor], and an AssertionIDRequest to the first AssertionIDRequestService of the
// [saml.IDPSSODescriptor], or else of either of those. The endpoint must be https, or http on a loopback host, unless
// AllowInsecureQuery is set. The request is signed whenever the SP has a Key. Without one, HTTPClient must authenticate
// the SP.
//
// The [saml.Response], or every assertion in it, must be signed with a key of the role that the request was sent to.
// Those of another role don't count (SAMLMeta §2.4.1), so for an IdP that lists none for the role, IDPCertificate must
// be set. If IDPCertificate or IDPCertificateFingerprint is set it is the only one that is trusted, for this as for a
// login, so an answer signed with another key of the role is then refused. If the Response isn't signed it may have no
// more than 32 assertions, or for an AssertionIDRequest no more than were requested, and is otherwise refused before any
// of them is looked at.
//
// Every assertion must be valid, or the answer is refused. For a query its NameID must be the one that was queried
// (SAMLCore §3.3.4), and for an AuthnQuery it must have an AuthnStatement, at least one of which has the SessionIndex
// of the query. For an AssertionIDRequest it must be one that was requested, and it may be old, as long as its
// Conditions still hold. An answer without an assertion is not an error if the Response is signed: the IdP had nothing
// to state, or doesn't know the principal or the ID.
//
// An assertion with a [saml.OneTimeUse] condition is accepted once, whichever of these answers or login it is in, and is
// then refused with an error that matches [saml.ErrReplayed] (SAMLCore §2.5.1.5). It is recorded in [Store.ReplayStore],
// see the section Replay detection. An application must not keep what is in one for later, and asks again instead.
//
// # HTTP Artifact
//
// An artifact is resolved at the SOAP ArtifactResolutionService whose index is its EndpointIndex (SAMLBind §3.6.4.2).
// It is refused without contacting the IdP if it isn't of type 0x0004, if no such endpoint is in the metadata, or if
// its SourceID isn't the SHA-1 of the entity ID of the IdP. Set [Config.IDPArtifactSourceID] for an IdP that chose
// another SourceID.
//
// Each artifact is resolved once, even if that fails (SAMLBind §3.6.5.2). It is recorded in [Store.ReplayStore], or in
// an in-memory store of its own if none is set. Anyone can make up an artifact, so a [saml.ReplayStore] that is set
// needs room for them. It is remembered for ten minutes, or for as long as a message is accepted if that is longer.
//
// The endpoint must be https, or http on a loopback host, unless AllowInsecureArtifactResolution is set.
//
// The [saml.ArtifactResolve] is signed whenever the SP has a Key, whether or not SignatureMethod is set, and its
// metadata always lists that key with use="signing". An IdP that has older metadata of the SP without the key must load
// it again. Without a Key, HTTPClient must authenticate the SP, such as with a TLS client certificate.
//
// A SOAP header in the answer that must be understood makes it invalid, as none is supported.
//
// # ForceAuthn and RequestedAuthnContext
//
// [Config.ForceAuthn] and [Config.RequestedAuthnContext] are sent with every [saml.AuthnRequest], and every assertion
// is held to them, also an unsolicited one. The user delivers the request, and can take them out of it unless the IdP
// requires it to be signed, so that the IdP was asked is no reason to rely on the answer.
//
// An assertion without a [saml.AuthnStatement] is never accepted as a login (SAMLProf §4.1.4.2), whatever these are set to.
// At least one AuthnStatement of the assertion must satisfy RequestedAuthnContext, or it is refused with
// ErrAuthnContextMismatch. [Config.AuthnContextEnforcer] decides, and defaults to a [saml.DefaultAuthnContextEnforcer],
// which compares as that of an IdP does: the minimum and better comparisons need its Strength to accept a stronger
// context than those listed, and better accepts nothing without it. An IdP that states another context than the one it
// was asked for needs an enforcer that accepts it.
//
// The AuthnInstant of the same statement must be no older than [Config.MaxAuthnAge], or the assertion is refused with
// ErrAuthnTooOld. With ForceAuthn it defaults to MaxIssueDelay, and otherwise to no limit. MaxClockSkew is allowed on
// top of it, so a login that is only minutes old may still be accepted with ForceAuthn.
//
// They are settings of the [Config]: what an application changes in a single AuthnRequest is not checked, and it must
// check the AuthnStatements of the assertion itself, or parse the response with a Provider that has the same settings.
// middleware.Options has all four.
//
// # Scoping and ProxyRestriction
//
// [Config.Scoping] is sent with every [saml.AuthnRequest], under its signature when it is signed. middleware.Options
// has no setting for it; set it on the Config of Middleware.ServiceProvider. A [saml.ProxyRestriction] of an assertion
// is returned in Assertion.Conditions.ProxyRestriction and nothing more: it never makes an assertion invalid (SAMLCore
// §2.5.1.6), and an application that issues assertions of its own on the basis of one must honour it itself.
//
// # Conditions that SAML doesn't define
//
// An assertion with a condition other than those of SAML itself, such as a delegation restriction, is refused, as one that
// is not understood MUST be (SAMLCore §2.5.1.1). An application that understands such a condition sets
// [Config.ValidateCondition], which is given each as an [ExtensionCondition]. middleware.Options has no setting for it;
// set it on the Config of Middleware.ServiceProvider.
//
// # Signatures in a signed message
//
// The SP verifies every signature that the message it accepts, and an assertion in it, has (SAMLCore §2.3.3 and
// §3.2.2). An assertion in a signed [saml.Response], and a Response in a signed [saml.ArtifactResponse], needs no
// signature of its own, but one that it has must be valid, be made with a key of the IdP and use an accepted algorithm.
// A Response or ArtifactResponse whose signature isn't valid is refused before its status or any other field is looked
// at, and an assertion whose signature isn't valid is skipped. A [SignatureVerifier] is called for each of these
// signatures.
//
// An RSA key of the IdP shorter than 2048 bits, or one on an elliptic curve of fewer than 256, verifies nothing, as SAML2Int
// requires (SDP-MD06 and SDP-MD07). For an IdP that can't change its key, set [Config.MinimumSigningRSAKeySize].
//
// # Multiple assertions in a single Response
//
// Only the first valid assertion is returned.
//
// # Verified assertions
//
// [Provider.ParseResponse], ParseXMLResponse and ParseXMLArtifactResponse return a [VerifiedAssertion], which only they
// can make, and whose Assertion method returns the [saml.Assertion]. Its InResponseTo method returns the ID of the request
// that was answered, which is empty for a login that the IdP started. What must only be done for an assertion that was
// accepted takes one: samlsp/middleware creates a session from a VerifiedAssertion, so it can't be given an assertion
// that an application only read from a message. The package testsaml/verified makes one for the test of such code.
//
// # Replay detection
//
// The ID of every valid assertion in a [saml.Response] that is accepted, also of those that are not returned, is
// recorded in [Store.ReplayStore] until the assertion expires, and the same assertion presented again is refused, with
// the Response it is in, with an error that matches [saml.ErrReplayed] (SAMLProf §4.1.4.5), on any
// binding and whether or not the response is solicited. A user who reloads the page that posted the response must
// therefore log in again. The default store is a bounded [saml.MemoryReplayStore] that is private to the [Store], so an
// SP which runs as several instances, or which makes a Store for each request, must set a [saml.ReplayStore] they
// share, with middleware.Options.ReplayStore for the middleware, and the same MaxClockSkew on each. If the store fails
// or is full the assertion is refused. Artifacts are recorded too, see the section HTTP Artifact, and so is every
// [saml.LogoutRequest] and every [saml.LogoutResponse] with a signature.
//
// # When a session ends
//
// The session of an application SHOULD end at the earliest SessionNotOnOrAfter of the AuthnStatements of the assertion,
// if one has it (SAMLProf §4.1.4.3). [Provider] has no sessions and leaves that to its caller. The package
// samlsp/middleware does it. [Provider] does refuse the assertion of a login for which that has passed already, with
// ErrAssertedSessionExpired, unless [Config.IgnoreSessionNotOnOrAfter] is set. MaxClockSkew is allowed on top of it.
//
// A session keeps what is in the assertion, which SAMLCore §2.5.1.5 doesn't allow for one with a [saml.OneTimeUse]
// condition. [Provider] doesn't refuse it, and it is up to the caller what to keep. The sessions of samlsp/middleware keep
// the NameID and the attributes all the same.
//
// # Signed requests
//
// An AuthnRequest is signed whenever [Config] has a Key, as SAMLCore §3.4.1 recommends, with the default algorithm for
// the key or the SignatureMethod that is set. The IdP must have the certificate, which the metadata lists.
//
// Without a SignatureMethod every message is signed with the first alg:SigningMethod in the metadata of the IdP that
// Key can be used with, and the first alg:DigestMethod, as the Metadata Profile for Algorithm Support §2.5 requires;
// those of the role that has the endpoint the message is sent to, or of the first [saml.IDPSSODescriptor] if no role
// has it, go before those of the entity. If the IdP lists none that can be used the default for the key is. SHA-1 is
// only used if it is the SignatureMethod.
//
// [Config.SendUnsignedAuthnRequests] sends requests without one.
//
// [Provider.CheckSigningKey] checks that Key can sign and is that of Certificate, and middleware.New returns its error.
//
// # Signing key rollover
//
// [Config.AdditionalSigningCertificates], or middleware.Options has the same, are published for signing after Certificate
// and nothing is signed with their keys, so that Key can be changed without downtime (SAML2Int SDP-SP37). Add the
// certificate of the next key until the IdP has the new metadata, then make it Key and Certificate and move the previous
// certificate there, and remove that once nothing its key signed can still arrive. An IdP that is given the metadata by
// hand has to be given it before Key changes, and one that only trusts the first certificate in it, as WSO2 Identity
// Server does, when Key changes. If Key also decrypts, the previous pair belongs in DecryptionKeys as well, see the
// section Encryption key and its rollover.
//
// # ECDSA signatures
//
// Only the r||s form that XML Signature 1.1 §6.4.3 requires is accepted. For an IdP that writes DER instead, set
// [Config.AcceptDERSignatures], which accepts both.
//
// # Decrypt EncryptedAssertion
//
// Supported algorithms are AES-128/192/256-GCM and AES-128/192/256-CBC for content, and RSA-OAEP-MGF1P and XML
// Encryption 1.1 RSA-OAEP for key transport, with SHA-1, SHA-256, SHA-384 or SHA-512 as the digest and the MGF1 hash.
// SHA-384 is accepted with the identifier of RFC 9231 §2.1.3, xmldsig-more#sha384, and that of XML Encryption 1.1
// §5.8.3, xmlenc#sha384. An OAEP label (OAEPparams) is not supported. The SP's metadata advertises the block ciphers,
// GCM first, and both key transport algorithms.
//
// 3DES and RSA PKCS#1 v1.5 key transport, which SAMLConformance §4.2 requires implementations to have, are refused
// unless [Config.ContentEncryptionMethods] and [Config.KeyTransportMethods] list them, as both are weak. They are then
// last in the metadata, and are only decrypted when a signature that verified covers the ciphertext. Read the warnings
// of the fields first. The IdP never encrypts with either.
//
// # Encryption key and its rollover
//
// [Config.EncryptionCertificate] and EncryptionKey (middleware.Options has both) are the key pair that the IdP encrypts
// to, which the metadata publishes with use="encryption". Key then only signs, so it can be an ECDSA key or one in an
// HSM that can't decrypt. The key is an RSA key of at least 2048 bits and any [crypto.Decrypter]; elliptic curve keys
// are not supported, unlike in the IdP. When they are not set, Certificate and Key are used if Key is a
// [crypto.Decrypter] and the certificate has an RSA key, and otherwise the metadata lists no encryption key.
// DecryptionKeys are up to four further key pairs that are decrypted with but never published, and the key is changed
// and chosen as for the IdP, see the section Encryption key and its rollover of package samlidp. If
// [Provider.CheckEncryptionKeys] fails, nothing is decrypted, middleware.New returns its error, and
// middleware.Middleware responds with 500 to a request for the metadata.
//
// # EncryptedID and EncryptedAttribute
//
// An EncryptedID in the [saml.Subject] or a [saml.SubjectConfirmation] and every EncryptedAttribute of an assertion are
// decrypted after its signature is verified, with the algorithms of the section Decrypt EncryptedAssertion, so the
// [saml.Assertion] returned is the same as for plaintext. The EncryptedKey may be inside the EncryptedData or beside
// it, and there may be one for each of several recipients (errata E43). Up to four are tried, those whose Recipient is
// the SP first. An EncryptedID must hold a [saml.NameID]. A Subject or SubjectConfirmation with a BaseID, or with more
// than one identifier, is refused. One with no identifier is accepted (SAMLCore §2.4.1), and its NameID is then nil.
// Set [Config.EncryptNameID], or middleware.Options.EncryptNameID, to request the encrypted format and to send the
// NameID of a [saml.LogoutRequest] as an EncryptedID, encrypted to the IdP's encryption key with the algorithms its
// [saml.EncryptionMethod] elements list, AES-GCM before AES-CBC, or AES-128-GCM and RSA-OAEP-MGF1P if they list none. AuthnNameIDFormat is then
// only listed in metadata. An assertion that answers a request and has no EncryptedID is refused, unless
// [Config.AllowPlaintextNameID] is set. [Provider.DecryptNameID] decrypts the EncryptedID of a LogoutRequest, which
// HandleLogoutRequest does itself.
//
// # Requesting the endpoint by index
//
// Set RequestAcsByIndex on the [Config] or middleware.Options to send an AssertionConsumerServiceIndex instead of an
// AssertionConsumerServiceURL and a ProtocolBinding (SAMLCore §3.4.1). The index is that of the response's binding in
// the SP's metadata, which the IdP must have.
//
// # Metadata of the SP
//
// The metadata lists an AssertionConsumerService for HTTP POST, HTTP Artifact and HTTP POST "SimpleSign", or for those in
// [Config.AssertionConsumerBindings], which are also the only ones that ParseResponse then accepts (SAML2Int SDP-MD04).
// An IdP may choose any that is listed. Leave [saml.HTTPArtifactBinding] out if the SP can't reach the IdP, or shouldn't
// make a request because of what a browser sends.
//
// middleware.Middleware serves the metadata from [Provider.SignedMetadata], whose [saml.EntityDescriptor] has a random
// ID and an enveloped signature by Key that refers to it, as the first child (SAMLMeta §3), as that of the IdP has. It
// is signed for each request, whether or not requests are signed: without a SignatureMethod it is RSA-SHA256, or ECDSA
// with the hash matching the curve. The metadata lists Key for signing whenever Key and Certificate are set. Without a
// Key and a Certificate that can sign, the response is 500. [saml.Metadata] returns it unsigned.
//
// SAML2Int SDP-MD02 requires that the keys in metadata can change without the key it is trusted by changing too, which
// a signature by Key doesn't give. For that, sign what Metadata returns with another key, and publish the result.
//
// Algorithms: the entity lists the SignatureMethods and DigestMethods that the SP accepts, or their defaults, as
// alg:SigningMethod and alg:DigestMethod (Metadata Profile for Algorithm Support §2.4), in their order, which is the
// order of preference. An IdP that reads them then signs with the first that it can.
//
// Certificates: each [saml.KeyDescriptor] holds a single certificate (Metadata Interoperability Profile §2.5.1).
// Intermediates are not published, and are sent after Certificate in the [saml.KeyInfo] of every XML signature.
//
// # Metadata of the IdP
//
// [ParseIdentityProviderMetadata], and middleware.ParseMetadata which is the same, take a [saml.EntityDescriptor] or a
// [saml.EntitiesDescriptor] with groups in it, and [IdentityProviderMetadataOptions].
//
// One IdP: metadata with several IdPs is refused unless EntityID says which to use, and so is metadata that has that
// entity ID more than once, or that has no IdP. The order of an aggregate never decides which IdP is trusted.
//
// Trust (SDP-MD02): with a Verifier, a [saml.MetadataVerifier], the root element must be signed with one of its
// certificates, and only what the signature covers is used. EntityID must then be set, as a federation signs the metadata
// of each of its members with the same key, and any of them could otherwise pass as the IdP. Without a Verifier a
// signature is not looked at, so middleware.FetchMetadata and the resolver below then require an https URL, also after a
// redirect. Anything else that is parsed must come from a source that authenticates it.
//
// Validity: metadata that has expired is refused. The IdP has the earliest validUntil, and the shortest cacheDuration,
// of its own and those of the groups around it (SAMLMeta §2.3.1). Metadata with no validUntil is accepted, as that of
// many IdPs has none, unless MaxValidity is set, which refuses it and one that is further ahead (SDP-MD03).
//
// Expiry while it is used (SAMLMeta §4.3.1): [Provider] checks the validUntil of the metadata, and of each
// [saml.IDPSSODescriptor], whenever it uses them, however it got the metadata. MaxClockSkew after it, what comes from
// the IdP is refused and no request is made, with [saml.ErrIDPMetadataExpired] as the reason. An IdP of this package
// publishes a validUntil of two days by default, so an SP that loads that once stops working after two days.
// AllowExpiredIDPMetadata is the opt-out: keys that the IdP has withdrawn then stay trusted.
//
// Endpoints: SAMLProfiles §4.1.3.3 and §4.4.3 recommend TLS where a user is sent to the IdP, so a SingleSignOnService
// or SingleLogoutService that is neither https nor http on a loopback host is passed over for the next one. If there is
// no other the error wraps [saml.ErrInsecureEndpoint]. AllowInsecureIdentityProviderEndpoints allows any http URL, only
// for testing.
//
// Metadata that refreshes itself: [IdentityProviderMetadataResolver] loads the metadata from a URL or a File and keeps
// it fresh, for [Store.IDPMetadataProvider] or the field of the same name of middleware.Options, as the example of
// [NewIdentityProviderMetadataResolver] shows.
//
// The lifecycle, the schedule, the conditional requests, the bounds and what happens when a refresh fails are those of
// [authelia.com/provider/saml/samlidp.ServiceProviderMetadataResolver], except that metadata is kept after it has
// expired, for AllowExpiredIDPMetadata. [Provider.CurrentIDPMetadata] returns the metadata that is used at the time;
// [Store.IDPMetadata] is not set by the resolver. Each message is made or validated with one version of the metadata,
// also if it is refreshed meanwhile. The errors and the [saml.Status] of a resolver leave out the password of a URL
// that has one.
package samlsp
