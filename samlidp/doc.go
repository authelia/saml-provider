// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// Package samlidp implements a SAML 2.0 identity provider, a service that authenticates users for the service providers
// that rely on it.
//
// Package [authelia.com/provider/saml] has the messages, the metadata, the errors and the other types that an identity
// provider shares with a service provider, and the references that the doc comments cite. Package
// [authelia.com/provider/saml/samlsp] implements a service provider.
//
// # Getting Started
//
// An identity provider is a [Provider] that [New] makes from a [Storage], for what it looks up and records, and a
// [Configurator], for its settings. The application supplies at least a [SessionProvider], which authenticates the user
// and returns the [saml.Session], and a [ServiceProviderProvider], which returns the service providers that are
// registered, such as a [ServiceProviderMetadataResolver] or metadata that the application stores itself.
// [Provider.Handler] serves every endpoint that is configured. Call [Provider.CheckSigningKeys] and
// [Provider.CheckEncryptionKeys] at startup.
//
// The example of [New] is a minimal identity provider, the example of [Provider.Handler] serves it, the example of
// [Provider.ServeIDPInitiated] sends a service provider an assertion that it didn't request, and the example of
// [saml.NewServiceProviderMetadata] registers a service provider that publishes no metadata.
//
// # Configuration
//
// A [Provider] has a Store, a [Storage], for what it looks up and records, and a Config, a [Configurator], for its
// settings. It asks both with the [context.Context] of the request. [Store] and [Config] are the implementations with a
// field for each store and setting, as the example of [New] shows.
//
// Settings that differ by request: embed a Config or Store and replace the methods that differ, such as
// [Config.GetEntityID]. Each is composed of a small interface for each part, such as [EndpointConfigProvider] and
// [LogoutStorageProvider]. The same context must always get the same answer. [Provider.Handler] reads the URLs once, so
// it is needed for each set.
//
// Default stores: the replay and artifact stores that are used when none is set belong to the Store, so every Provider
// made with one store shares them. A storage that returns no [saml.ReplayStore] has every message that needs one
// refused.
//
// Service providers: The GetServiceProvider method of the storage looks up a [saml.RegisteredServiceProvider], which
// has an entity ID and metadata. An *EntityDescriptor is one. An application can return its own record, which
// [saml.EntityDescriptor.Registration] then gives back to every policy and provider without another lookup. A record
// that is also an [IssuanceServiceProvider] or a [NameIDFormatsServiceProvider] has its own signing, encryption and
// assertion settings, or its own NameID formats.
//
// Context: every store, provider, policy and enforcer takes the context first, also when it is given the
// *[http.Request].
//
// What a request establishes: the metadata of the requester and the endpoint that the answer is sent to are set by
// Validate alone, and the elements that are sent by the functions that sign them, so they are read with methods, such
// as [AuthnRequest.ServiceProviderMetadata], [AuthnRequest.ACSEndpoint] and [AuthnRequest.ResponseEl]. An application
// can't set them, and so can't have an answer sent where no metadata says, or send one that wasn't signed. An endpoint
// is returned as a copy. The metadata and the elements are not copied, and must not be changed. To answer without a
// request, use [Provider.MakeIDPInitiatedResponse] or ServeIDPInitiated.
//
// # Entity ID
//
// The IdP has a single entity ID for every SP, [Config.EntityID], or MetadataURL if that is empty. It is the entityID
// of the metadata, the [saml.Issuer] of every message and the NameQualifier of every [saml.NameID], and the metadata is
// still served at MetadataURL. It must be an absolute URI of at most 256 characters (SAML2Int SDP-G04), or the metadata
// and every message are refused. The entity ID of an SP may be as long as the 1024 characters of SAMLCore §8.3.6.
//
// # SAML2Int
//
// What the IdP does about the requirements of the SAML V2.0 Deployment Profile for Federation Interoperability that
// apply to an IdP. "Enforced" is refused or done whatever the settings are, "default" is what happens unless a setting
// changes it, and "deployment" is left to the application or its configuration.
//
//   - SDP-G01 clock skew (default): [Config.MaxClockSkew] defaults to three minutes, and is allowed for
//     in either direction on every time that an SP or a metadata publisher states: an IssueInstant (with MaxIssueDelay
//     or MaxAuthnRequestAge), the NotOnOrAfter of a [saml.LogoutRequest], and the validUntil of metadata, also against
//     MaxValidity. It is not held to the three to five minutes of the profile.
//   - SDP-G02 256 characters (deployment): Not checked for a [saml.NameID] or attribute value of the [saml.Session];
//     what the IdP generates is shorter.
//   - SDP-G03 no DTD (enforced): No message the IdP makes has one.
//   - SDP-G04 entity ID (enforced): See the section Entity ID.
//   - SDP-MD02 metadata trust (deployment): [saml.MetadataVerifier] verifies the signature of SP metadata.
//   - SDP-MD04, SDP-MD05, SDP-MD08 (enforced): The metadata lists only the endpoints that are served, and keys as X.509
//     certificates.
//   - SDP-MD06 RSA 2048 bits (default): Enforced for the keys of the IdP that are decrypted with, and by default for
//     the key of an SP that is encrypted to and for its signing keys. Not checked for the signing key of the IdP.
//   - SDP-MD07 EC 256 bits (enforced): For every one of SigningKeys, and by default for the keys of an SP.
//   - SDP-MD09 to SDP-MD12 (deployment): [MetadataInfo]; what is set is validated, nothing is required.
//   - SDP-ALG01 algorithms (default): RSA-SHA256 or ECDSA-SHA256 with the SHA-256 digest (an ECDSA key on a larger
//     curve needs ECDSA-SHA256 first in its SignatureMethods), AES-128-GCM, RSA-OAEP-MGF1P with SHA-1. An SP gets
//     another algorithm only if its metadata lists it first or [IssuancePolicy] names it.
//   - SDP-IDP02 to SDP-IDP08 (enforced): An http endpoint needs AllowInsecureServiceProviderEndpoints; ForceAuthn needs
//     a [ForceAuthnSessionProvider], and a session that is not older than the request.
//   - SDP-IDP09, SDP-IDP10 (default): IssuancePolicy may sign only the assertion for an SP.
//   - SDP-IDP11 encrypted assertion (default): Encrypted whenever the SP has an encryption key, and sent in plaintext
//     to one that has none unless IssuancePolicy sets [saml.RequireAssertionEncryption], which refuses it.
//     [saml.NoAssertionEncryption] sends an SP that has a key a plaintext assertion. An EncryptedID or
//     EncryptedAttribute is only sent on request or by [ElementEncryptionPolicy].
//   - SDP-IDP12 transient NameID (deployment): The [NameIDProvider] and the formats of the SP decide.
//   - SDP-IDP13 to SDP-IDP17 (enforced): When the Session has a SubjectID or the NameIDProvider supplies a pairwise-id,
//     see the section Subject identifier requirement.
//   - SDP-IDP18 to SDP-IDP20 (default): For the attributes [DefaultAssertionMaker] makes;
//     [saml.Session.CustomAttributes] are sent as they are.
//   - SDP-IDP21 to SDP-IDP31 (enforced): SDP-IDP31 needs a [Store.SessionParticipantProvider] or
//     [Config.PartialLogoutWhenUntracked]. A [saml.LogoutResponse] uses the binding of the request if the SP has an
//     endpoint for it, and HTTP-Redirect otherwise. An EncryptedID is only sent to an SP that was sent one.
//   - SDP-IDP32 (enforced): A signature is verified with any signing key of the SP.
//   - SDP-IDP33 (deployment): As SDP-MD09 to SDP-MD12.
//
// # Single Logout
//
// The front channel and the SOAP back channel are supported; the Asynchronous Single Logout Profile Extension is not.
// [Provider.ServeSLO] handles a [saml.LogoutRequest] from an SP on the HTTP Redirect or HTTP POST binding at
// [Config.LogoutURL], and answers with a signed [saml.LogoutResponse]. The request must be signed (SAMLProfiles
// §4.4.3.1), unless [Config.UnsignedLogoutPolicy] accepts an unsigned one from that SP, such as
// [UnsignedLogoutServiceProviders], which departs from the profile for SPs that can't sign. An unsigned request ends
// only the session of the browser that sent it, found by a [LogoutSessionProvider] that is a
// [BrowserLogoutSessionProvider], and only if it names that session. It is not propagated to the other participants, so
// it is answered with a PartialLogout if any are known. [Provider.StartLogout] starts a logout from the IdP
// (SAMLProfiles §4.4).
//
// With a [Store.SessionParticipantProvider] every SP that receives an assertion is recorded as a participant of the
// session, with the NameID and [saml.SessionIndex] it was given. The participant is recorded each time the response is
// sent, just before it is, by [AuthnRequest.PublishResponse], which WriteResponse calls; a caller that sends the form
// of PostBinding itself must send it from PublishResponse.
//
// StartLogout, and a LogoutRequest from an SP, send the browser to each participant in turn, with the SP that sent the
// request left out. A participant is sent a signed LogoutRequest at its SingleLogoutService, HTTP Redirect preferred,
// then HTTP POST and then HTTP POST "SimpleSign", and answers at Config.LogoutURL. A participant whose only usable
// SingleLogoutService is on the SOAP binding is sent its LogoutRequest over SOAP instead, during the same request,
// without the browser. The logout state is saved between requests by [LogoutStateProvider], and expires after
// [Config.LogoutStateLifetime] (5 minutes by default). Each save carries the next [LogoutState.Revision], and
// SaveLogoutState must store it only if it follows the stored revision, atomically, so that concurrent copies of one
// response can't overwrite newer progress or recreate a finished logout. The copy that loses gets 409 Conflict. It
// finishes by redirecting to the return URL of StartLogout, or with the [LogoutResultHandler] if there is one, or by
// sending the SP that started it a LogoutResponse. If the state can't be saved, the logout still finishes, as partial,
// so that the browser isn't stranded. Without a working store duplicate responses can't be told apart, so the finish
// may happen more than once.
//
// A participant's LogoutResponse on the front channel must be signed. One to an outstanding request that is invalid or
// unsigned, or that has a status other than Success, or Success with a nested PartialLogout second-level status, counts
// as not logged out. One that can't be read, or isn't to the outstanding request from that participant, such as a
// replayed response of an earlier participant, is refused with 400 Bad Request and changes nothing. A LogoutResponse
// over SOAP may be unsigned over TLS, and is verified when it is signed (see below); any failure of it counts as not
// logged out.
//
// The logout state is found by the RelayState alone, without a cookie, so a participant could answer for the browser
// and receive the next participant's LogoutRequest. This is an accepted risk of the front channel.
//
// With a [Config.ParallelLogoutHandler] the front-channel propagation is parallel instead. Every participant is sent
// its signed LogoutRequest at once from a page that WriteParallelLogout writes, such as from an iframe for each, as a
// redirect URL or a POST form. The responses are accepted in any order, each correlated with its participant by
// InResponseTo, and answered in the frame by WriteParallelLogoutFrame. A save that conflicts with another response is
// retried. The page then calls for [Provider.FinishParallelLogout], when every frame has answered or after a timeout,
// which fails every participant that didn't answer and finishes the logout as above. A frame is a third-party context
// for the SP, where browsers that block third-party cookies, and a SameSite=Lax or Strict cookie, keep its session
// cookie from it, and many SPs refuse to be framed. Use it only for SPs that end their session by the [saml.NameID] and
// SessionIndex of the request and allow framing. The sequential mode is the default. A [Config.ParallelLogoutPolicy]
// chooses the participants that are sent their request from the page: FinishParallelLogout then visits the others in
// turn through the browser, as the sequential mode does, before the logout finishes.
//
// An IdP whose entity ID differs by context, through [MetadataConfigProvider.GetEntityID], records the entity ID that
// asserted to each participant in [SessionParticipant.IdentityProviderEntityID]. A logout goes on in the context of one
// request, so [Config.LogoutContext] derives the context of each participant from it, in which its LogoutRequest is
// made, signed and sent, on either channel and in a parallel logout, and its LogoutResponse is validated. It also
// derives the context that the SP which started the logout is answered in, with the entity ID that it asked. A
// participant whose entity ID is not that of the IdP in its context is Skipped, rather than sent a LogoutRequest with
// another Issuer (SAMLProfiles §4.4.4.1).
//
// A logout begins with [SessionParticipantProvider.CloseSessionParticipants], which must atomically return the
// participants and stop AddSessionParticipant from recording more. A response is only sent once its participant is
// recorded, so no assertion is sent once the logout has begun, and no SP is sent an assertion that the logout won't
// reach. An assertion that was sent before the logout began, but which the browser delivers only after the logout has
// visited its SP, can't be recalled, and is only bounded by its NotOnOrAfter. This is inherent to the front channel.
//
// A session whose participants are closed must no longer be returned by the [SessionProvider], even if ending it fails,
// so that the user logs in to a new session rather than being refused every assertion.
//
// The session at the IdP ends first, by [LogoutSessionProvider.TerminateSession], before any participant is visited
// (SAMLProfiles §4.4.3.2 leaves the timing to the IdP). An SP that never returns the browser can't be detected, and
// can't leave the user logged in at the IdP.
//
// The LogoutResponse to an SP that started the logout has a Responder status if the session provider can't find the
// sessions (GetLogoutSessions fails) or the session didn't end. Otherwise it is Success, with a PartialLogout
// second-level status (SAMLCore §3.2.2.2) if TerminateSession returned [saml.ErrPartialLogout] or any participant
// didn't report success.
//
// A participant without a SingleLogoutService that is HTTP Redirect, HTTP POST (or its "SimpleSign") or SOAP and passes
// the check of insecure endpoints is skipped, and counts as not logged out.
//
// StartLogout and an SP-started logout need [Store.LogoutSessionProvider], [SessionParticipantProvider] and
// LogoutStateProvider to be set, which may all be one value. Without them a request from an SP is only answered for the
// session at the IdP. If only the LogoutStateProvider is missing, a request on the front channel is answered with a
// PartialLogout second-level status when there are other participants. Without a SessionParticipantProvider the answer is
// Success although other SPs may still be logged in, unless [Config.PartialLogoutWhenUntracked] is set.
//
// [LogoutRequest.MatchesSession] tells a LogoutSessionProvider whether the request names a session: the whole NameID
// (value, Format and qualifiers) and any session indexes must match. The qualifiers may only be omitted from an
// identifier whose format does not define them, which is asserted without them. [saml.Session.NameID] is only compared
// when [saml.Session.NameIDFormat] is set. It also matches the NameID that was recorded for the requesting SP in a
// [SessionParticipant], which is how a transient NameID or one with an affiliation is found. Set
// [Config.LogoutNameIDValueOnly] to compare only the value, with Session.NameID and with the NameID of a
// SessionParticipant of the requesting SP. With a SessionParticipantProvider, a request only matches a session that the
// requesting SP is a participant of (SAMLProfiles §4.4.4.1), so an SP that knows a NameID shared by every SP, such as
// an email address, can't end the session of a user who never logged in to it; it is answered Success, as a request for
// a user with no session is. Without one any trusted SP that sends that NameID matches. A session cookie that is
// SameSite=Lax isn't sent with a cross-site POST, so an SP must use HTTP Redirect to end the session of the browser
// that holds it. An endpoint of the application that calls StartLogout for the session of its cookie must refuse a
// request that isn't from the same origin, so that another site can't log the user out.
//
// [Provider.ServeSOAPLogout] handles a LogoutRequest on the SOAP binding at [Config.SOAPLogoutURL], which the metadata
// lists when it is set and there is a LogoutSessionProvider. It may share its path with LogoutURL: Handler then sends a
// POST with a text/xml body to ServeSOAPLogout and anything else to ServeSLO. The request must carry an enveloped
// signature by its issuer, or have none and come from an issuer that [Config.SOAPRequesterAuthenticator] authenticates
// by the binding, such as by the client certificate of mutual TLS with [TLSClientCertificateAuthenticator]
// (SAMLProfiles §4.4.4.1, SAMLBind §3.1.2.2). One that is unsigned and not so authenticated, or whose signature can't
// be verified, is answered Requester/RequestDenied, a message that isn't a LogoutRequest Requester/RequestUnsupported,
// and a request that isn't a SOAP 1.1 envelope gets a SOAP fault. The signed LogoutResponse is answered on the same
// connection. TerminateSession is called without the browser's cookies, and headers it sets are discarded.
//
// With a SessionParticipantProvider as well, a SOAP LogoutRequest ends the session and then logs every other
// participant out over SOAP before it is answered. LogoutStateProvider is not needed, as nothing is saved. A
// participant with no SOAP SingleLogoutService can't be reached without the browser, so it is skipped, and the answer
// is Success with a PartialLogout second-level status. The status is otherwise as for the front channel.
//
// [Provider.BackChannelLogout] logs the participants of sessions out over SOAP in the same way without any request, for
// a session that has expired or that an administrator ended. It closes and reads the participants, but ends no session
// and saves nothing, and returns the outcome of each participant. One that wasn't logged out can be tried again with
// [Provider.BackChannelLogoutParticipant].
//
// A LogoutRequest over SOAP is sent with [Config.HTTPClient], which defaults to a client with a 10 second timeout that
// only connects to public addresses, see [saml.PublicTransport]. A client that is set is copied, and the copy never
// follows a redirect and has the 10 second timeout if its Timeout is 0. The SP's LogoutResponse is verified if it is signed, and may be unsigned only when it comes back over TLS on the
// connection the IdP opened; over plain http, with AllowInsecureServiceProviderEndpoints, it must be signed. A client
// whose transport skips certificate verification removes that authentication. One that is a SOAP fault, not HTTP 200,
// or not Success counts as not logged out.
//
// Participants are contacted over SOAP at the same time, so each is sent its LogoutRequest whatever becomes of the
// others (SAMLCore §3.7.3.2), and the timeout of HTTPClient bounds them together rather than one by one. One that
// doesn't answer in time counts as not logged out. Only HTTPClient is used concurrently, not the interfaces of the
// [Provider]. On the front channel this is done when the logout comes to the first participant that is only reached
// over SOAP. The outgoing requests are not cancelled when the incoming one is, so every participant is still contacted
// if the client of the SP that sent its LogoutRequest over SOAP times out first.
//
// A SOAP SingleLogoutService must be https: unlike an endpoint the browser is sent to, an http one on a loopback host
// is refused, as the IdP itself would connect to it (CheckServiceProviderBackChannelEndpoint).
// AllowInsecureServiceProviderEndpoints allows any http URL.
//
// # Enhanced Client or Proxy (ECP)
//
// [Provider.ServeECP] handles a [saml.AuthnRequest] that a non-browser client relays in a SOAP envelope at
// [Config.ECPURL], and answers on the same connection with the signed [saml.Response] in a SOAP envelope, with the
// ecp:Response header block, and ecp:RequestAuthenticated when the request's signature was verified (SAMLProfiles §4.2,
// ECP v2.0 §2.3.4 to §2.3.6). The metadata lists a SOAP SingleSignOnService when ECPURL is set and the
// [SessionProvider] implements [ECPSessionProvider], and ECPURL may share its path with SSOURL.
//
// The principal is authenticated by [ECPSessionProvider.GetECPSession], typically from HTTP Basic credentials, which
// answers 401 itself when there are none. GetSession and browser sessions are not used. IsPassive is answered
// Responder/NoPassive, and ForceAuthn is left to the provider. Once the principal is authenticated the request is used
// up, as for Web SSO: a replay is answered Requester/RequestDenied, and the assertion is given to
// [Store.AssertionStore].
//
// The Response is bound to an AssertionConsumerService with the PAOS binding from the SP's metadata, named by the
// request or the default. A request that fails before that endpoint is known, such as one from an unknown SP, with a
// missing or invalid signature, or naming an unlisted ACS, gets a SOAP Client fault; later failures are error statuses
// as for Web SSO, in the same envelope. A signed request needs no Destination.
//
// Only bearer confirmation is supported, which is all the base profile needs. Channel bindings are not verified: a
// request or client that sends cb:ChannelBindings is answered Requester/RequestUnsupported. Holder-of-key confirmation,
// the delegation audience and unsolicited responses with ecp:RelayState, which the ECP v2.0 extension adds, are not
// supported. PAOS is only used between the client and the SP, so the IdP doesn't speak it.
//
// # Insecure endpoints
//
// Assertions are bearer tokens, so responses are only sent to an SP endpoint that is https, or http on a loopback host
// (localhost, *.localhost, 127.0.0.0/8 or ::1). This covers the AssertionConsumerService and the SingleLogoutService
// that receives a [saml.LogoutResponse]. A request that names an http ACS by URL or index is refused with an HTTP
// error, and when none is named an http endpoint is skipped for a secure one, even if it is the default. Set
// [Config.AllowInsecureServiceProviderEndpoints] to allow any http URL, only for testing.
// [Provider.CheckServiceProviderMetadata] refuses the metadata of an SP whose HTTP-POST ACS endpoints are all refused,
// for an application to call before it registers the SP, and the identity provider only uses metadata that
// CurrentMetadata finds unexpired. An SP whose metadata has expired is refused as an unknown one is, with
// [saml.ErrUnknownServiceProvider], whose cause is then [saml.ErrServiceProviderMetadataExpired], so that a
// [Config.HTTPErrorHandler] can say the registration is stale rather than missing.
//
// # Artifact Resolution and HTTP Artifact
//
// Off unless [Config.ArtifactResolutionURL] is set. Then the metadata lists the ArtifactResolutionService (SOAP, index
// 0), and an SSO [saml.Response], error responses included, is delivered by artifact when the selected
// AssertionConsumerService has the HTTP Artifact binding: because the request names it by index, URL or
// ProtocolBinding, or because it is the default. The browser posts a form to the ACS with a type 0x0004 artifact, which
// keeps it out of URLs, logs and the Referer header, or is redirected there with ArtifactRedirectEncoding, and the SP
// resolves it at [Provider.ServeArtifactResolution].
//
// A [Storage] of your own that returns no [ArtifactStore] leaves the binding off, whatever the URL is.
//
// The [saml.ArtifactResolve] must be signed by the SP the response was issued for, or come from it over a transport
// that [Config.SOAPRequesterAuthenticator] authenticates (SAMLProf §4.1.4.4). Any other request that is understood gets
// a Success response with no message, as SAMLCore §3.5.3 requires: unauthenticated, expired, or for an artifact that is
// unknown, expired, already resolved or issued for another SP. An artifact that another SP presents is used up. The
// [saml.ArtifactResponse] is always signed. The endpoint must be served over TLS.
//
// An artifact is single use and lives for ArtifactLifetime, one minute by default. The response waits in
// [Store.ArtifactStore], and single use is enforced with [saml.ReplayStore]. Both default to in-memory stores that are
// private to the process, so an IdP which runs as several instances must set stores they share. The stored response
// holds the assertion, which is only encrypted if the SP publishes an encryption key.
//
// The default store has a fixed capacity, and a response that finds it full is not sent. So it holds at most
// [MemoryArtifactStore.PrincipalLimit] for one user, and [MemoryArtifactStore.AnonymousLimit] of the error responses
// that anybody can cause without logging in, and only the responses beyond those are refused. A store of your own that
// has a fixed capacity should do the same with [ArtifactEntry.Principal].
//
// As for replay detection, the library is responsible for counting and the application for a [saml.Session] that
// identifies the user by a value that is the same each time they log in, for which there is [saml.Session.PrincipalKey]
// (see the section Replay detection). Without one every login has a limit of its own. The responses for a Session that
// sets none of the fields the library counts by share AnonymousLimit.
//
// Only the SSO Response is sent by artifact. Logout messages are not, and the IdP does not receive artifacts.
//
// # Assertion Query/Request and Attribute Query
//
// [saml.AttributeQuery], [saml.AuthnQuery] and [saml.AssertionIDRequest] are served on the SOAP binding (SAMLProf §6),
// and an assertion can also be fetched by its ID on the SAML URI binding (SAMLBind §3.7). AuthzDecisionQuery is not
// supported. Each has its own handler and URL: ServeAttributeQuery at [Config.AttributeServiceURL], ServeAuthnQuery at
// AuthnQueryServiceURL, ServeAssertionIDRequest at AssertionIDRequestServiceURL and ServeAssertionURI at
// AssertionURIURL, and Handler serves those that are set.
//
// The request must carry an enveloped signature by its issuer, or be authenticated by the binding, as for a
// [saml.LogoutRequest] over SOAP, and is answered on the same connection with a signed [saml.Response]. One that is not
// authenticated is answered Requester/RequestDenied, another message Requester/RequestUnsupported, and a wrong version,
// age or Destination the status single sign-on uses. A request that isn't a SOAP 1.1 envelope gets a SOAP fault. A
// request that was already answered is a replay, and is answered Requester/RequestDenied.
//
// Queries need a [Store.QuerySessionProvider], which finds the principal and its sessions by the [saml.NameID] of the
// query. Without it they are answered Responder/RequestUnsupported, and the metadata has no
// [saml.AttributeAuthorityDescriptor] or [saml.AuthnAuthorityDescriptor]. The provider decides which NameIDs an SP may
// ask about, and a transient NameID can only be found if the application stores the ones it issues. The [saml.Subject]
// must be a single NameID or EncryptedID. An EncryptedID is decrypted with the encryption key of the IdP, and the
// assertion carries the identifier back to the SP as an EncryptedID; an SP with no encryption key gets
// Requester/RequestUnsupported for one. A BaseID or a [saml.SubjectConfirmation] is answered
// Requester/RequestUnsupported, a SPNameQualifier that isn't the SP or an affiliation it is a member of
// Requester/RequestDenied. A principal that isn't found, or an EncryptedID that can't be decrypted, is answered Success
// with no assertion.
//
// The assertion carries the NameID of the query and no SubjectConfirmation, is signed, and is encrypted as for single
// sign-on: when the SP has an encryption key, unless [IssuancePolicy] says otherwise. When there is nothing to state
// the answer is Success with no assertion (SAMLCore §3.3.4).
//
// An AttributeQuery is never answered with more than single sign-on would state. The attributes are those of the
// default [saml.AttributeConsumingService] in the SP metadata, narrowed to the attributes and values the query names,
// so an SP whose metadata requests none receives none. [Config.AttributeReleasePolicy] decides for queries too, and
// gets an [AttributeReleaseRequest] with that service as Ceiling and the attributes of the query as Requested; whatever
// it releases is still narrowed to the query. An attribute named twice or without a Name is answered
// Requester/InvalidAttrNameOrValue.
//
// An AuthnQuery is answered with one [saml.AuthnStatement] for each session that GetAuthnSessions returns, has the
// [saml.SessionIndex] of the query, and satisfies its [saml.RequestedAuthnContext] by [Config.AuthnContextEnforcer].
// Nobody is authenticated by it.
//
// An AssertionIDRequest needs [Store.AssertionStore], which is given every assertion that single sign-on or a query
// issues as a [StoredAssertion]: signed, before encryption, and with whether it was sent as an EncryptedAssertion.
// Without it the request is answered Responder/RequestUnsupported and the service isn't in the metadata. An assertion
// is only returned to the SP it was issued to, and at most 32 are returned for one request. One that was sent encrypted
// is always encrypted again, to the current key of the SP, whatever IssuancePolicy now gives, and the request is
// answered Responder if the SP no longer has a key; otherwise IssuancePolicy decides as for single sign-on.
//
// The URI binding is a GET of AssertionURIURL with a single ID parameter, answered with the stored assertion as
// application/samlassertion+xml and Cache-Control: no-cache, no-store. It needs [AssertionStore] and
// [Config.URIRequesterAuthenticator], which names the SP that sent the request; without them it is not served or listed
// in the metadata. The library authenticates nobody itself: the application does, by HTTP basic authentication, mutual
// TLS or a header from a trusted proxy (SAMLConformance §3.5). Errors are an HTTP status with an empty body: 405 for
// another method, 400 for a query that isn't a single ID, 403 for a requester that isn't authenticated or isn't a known
// SP, and 404 for an assertion that is unknown or was issued to another SP, which can't be told apart. The binding
// can't carry an EncryptedAssertion, so an assertion that was sent encrypted, or that single sign-on would now encrypt
// as a whole for the SP, is refused with 403 rather than sent in plaintext: in practice only an SP with no encryption
// key, or one for which IssuancePolicy gives [saml.NoAssertionEncryption], can use it. Any EncryptedID or
// EncryptedAttribute is returned as it was issued, and the requester relies on TLS for the integrity of the assertion
// (SAMLBind §3.7.3). AssertionURIURL may share a path with AssertionIDRequestServiceURL.
//
// # SOAP
//
// Used for single logout, artifact resolution, the assertion query and request protocol, ECP, and name identifier
// management and mapping, which is every profile on the SOAP binding but AuthzDecisionQuery. The URLs of these services
// may share a path with each other, and with SSOURL, LogoutURL or ManageNameIDURL: Handler sends a POST with a text/xml
// body to the SOAP service for the message in the Body of the envelope, which it reads within the 64 KiB limit of a
// SOAP request, and anything else to the front-channel service of the path.
//
// # HTTP POST "SimpleSign"
//
// The endpoints at SSOURL, LogoutURL and ManageNameIDURL are also published with the HTTP-POST-SimpleSign binding,
// whose signature is over the octets of the message and is in the SigAlg and Signature fields of the form. A posted
// message with either field is taken to be on this binding (SimpleSign §2.10): it must have both, and is refused if the
// signature isn't valid, even when none is required. The signature is held to SignatureMethods as any other is, so the
// rsa-sha1 that the binding has as mandatory is refused unless it is listed. Keys are those of the metadata, and a
// [saml.KeyInfo] field is ignored. An XML signature in the message is verified as well.
//
// A [saml.Response], [saml.LogoutRequest], [saml.LogoutResponse] or [saml.ManageNameIDResponse] is sent on this binding
// to an SP whose endpoint has it, with the XML signatures it has on HTTP POST. A custom ResponseFormTemplate or
// LogoutRequestFormTemplate must post SigAlg and Signature when Signature isn't empty, and leave the RelayState field
// out when that is empty too, because the signature covers the field if it is there.
//
// # The page of a response
//
// [Config.ResponseFormWriter] writes the page that posts the [saml.Response] to a [saml.AuthnRequest], such as one of
// the application with headers of its own, in place of ResponseFormTemplate. It is given the fields of the form. It
// isn't called with an assertion once a logout of the session has begun, or for an artifact, an ECP response or a
// logout message.
//
// [Config.MessageFormWriter] writes the page that posts any other message on the HTTP POST binding or its "SimpleSign",
// in place of ResponseFormTemplate and LogoutRequestFormTemplate: a propagated LogoutRequest, a LogoutResponse and a
// ManageNameIDResponse. It is given the browser's request and a [saml.MessageForm], which names the control of the
// message, so that the page can carry a value of its own such as the nonce of a Content-Security-Policy. Both writers
// return an error that wraps [saml.ErrResponseNotBuilt] when they have written nothing.
//
// # Verify signed AuthnRequest
//
// Any signature on the HTTP Redirect or HTTP POST bindings is verified, and one is required if the SP metadata sets
// AuthnRequestsSigned or [Config.WantAuthnRequestsSigned] is set. The algorithms of the signature are held to
// [Config.SignatureMethods] and DigestMethods (see the section Accepted signature algorithms). A custom login form must
// send [AuthnRequest.RedirectQuery] in the SAMLRedirectQuery field, because the signature of a redirect does not
// survive being re-presented as a POST. It must also send the SigAlg and Signature of [AuthnRequest.SimpleSignature] in
// fields of those names when it isn't nil. [AuthnRequest.ResumeFormValues] has every field.
//
// The keys that this and every other signature of an SP is verified with are those of the KeyDescriptor elements of its
// metadata with use="signing" or no use, in either form that the Metadata Interoperability Profile (§2.6.1) requires a
// consumer of metadata to support: its X509Certificate elements, or when a descriptor has none a bare key in a
// ds:KeyValue with a [saml.RSAKeyValue]. When a descriptor has both, the certificate is the one used. A ds:KeyValue
// with another type of key, such as a dsig11:ECKeyValue, is not read and is passed over, as is a descriptor that only
// names its key with a KeyName. A certificate or RSAKeyValue that is there and can't be parsed fails every signed
// message of the SP instead.
//
// Each key is tried, whatever the [saml.KeyInfo] of the signature holds, so an SP may renew its certificate for the
// same key before its metadata is updated. A key in a certificate only verifies while that certificate is valid, unless
// IgnoreSigningCertificateValidityPeriod is set (see the section Expired signing certificates). A key given as a
// ds:KeyValue has no certificate, so it has no validity period. The size of either is checked (see Identity Provider:
// SP signing key policy).
//
// # NameIDPolicy
//
// A request that the assertion can't satisfy receives an InvalidNameIDPolicy status. The [NameIDProvider] of [Config]
// issues the [saml.NameID], and [DefaultNameIDProvider] is used if there is none. The metadata advertises
// [NameIDProvider.NameIDFormats], which is transient by default.
//
// A format that the request names is the only one tried. If it leaves the format open (omitted or unspecified), the
// format of the NameID in the request's [saml.Subject] is tried first, if it has one, then the formats of the SP
// metadata that the provider supports in order, then [saml.Session.NameIDFormat], then transient. The unspecified
// format of SAMLCore §8.3.1 is one of them only if the provider lists it, and is then issued like any other, from
// Session.NameID by DefaultNameIDProvider when Session.NameIDFormat is unspecified. A request that names a format other
// than unspecified is never answered with an unspecified NameID (errata E15). The 2.0 URI of unspecified, which errata
// E84 corrects to the 1.1 URI, is taken as the 1.1 URI in the policy, the SP metadata, the request Subject and the
// session.
//
// DefaultNameIDProvider issues [saml.Session.NameID] for the format in Session.NameIDFormat, and a random transient
// value, which it doesn't store, for the transient format, even when the session is transient, as the session's NameID
// would be the same for every SP (SAMLCore §8.3.8). It refuses any other format, and never issues the persistent
// format, even for a persistent session: a persistent NameID must be an opaque pseudonym for one SP or affiliation
// (SAMLCore §8.3.7), which [PersistentNameIDProvider] issues. With the default provider a request that leaves the
// format open falls back to transient. A session only needs a NameID if its own is asserted, and one with a
// [saml.NameIDFormat] but no NameID is refused; no NameID is asserted without a value.
//
// Characters: XML can't hold every string. The IdP doesn't send a message with a NameID, an attribute or anything else
// that is not valid UTF-8 or has a control character other than a tab, a line feed or a carriage return, U+FFFE or
// U+FFFF, signed or not, encrypted or not. Writing one replaces the character with U+FFFD, and two users whose names
// differ only there would be the same user to the SP. The application is responsible for what is in its [saml.Session],
// and should refuse such a name when the user is registered, as that user can't sign in to an SP that is sent the name.
//
// PersistentNameIDProvider issues persistent NameIDs and leaves every other format to its Fallback, which is
// DefaultNameIDProvider unless set, so it is the one provider to configure, and the metadata then advertises persistent
// first. It stores nothing: the identifier is the HMAC-SHA256, under Secret (32 bytes or more), of the IdP entity ID,
// the SPNameQualifier and a key of the principal, as 52 characters of lowercase base32, which survives an SP that
// compares without case. It is the same in every session, differs for each SP, and is shared by the members of an
// affiliation that name it in SPNameQualifier. NameQualifier is the IdP entity ID. The key of the principal is
// [saml.Session.PrincipalKey], or [saml.Session.SubjectID] if that is empty, or [saml.Session.UserName] if both are,
// unless Principal returns another: it must never change or be reused, so set PrincipalKey or Principal if users can be
// renamed. PrincipalKey, such as the ID of the user in a directory, doesn't change with the scope of the subject-id. A
// session without a key is refused. This provider doesn't check AllowCreate, as a derived identifier is not created by
// being issued and nothing records whether the SP has seen it. Secret can't be changed without changing every
// identifier at every SP, so keep it as long as the user directory. Call Validate at startup.
//
// [ManagedPersistentNameIDProvider] records the identifiers in [Store.PersistentNameIDStore], which it requires
// ([MemoryPersistentNameIDStore] is for tests). The first identifier of a principal is the derived one, so a store can
// be added later, and a stored identifier is issued as stored, so Secret can then be changed for identifiers created
// afterwards. It only creates an identifier when the request has AllowCreate set (SAMLCore §3.4.1.1): otherwise a
// request for persistent is answered InvalidNameIDPolicy, and one that leaves the format open falls back, unless
// IgnoreAllowCreate is set. It implements [NameIDManagementProvider]: a NewID becomes the SPProvidedID that the SP is
// asserted from then on, and after Terminate the identifier is unknown and the next one created is different (errata
// E12). Terminate from a member of an affiliation only removes that member's SPProvidedID, as the identifier is shared.
// A save is conditional on [PersistentNameIDRecord.Revision], so that requests which change an identifier at once can't
// undo each other. It implements [NameIDMappingProvider] from one persistent identifier to another. Identifiers issued
// before the store was added are recorded at the principal's next login, and can't be managed or mapped before.
// LookupNameID reads the identifier of a principal for an SP, or the one that would be created, without creating
// anything, such as to show it to an administrator.
//
// Unless the session sets a NameIDFormat other than transient or persistent, the default configuration asserts a random
// transient NameID rather than Session.NameID, as earlier versions did. If there is a [SessionParticipantProvider], the
// transient NameID last asserted to an SP in the session (with the same SPNameQualifier) is asserted to it again, so it
// is usually random once for each SP in each session, and that SP receives one [saml.LogoutRequest]. It is only
// recorded when the response is sent, so concurrent first requests to an SP may each receive their own, and that SP is
// then sent a LogoutRequest for each. Without a SessionParticipantProvider it is random for each assertion. Single
// logout by such a NameID needs a SessionParticipantProvider, because MatchesSession can only find it in a
// [SessionParticipant].
//
// SPNameQualifier may name an affiliation, which [ServiceProviderProvider] must return with a
// [saml.AffiliationDescriptor] that is unexpired and lists the SP as a member. Otherwise the request is refused. If the
// lookup fails for another reason than that the entity doesn't exist, the status is Responder.
//
// AllowCreate is passed to the provider. ManagedPersistentNameIDProvider checks it, the other shipped providers don't,
// and [Config.NameIDPolicyEnforcer] can check it, or decide differently for each SP.
//
// The encrypted format asks for an EncryptedID and for no particular identifier (errata E6), so the format is chosen as
// if it were left open, and the request is refused if the SP has no encryption key.
//
// A NameID of the entity format is asserted without NameQualifier, SPNameQualifier or SPProvidedID, which SAMLCore
// §8.3.6 requires to be omitted, even if the provider sets them. Logout matches it without them.
//
// The qualifiers are only filled in for the persistent and transient formats, which say what they mean. SAMLCore §2.2.2
// recommends to omit them with any other, such as emailAddress. An SPNameQualifier that the NameIDPolicy names is still
// asserted. For an SP that needs them anyway, set them in the [saml.NameID] that a [NameIDProvider] returns, which is
// asserted as it is.
//
// # Error statuses
//
// [saml.AuthnRequest] and [saml.LogoutRequest] validation has two stages. The first establishes the request is from a
// known SP, and a failure is an HTTP 400 and never an error status, because the response has nowhere trusted to go:
// size, XML, issuer and ID, the SP lookup, the signature (including a signed request with no Destination), the ACS or
// SLO endpoint, an AssertionConsumerServiceIndex with an AssertionConsumerServiceURL or ProtocolBinding (SAMLCore
// §3.4.1 makes them mutually exclusive), and for a LogoutRequest a missing [saml.NameID] or EncryptedID. The second is
// answered to the SP at its endpoint from metadata. A Version other than 2.0 is VersionMismatch, with
// RequestVersionTooHigh or RequestVersionTooLow if it is a version number whose major version is above or below 2, and
// none otherwise (such as 2.1 or a version that isn't a number). A request that is expired, issued in the future, past
// its NotOnOrAfter (a LogoutRequest) or has the wrong Destination is Requester with RequestDenied. The Destination of
// an AuthnRequest is only checked when [Config.WantAuthnRequestsSigned] is set or the request has one. A
// ProtocolBinding other than HTTP POST or HTTP POST "SimpleSign", or HTTP Artifact when ArtifactResolutionURL is set,
// is Responder with UnsupportedBinding, sent to the default endpoint of the metadata with a supported binding, provided
// any AssertionConsumerServiceURL of the request is listed there. A failure of [AssertionMaker] is Responder, or
// Requester with InvalidNameIDPolicy if it wraps [saml.ErrInvalidNameIDPolicy]. A failure to sign or encrypt the
// response or to render the template is Responder. An application with its own handler gets the same mapping from
// [AuthnRequest.Respondable] and WriteErrorResponse (see the section Errors), and WriteResponse wraps
// [saml.ErrResponseNotBuilt] when nothing has been written. IdP-initiated SSO has no request to answer, so its failures
// are HTTP errors.
//
// # IdP-initiated SSO
//
// [Provider.ServeIDPInitiated] takes an [IDPInitiatedRequest] with the entity ID of the SP and the RelayState. Its
// response goes to the default AssertionConsumerService of the metadata, unless the request names another by
// AssertionConsumerServiceIndex, or by AssertionConsumerServiceURL or ProtocolBinding or both, as a [saml.AuthnRequest]
// would (SAMLCore §3.4.1), for an SP with an endpoint for each tenant behind one entity ID. An endpoint that the
// request names must be in the metadata, with a binding the IdP can respond with, and secure unless
// AllowInsecureServiceProviderEndpoints is set; otherwise nothing is sent and the request fails with 400 Bad Request.
// If it names none and the metadata has no default endpoint that can be used, it fails with 500 Internal Server Error.
//
// [Provider.MakeIDPInitiatedResponse] makes the same Response without an HTTP request, for a session that the caller
// already has, such as for a token exchange, and returns the [AuthnRequestForm] that delivers it, with the same checks,
// events and session participant. It never chooses an endpoint with the HTTP-Artifact binding, as only a browser
// delivers an artifact, and the assertion states the ClientAddress of the session or no client address.
//
// # The result of a SessionProvider
//
// [SessionProvider.GetSession], and GetForcedSession, GetPassiveSession and GetECPSession of the optional interfaces,
// return a [saml.Session] and an error, and have three results. A session is asserted. No session and no error means
// that the provider completed the HTTP request itself, such as with a login page or a 401, and the IdP writes nothing
// more; for GetPassiveSession, which can't write, it means that the user can't be authenticated passively, which is
// answered with NoPassive. An error means that the provider refuses the request or failed, and wrote nothing: the IdP
// answers it with the status of the [saml.StatusError] in it, such as [saml.ErrAuthnFailed] for a disabled account, or
// with [saml.ErrServerError] for any other error, whose text is never sent, and reports it to the [saml.Observer].
// ServeIDPInitiated has no request to answer, and answers the error with its HTTP status.
//
// # ForceAuthn / IsPassive
//
// A [SessionProvider] must also implement [ForceAuthnSessionProvider] or [PassiveSessionProvider] to serve these
// requests. Otherwise they receive an AuthnFailed or NoPassive status. A provider that authenticates with a login form
// resumes the request with [AuthnRequest.ResumeFormValues], and can only answer NoPassive to a request that sets both,
// as it can't authenticate without the form. The CreateTime of a session for a request with ForceAuthn must not be before
// the IssueInstant of the request, allowing for MaxClockSkew: the user was then not authenticated for it (SAML2Int
// SDP-IDP07), and it receives the same status. The assertion states CreateTime as the AuthnInstant.
//
// # RequestedAuthnContext
//
// A request that the assertion can't satisfy receives a NoAuthnContext status. The [saml.AuthnContextEnforcer] is asked
// about the class and declaration reference of each [saml.AuthnStatement] with SatisfiesAuthnContext.
// [DefaultAssertionMaker] asserts [saml.Session.AuthnContextClassRef], [saml.Session.AuthnContextDeclRef] and
// [saml.Session.AuthenticatingAuthorities]. A session with a declaration reference and no class is stated without a
// class, and the PasswordProtectedTransport default applies only when the session sets neither. A custom
// [AssertionMaker] can state something different. The classes of SAMLAuthnCxt §3.4 are the AuthnContextClass...
// constants, and a declaration by value (AuthnContextDecl) is not supported. [saml.DefaultAuthnContextEnforcer]
// compares a requested declaration reference with the declaration reference of the statement by the same rules as a
// class, and a statement needs a class or a declaration reference to be accepted. A request that lists both kinds, or a
// kind the statement doesn't state, receives NoAuthnContext. minimum, maximum and better need
// [saml.DefaultAuthnContextEnforcer.Strength] to rank classes or declaration references, or
// [saml.DefaultAuthnContextEnforcer.ServiceProviderStrength] to rank them differently for one service provider, as the
// enforcer is told which service provider asked. Without either, minimum and maximum only match a listed value, and
// better never matches. The service provider holds an assertion to what it asked for in the same way, see Service
// Provider: ForceAuthn and RequestedAuthnContext. Set [Config.AuthnContextEnforcer] to decide differently.
//
// # Scoping and ProxyRestriction
//
// The [saml.Scoping] of a [saml.AuthnRequest] (SAMLCore §3.4.1.2) is parsed into AuthnRequest.Request.Scoping, so a
// [SessionProvider], an [AssertionMaker], an [IssuancePolicy] (req.AuthnRequest) and an [AttributeReleasePolicy] can
// log it or decide by it. The IdP authenticates principals itself and never proxies a request, which settles what the
// element means for it:
//
// ProxyCount limits how many further IdPs the request may be passed to. There are none, so any value, including 0, is
// satisfied, and ProxyCountExceeded is never returned.
//
// [saml.IDPList] is advisory, and a request whose list doesn't name the IdP is answered like any other: SPs send their
// discovery list to every IdP, and a proxy has to forward the list it was given. To refuse instead, answer from the
// SessionProvider with [saml.ErrNoSupportedIDP], as the example of [saml.IDPList.Contains] shows.
//
// GetComplete is never fetched: it is a URL from a request that needs no signature. A list that has one is incomplete,
// so IDPList.Contains returning false then says nothing.
//
// RequesterID is the chain of requesters as the sender claims it. Only decide by it for a proxy that is trusted and
// whose requests are signed.
//
// A Scoping that the schema doesn't allow (a ProxyCount that is not a non-negative integer, a second or an empty
// IDPList, a [saml.IDPEntry] without a ProviderID, an empty RequesterID or GetComplete) fails the request with an HTTP
// 400, like any request that doesn't parse. There is no limit on the number of entries other than the 24 KiB limit on
// the request, which allows a few hundred.
//
// A [saml.ProxyRestriction] (SAMLCore §2.5.1.6) limits what an SP that is itself a proxy may issue on the basis of the
// assertion it is given. It is set for each SP with IssuancePolicy, as the example of [DefaultIssuancePolicy] shows,
// and is in the [saml.Conditions] of every assertion that SP receives, from single sign-on or a query.
//
// It is deliberately not derived from the ProxyCount of the request, which counts in the other direction: a proxy that
// sends ProxyCount="0" so that the request goes no further would be told with Count="0" that it may not issue its own
// assertion either. A policy of your own that knows better for some proxy has the Scoping in req.AuthnRequest. Without
// a policy no ProxyRestriction is stated.
//
// # Request Subject
//
// The assertion must strongly match the subject the request names, or the request receives an AuthnFailed status. The
// request must name the principal with a [saml.NameID] of the same value, and the same format, qualifiers and
// SPProvidedID where it gives them. If it lists [saml.SubjectConfirmation] elements, the assertion must have a bearer
// confirmation meeting one of them, so a request that only accepts holder-of-key is refused. Set
// [Config.SubjectEnforcer] to accept another identifier for the same principal, or the confirmations of a custom
// [AssertionMaker].
//
// # Attribute release
//
// [DefaultAssertionMaker] only states the attributes that the SP requests with the [saml.RequestedAttribute] elements
// of a [saml.AttributeConsumingService] in its metadata, and states none if it requests none and signals nothing else
// (see the subject identifier requirement and release by entity category below), so the assertion only carries the
// [saml.NameID]. The service is the one named by the AttributeConsumingServiceIndex of the request, or else the default
// by SAMLMeta §2.4.4 as changed by errata E87. An index that names no service releases nothing. A requested attribute
// matches by Name, compared exactly, and a compatible NameFormat, where a missing format is unspecified (errata E89)
// and unspecified matches any format. FriendlyName is ignored, unless DefaultAttributeReleasePolicy{MatchFriendlyName:
// true} matches one that has no Name by it. If the RequestedAttribute lists values, only those values are released. An
// SP may also request the email, common name, given name, surname or user name of the user under a name of its own,
// such as email or first_name, in the basic or unspecified format, and these are omitted when the session has no value.
// Set [Config.AttributeReleasePolicy] to decide differently for each SP, for example to release attributes to an SP
// whose metadata requests none. A custom [AssertionMaker] decides for itself.
//
// # Required attributes
//
// isRequired is not acted on by default, as metadata often marks attributes as required that the service works without,
// so the SP receives an assertion without what the user lacks. With DefaultAttributeReleasePolicy{EnforceIsRequired:
// true} a request is refused unless every [saml.RequestedAttribute] of the selected service with isRequired="true" is
// released, with at least one of the values it lists if it lists any. The request is answered with a Responder status,
// and the error wraps [saml.ErrRequiredAttributeUnavailable] and names the attributes. A [saml.AttributeQuery] is
// refused when single sign-on would be, whichever attributes it names.
//
// # Release by entity category
//
// [DefaultAttributeReleasePolicy.EntityCategoryAttributes] maps an entity category of the SP metadata
// (http://macedir.org/entity-category) to the attributes that an SP in it receives, with those it requests. No category
// releases anything unless it is listed. The bundles of the REFEDS categories are built in, and the example of
// [DefaultAttributeReleasePolicy] lists two:
//
//   - [saml.EntityCategoryResearchAndScholarship], with the bundle [ResearchAndScholarshipAttributes]:
//     eduPersonPrincipalName, eduPersonTargetedID, mail, displayName, givenName, sn, eduPersonScopedAffiliation.
//   - [saml.EntityCategoryPersonalized], with the bundle [PersonalizedAccessAttributes]: subject-id, displayName,
//     givenName, sn, mail, eduPersonScopedAffiliation, eduPersonAssurance, schacHomeOrganization.
//   - [saml.EntityCategoryPseudonymous], with the bundle [PseudonymousAccessAttributes]: pairwise-id,
//     eduPersonScopedAffiliation, eduPersonAssurance, schacHomeOrganization.
//   - [saml.EntityCategoryAnonymous], with the bundle [AnonymousAccessAttributes]: eduPersonScopedAffiliation,
//     schacHomeOrganization.
//
// Each bundle is a slice of attribute names (urn:oid: names, and the two subject identifiers, in the uri format) that
// selects among what the session can state, so an attribute the session lacks is left out. A bundle can be changed, and
// any other category given one; an entry matches as a [saml.RequestedAttribute] does, and releases only the values it
// lists if it lists any. mail, givenName, sn, eduPersonPrincipalName and eduPersonScopedAffiliation are the fields of
// the [saml.Session], displayName is [saml.Session.UserDisplayName], and eduPersonAssurance, schacHomeOrganization and
// eduPersonTargetedID are stated when [saml.Session.CustomAttributes] has an attribute of that name
// ([saml.EduPersonAssuranceAttributeName] and the others). A session with no EduPersonPrincipalName is stated with its
// email address as the eduPersonPrincipalName, so set it before enabling Research and Scholarship if an email address
// can pass to another user. An SP in several listed categories receives the attributes of each. The Code of Conduct
// categories have no bundle: they ask for what the SP requests and needs, which is the default. An entity category is
// only worth what the source of the metadata is, so list one only when the metadata comes from a registrar that is
// trusted to assign it, such as a verified aggregate, or set EntityCategoryTrust, which is asked for each SP whether
// its categories count. Claiming support for a category in the IdP metadata is separate, see
// [MetadataInfo.EntityAttributes].
//
// # Subject identifier attributes
//
// The subject-id and pairwise-id attributes of the SAML V2.0 Subject Identifier Attributes Profile are candidates for
// release like any other, for single sign-on and a [saml.AttributeQuery], so with the default policy an SP receives one
// only if its metadata requests it by name (urn:oasis:names:tc:SAML:attribute:subject-id,
// urn:oasis:names:tc:SAML:attribute:pairwise-id), requires it with subject-id:req, or puts it in an entity category
// whose bundle holds it, see below. subject-id is [saml.Session.SubjectID]. pairwise-id comes from a [NameIDProvider]
// that is a [PairwiseIDProvider]: [PersistentNameIDProvider] with a [saml.Scope] states the identifier it derives for
// the SP, which is the value of the persistent NameID it issues to that SP, followed by @ and the scope. It is always
// derived, so it changes with Secret and not with Terminate. Both values must be uniqueID@scope with the characters and
// lengths of the profile ([ValidateSubjectIdentifier]): a Session.SubjectID that isn't is left out and reported to the
// [saml.Observer], and an invalid pairwise-id or Scope fails the request. The IdP metadata lists that Scope, and those
// of Config.MetadataInfo.Scopes, as shibmd:Scope.
//
// # Subject identifier requirement
//
// [DefaultAttributeReleasePolicy] honours the subject-id:req entity attribute of SP metadata
// ([saml.EntityDescriptor.SubjectIDRequirement]), as SDP-IDP15 of SAML2Int requires, for single sign-on and a
// [saml.AttributeQuery]. An SP that signals subject-id or pairwise-id receives that attribute, one that signals any
// receives the pairwise-id if the IdP has one for the user and otherwise the subject-id, and one that signals none
// receives neither. It needs no [saml.RequestedAttribute] or [saml.AttributeConsumingService] for this. The requirement
// alone decides between the two attributes, so the other is withheld even if the SP requests it by name or a category
// bundle holds it. An SP that signals nothing, more than one value, or a value the profile doesn't define, receives the
// two attributes like any other: only if it requests them or a listed category releases them (SDP-IDP17). If the
// identifier that is required can't be stated, because there is no [saml.Session.SubjectID] or no [PairwiseIDProvider],
// the assertion is made without it and that is reported to the [saml.Observer]; with
// DefaultAttributeReleasePolicy{EnforceSubjectIDRequirement: true} the request is refused with a Responder status and
// an error that wraps [saml.ErrRequiredAttributeUnavailable] (SDP-IDP16 allows either). An [AttributeReleasePolicy] is
// now given every candidate for an AttributeQuery, not only those the query names, and what it returns is narrowed to
// the query.
//
// # Client address
//
// Assertions state the IP address of the HTTP request. Behind a proxy that is the proxy's address, so the
// [SessionProvider] should set [saml.Session.ClientAddress] to the address of the user.
//
// # Assertion lifetime
//
// An assertion is valid from MaxClockSkew before it is made until [Config.AssertionLifetime] after, which defaults to
// MaxIssueDelay and sets both the [saml.Conditions] and the bearer [saml.SubjectConfirmationData] NotOnOrAfter. It is
// independent of [Config.MaxAuthnRequestAge], the oldest [saml.AuthnRequest] accepted, which also defaults to
// MaxIssueDelay. A [saml.LogoutRequest] older than MaxIssueDelay is refused, and so is one that is past its
// NotOnOrAfter. MaxIssueDelay is a setting of [Config] and of [authelia.com/provider/saml/samlsp.Config] each, and
// defaults to [saml.DefaultMaxIssueDelay], 90 seconds.
//
// # Clock
//
// [saml.Clock], a setting of [Config] and of [authelia.com/provider/saml/samlsp.Config] each, gives the time of what
// the provider issues and the time at which what it receives must be valid, the certificates of signatures included. It
// defaults to the clock of the system. [saml.FixedClock] is a Clock that stands still, for tests and to verify a
// message as of a given time. The replay and artifact stores that a provider makes for itself follow its Clock, and so does
// a [saml.MemoryReplayStore] that is set on it without a Clock. Any other store that is set on it keeps its own: give a
// [MemoryArtifactStore] the same Clock. If the clock of a [saml.ReplayStore] is ahead of that of the provider, the store forgets a message that the provider
// still accepts, and the message can be replayed. [saml.MetadataVerifier] and the metadata resolvers have a Clock too,
// and a Verifier without one uses that of its resolver. middleware.Options.Clock also sets the time of the session and
// tracked request tokens.
//
// # Clock skew
//
// MaxClockSkew, a setting of [Config] and of [authelia.com/provider/saml/samlsp.Config] each, is how far the clock of
// another party may be behind or ahead, and is allowed for in the same way wherever a time that another party stated is
// checked, by the IdP and by the SP (SAML2Int SDP-G01). A time is valid from MaxClockSkew before its NotBefore,
// inclusive, until MaxClockSkew after its NotOnOrAfter, exclusive. An IssueInstant with a maximum age is the validity
// period from the IssueInstant to the maximum age after it, so a message is accepted from MaxClockSkew before its
// IssueInstant until MaxIssueDelay (or MaxAuthnRequestAge) and MaxClockSkew after it: with the defaults, a
// [saml.AuthnRequest] is accepted for four and a half minutes after it was issued, where it was 90 seconds, and the SP
// now refuses a [saml.Response] or an assertion whose IssueInstant is more than MaxClockSkew in the future. A
// validUntil of metadata has passed MaxClockSkew after it, and is too far ahead when it is more than MaxValidity and
// MaxClockSkew ahead. The ID of a request stays in the [saml.ReplayStore] for MaxClockSkew longer than the request is
// accepted. MaxClockSkew defaults to three minutes. SDP-G01 requires between three and five, and the value is not held
// to that: a negative one makes every check exact, and a deployment may need more, but outside the range it is outside
// the profile. [saml.MetadataVerifier] and [ServiceProviderMetadataResolverOptions] have a MaxClockSkew of their own,
// for the clock of whoever publishes the metadata, with the same default; a Verifier of a resolver that sets none uses
// that of the resolver. The validity of an X.509 certificate is not a time of this kind, and is checked as before.
//
// # SessionNotOnOrAfter
//
// Only stated when [Config.IncludeSessionNotOnOrAfter] is set, as [saml.Session.ExpireTime], and omitted if that is
// zero. An SP that honours it ends its session when the IdP's ends. With it set, [DefaultAssertionMaker] refuses a
// session that has already expired. samlsp/middleware honours it by default, and ends its session no later, unless
// IgnoreSessionNotOnOrAfter of middleware.Options or middleware.JWTSessionCodec is set.
//
// # Errors
//
// Every failure of the IdP is a *StatusError, which is shaped like the RFC6749Error of authelia.com/provider/oauth2 and
// built around the [saml.Status] of SAMLCore §3.2.2. [AuthnRequest.WriteErrorResponse] sends one as a signed SAML
// [saml.Response] once the ACS has been validated, and [saml.Subject], [saml.NameIDPolicy], ForceAuthn, IsPassive and
// [saml.RequestedAuthnContext] refusals use it.
//
// What it carries: ErrorField (a stable name such as request_denied, for [errors.Is] and for logs, which is never
// sent), TopLevelField and SecondLevelField (the status codes), StatusMessageField, StatusDetailField, DebugField,
// HTTPStatusField and a cause. The package has an error for each failure it reports ([saml.ErrRequestDenied],
// [saml.ErrRequestNotCurrent], [saml.ErrReplayed], [saml.ErrUnknownServiceProvider], [saml.ErrInvalidSignature],
// [saml.ErrSignatureRequired], [saml.ErrNoResponseEndpoint], [saml.ErrMalformedRequest], [saml.ErrDestinationMismatch],
// [saml.ErrUnsupportedBinding], [saml.ErrInvalidNameIDPolicy], [saml.ErrUnknownPrincipal], [saml.ErrAuthnFailed],
// [saml.ErrNoPassive], [saml.ErrNoAuthnContext], [saml.ErrRequestVersionTooHigh] and the rest, see status_error.go).
// They are never changed: the With methods (WithDebugf, WithWrap, WithStatusMessage, WithStatusDetail, WithSecondLevel,
// WithHTTPStatus) return a copy, and [errors.Is] matches by name, so a copy is still that error. Many of them share
// Requester with RequestDenied, which is why the name and not the codes tells them apart. [saml.ToStatusError] makes
// any other error [saml.ErrServerError], which is Responder and HTTP 500, with the error as its cause.
// [saml.NewStatusError] makes one of your own, whose second-level code may be any absolute URI. The example of
// [saml.StatusError.WithDebugf] makes one.
//
// HTTP or SAML is decided by the request, not by the error. A request that fails before the SP is found, its signature
// verified and the endpoint for the response chosen from its metadata must never be answered with a SAML response: it
// gets [saml.StatusError.HTTPStatus]. One that fails later gets a signed response with the status of the error. The
// same error can occur on either side, so an application with its own handler asks the request, as the example of
// [AuthnRequest.Respondable] shows.
//
// ServeSSO, ServeSLO, ServeManageNameID and ServeECP do this. The HTTP answer is the status text alone; set
// [Config.HTTPErrorHandler] to render your own page. On the SOAP binding the response goes back on the connection of
// the request, and SAMLBind §3.2.3.3 has a SAML processing error answered with a status and a SOAP fault kept for
// errors of SOAP itself, so every SAML message is answered: with the status codes alone until the requester is verified
// (so that unknown_service_provider and invalid_signature are the same answer), and with everything once it is. An
// artifact that isn't resolved is Success with no message, as before.
//
// Only the debug message holds text of the other party. The status codes, the [saml.StatusMessage] and the
// [saml.StatusDetail] are text that the package or the application chose: there is no WithStatusMessagef, and
// WithStatusMessage must be given constant text. Entity IDs, IDs, URLs and the text of parser errors go in WithDebugf.
// Error() is the name and the StatusMessage, and never the debug message.
//
// ExposeDebug: off by default. With [Config.ExposeDebug] the debug message is added to the response as <Debug
// xmlns="urn:authelia:saml:2.0:status-detail"> in the StatusDetail, and the StatusMessage stays the constant text. The
// response is signed by the IdP and carried by the browser of the user, so this lets whoever can send a request have
// text of their choosing signed by the IdP. It is for setting up an SP, not for production. It is never added for a
// requester that isn't established.
//
// StatusDetail: WithStatusDetail adds copies of your elements. Each must be in a namespace that it declares itself, as
// it is placed in a signed document with other prefixes; one that isn't is left out and reported, and
// [saml.StatusError.Validate] refuses it.
//
// A status that is received is untrusted. [saml.StatusErrorFromStatus] makes the error for the status of another party:
// its codes become TopLevelField and SecondLevelField, and its StatusMessage and StatusDetail go in the debug message.
// It matches [saml.ErrReceivedStatus]. SendManageNameIDRequest returns it, a session participant that answers a
// [saml.LogoutRequest] with an error is reported with it, and on the SP side it is the PrivateErr of the
// [authelia.com/provider/saml/samlsp.InvalidResponseError] for a Response that is not a success, which [errors.As]
// finds, as the example of StatusErrorFromStatus shows.
//
// Why the SP refuses a response can be told with [errors.Is] too. samlsp.InvalidResponseError, which ParseResponse and
// the validation of a [saml.LogoutResponse] return, wraps a [saml.StatusError] for every failure: ErrInvalidSignature,
// ErrSignatureRequired, [saml.ErrIssuerMismatch], ErrDestinationMismatch, [saml.ErrInResponseToMismatch],
// [saml.ErrResponseExpired], [saml.ErrResponseNotYetValid], [saml.ErrAudienceMismatch], [saml.ErrAuthnContextMismatch],
// [saml.ErrNameIDPolicyNotMet], [saml.ErrAuthnTooOld], [saml.ErrAssertedSessionExpired], [saml.ErrDecryptionFailed],
// ErrReplayed, [saml.ErrArtifactResolution], ErrMalformedRequest, [saml.ErrInvalidResponse], and ErrServerError for the
// configuration of the SP. The codes of these are not those of the IdP, so check for ErrReceivedStatus first, as above.
// Error() still says nothing of the reason, and neither should the page that the user gets.
//
// [saml.ErrCertificateNotCurrent] comes with ErrInvalidSignature if the signature is of a trusted certificate that is
// outside its validity period.
//
// [saml.ErrUntrustedCertificate] comes with it if the message names a certificate that isn't trusted, as it does after
// the IdP has changed its key. Nothing has authenticated that certificate and anyone can cause the error: it is a hint
// to look at the metadata, and never a reason to trust the certificate or to load it from the message.
//
// Neither comes with a signature that an [authelia.com/provider/saml/samlsp.SignatureVerifier] refuses, whose own error
// is in the chain instead.
//
// # Observer
//
// The package logs nothing. [Config.Observer] receives a [saml.Event] for each operation that completes, whether it
// succeeds or fails, which makes it the audit trail, and for each thing that goes wrong without failing one. If it is
// nil the events are logged with [slog.Default], so a failure is never silent. An Observer that is set replaces that
// one: [saml.Observers] combines several, such as a [saml.SlogObserver] for the log and one for telemetry.
//
// Operations: [saml.Observer.StartOperation] is called when a [saml.Operation] starts, which is each request at a Serve
// handler, StartLogout, FinishParallelLogout, MakeIDPInitiatedResponse and each refresh of a source of metadata.
// Everything within it is done with the context that it returns, the calls of the storage and of the hooks of the
// application included, and the function that it returns is given the [saml.OperationResult] at the end, also if the
// operation panics. That is enough for spans and durations, which package [authelia.com/provider/saml/otel], a module
// of its own, makes with OpenTelemetry.
//
// Event: Kind (sso, idp_initiated_sso, ecp, logout, logout_propagation, artifact_resolve, attribute_query, authn_query,
// assertion_id_request, name_id_management, name_id_mapping, metadata, metadata_refresh, and the warnings
// algorithm_fallback, session_termination, attribute_release, principal_unidentified, store, metadata_expired,
// status_detail), [saml.Outcome] (success, warning, failure), Err (a *StatusError),
// [authelia.com/provider/saml/samlsp.Provider], Verified, RequestID, SigningKeyID, Subject, NameIDFormat, SessionIndex,
// MetadataSource and Time. The context is that of the HTTP request. Verified says whether the message was authenticated
// as one of that SP: until it is, and for a [saml.AuthnRequest] that isn't signed, samlsp.Provider is the [saml.Issuer]
// that somebody sent.
//
// Audit record of an assertion: an sso, idp_initiated_sso or ecp event has the [saml.Event.Subject], which is the
// [saml.Session.UserName] of the principal, once the [SessionProvider] has given the session, so that a request refused
// after that says who it was for. A success also has the [saml.Event.NameIDFormat] and [saml.Event.SessionIndex] of the
// assertion that was issued, as it was made and before any part of it was encrypted, so the event that proves the
// issuance is enough for an audit line of who was asserted to which SP, together with samlsp.Provider, RequestID and
// SigningKeyID. The value of the NameID is not in the event, as a persistent or transient one is a secret shared with
// the SP. Subject is personal data, and the default observer logs it with each success at the level of information.
//
// Not every outcome is an error. A logout that is answered with Success and PartialLogout, and an artifact that is
// answered with Success and no message, are results. They are reported with warning, and are never a [saml.StatusError]
// that is returned. A request that the [SessionProvider] answers itself, such as with a login form, is not finished and
// reports nothing. One that it refuses by returning an error is reported as a failure of the operation.
//
// Logging: StatusError and Event implement [slog.LogValuer] (a group with stable keys: error, top_level, second_level,
// status_message, http_status, debug, cause) and have Fields(), the same as a map, for a logger such as logrus. The
// example of [saml.ObserverFunc] logs each event with log/slog. %v prints the name and the message, and %+v prints one
// line with the codes, the debug message and the cause, quoted with [strconv.Quote], so that a line break or an escape
// sequence in a request can't forge a log line. The values of LogValue and Fields are not escaped, as the handler or
// the formatter does that.
//
// [ServiceProviderMetadataResolverOptions.Observer] receives a metadata_refresh failure for each refresh in the
// background that fails, with the URL or the file of the source as [saml.Event.MetadataSource], and the SP as
// samlsp.Provider if the source had only that one. [saml.RecordingObserver] keeps the events, for tests.
// middleware.DefaultOnError logs with [slog.Default].
//
// # Message tracing
//
// [Config.MessageObserver] is shown each SAML message that the IdP receives from or sends to an SP, as XML, which is
// what an administrator needs to find out why an SP and the IdP don't agree and what the [saml.Observer] never shows.
// It is nil by default, and then nothing is serialized for it. A [saml.MessageTrace] has the Direction (received or
// sent), the Binding, the [authelia.com/provider/saml/samlsp.Provider], the Name, ID and InResponseTo of the root
// element, and the XML: a received message as it was decoded from the binding, before it was parsed or verified, so
// that one which is then refused is seen too, and a sent one as it was signed, before it was encoded. On the SOAP
// binding it is the content of the Body. The samlsp.Provider of a received message is its [saml.Issuer] as read, which
// is untrusted. A sent [saml.Response] of SSO or of a [saml.AttributeQuery] or [saml.AuthnQuery] that carries an
// assertion also has [Assertion]: the assertion with each part in plaintext and without its signature, since in the XML
// it, its [saml.NameID] or its attributes may be encrypted to the SP. A Response of SSO is traced only when it is
// published, so one that PublishResponse refuses is never seen. Every profile is traced: SSO on each binding and ECP,
// logout on the front and back channels, artifact resolution, the queries, the URI binding and name identifier
// management and mapping. The context is that of the HTTP request, so a trace can be matched to its [saml.Event].
//
// The messages hold the personal data of users, and with Assertion whatever is encrypted for the SP, so this is for
// troubleshooting and not for an audit trail, which is what the Observer is for. The example of
// [saml.MessageObserverFunc] logs each message with log/slog.
//
// # Replay detection
//
// The ID of every [saml.AuthnRequest] that is answered for a session, and of every verified [saml.LogoutRequest] and
// [saml.ManageNameIDRequest] on any binding, [saml.AttributeQuery], [saml.AuthnQuery], [saml.AssertionIDRequest] and
// [saml.NameIDMappingRequest], is recorded in [Store.ReplayStore] until the request expires, and a request presented
// again is answered with Requester and RequestDenied. A request that a login form re-presents is not a replay. The
// default store is a bounded [saml.MemoryReplayStore] that is private to the process, so an IdP which runs as several
// instances must set a [saml.ReplayStore] they share, and the same MaxClockSkew on each. If the store fails or is full
// the request is refused. A [saml.AuthnRequest] need not be signed, so a user can make any number of them: the default
// store holds at most [saml.MemoryReplayStore.PrincipalLimit] for one user, whose requests alone are refused past it.
// Of the other requests, which a service provider signs, and the artifacts that it resolves, it holds at most
// [saml.MemoryReplayStore.ServiceProviderLimit] for one service provider, a quarter of its capacity by default. A store
// of your own that has a fixed capacity should implement [PrincipalReplayStore] and [ServiceProviderReplayStore] to do
// the same.
//
// This library is responsible for counting the requests of each user and refusing those past the limit. The application
// is responsible for saying who the user is, in the [saml.Session] that its [SessionProvider] returns. The library
// counts by the first of [saml.Session.PrincipalKey], [saml.Session.SubjectID], [saml.Session.UserName],
// [saml.Session.NameID] and [saml.Session.ID] that is set, so the application must make sure that this one is the same
// each time the user logs in, and is not shared with another user. PrincipalKey is the one to set for this. The library
// can't tell whether the value is stable, and doesn't report one that isn't: with only an ID or a transient NameID
// every login has a limit of its own, and a Session that sets none of them has no limit. The library doesn't limit how
// often a user logs in or how many requests an endpoint receives, which is also left to the application.
//
// # Encrypt Assertion
//
// The algorithms are negotiated from the [saml.EncryptionMethod] elements of the SP's encryption key, as the Metadata
// Profile for Algorithm Support §2.5 requires. For content encryption and for key transport separately, the first
// algorithm the SP lists that the IdP allows is used, except that AES-GCM goes before AES-CBC whichever is listed
// first, as CBC doesn't protect the integrity of what it encrypts (errata E93). If the SP lists algorithms of that type
// but none the IdP allows, the assertion is not sent. Content encryption may use AES-128/192/256-CBC and
// AES-128/192/256-GCM, and key transport RSA-OAEP-MGF1P or XML Encryption 1.1 RSA-OAEP, with the SHA-1, SHA-256, SHA-384 or SHA-512 digest and MGF1
// hash the SP names in ds:DigestMethod and xenc11:MGF. SHA-384 is written with the identifier the SP names,
// xmldsig-more#sha384 (RFC 9231 §2.1.3) or xmlenc#sha384 (XML Encryption 1.1 §5.8.3). An SP that lists nothing of a
// type receives the first the IdP allows, which is AES-128-GCM and RSA-OAEP-MGF1P with SHA-1 by default, as SAML2Int
// SDP-ALG01 requires. An SP that can only decrypt CBC must list it in the EncryptionMethod elements of its key, or the
// [IssuancePolicy] must name it for that SP (see the section Issuance for each service provider). Set
// [Config.ContentEncryptionMethods], KeyTransportMethods and KeyTransportDigestMethods to restrict or reorder them for
// every SP; without them GCM comes before CBC. 3DES, RSA PKCS#1 v1.5, Diffie-Hellman key agreement and an OAEP label
// (OAEPparams) are never used, and algorithms the IdP doesn't recognise as any type are ignored. SAMLConformance §4.2
// lists 3DES and RSA PKCS#1 v1.5 as mandatory to implement, but they are refused on purpose: 3DES is deprecated (NIST
// SP 800-131A), and RSA PKCS#1 v1.5 key transport is open to padding oracle attacks at the SP, so an SP that only lists
// them can't be sent an encrypted assertion.
//
// Elliptic curve keys: an SP whose encryption key is on P-256, P-384 or P-521 is encrypted to by the ephemeral-static
// ECDH-ES of XML Encryption 1.1 §5.6.4: a new key pair is made for each message, the key that is agreed with it is
// derived with ConcatKDF and SHA-256 (§5.4.1), and it wraps the content encryption key with AES Key Wrap (RFC 3394).
// The EncryptedKey holds an AgreementMethod with the new public key as a dsig11:ECKeyValue in its OriginatorKeyInfo,
// and the key of the SP in its RecipientKeyInfo in the form the metadata gave it. The content encryption is negotiated
// as for RSA. ECDH-ES and the RSA key transports are one type of algorithm (Metadata Profile for Algorithm Support
// §2.3), so an elliptic curve key whose EncryptionMethod elements list a key transport but not ECDH-ES is not encrypted
// to, and key wrap is its own type: the first of kw-aes256, kw-aes192 and kw-aes128 that the SP lists and
// [Config.KeyWrapMethods] allows is used, or the first that it allows, kw-aes256 by default, if the SP lists none.
// KeyTransportMethods and KeyTransportDigestMethods don't apply to it. ConcatKDF names the key wrap in its AlgorithmID
// and neither party. What the IdP encrypts this way is decrypted by xmlsec1 1.3.13 on every curve and key wrap, and it
// decrypts what xmlsec1 encrypts. xmlenc.ECDHES is the encrypter, and the xmlenc.AESKeyWrap decrypters accept the
// private key of the recipient.
//
// # ML-KEM encryption
//
// The IdP encrypts to an SP that registered an ML-KEM-768 or ML-KEM-1024 key (FIPS 203) with that key. There is no
// option to turn on: the key in the metadata of the SP is what asks for it, and nothing changes for any other SP whose
// keys can be read. The KeyDescriptor gives the key as a dsig11:DEREncodedKeyValue or a certificate (RFC 9935). Of
// several keys with the same use the first ML-KEM key is chosen, before an RSA or elliptic curve key wherever that is,
// and an ML-KEM key that can't be read fails the login rather than being passed over for another. So does any
// DEREncodedKeyValue that is not base64 or not a public key in DER, as it may have been one, unless it is beside a
// certificate or an RSAKeyValue in the same KeyDescriptor, which is then what is read. It is up to the SP to register
// keys that can be read. An RSA or elliptic curve key beside it is only of use to an IdP that doesn't support ML-KEM.
// ML-KEM-512 isn't supported, and is passed over like any other key that can't be encrypted to: if the SP has no other
// key it is sent nothing, and never plaintext.
//
// This is experimental, and interoperates with github.com/crewjam/saml and probably nothing else. The identifiers are
// from an Internet-Draft, draft-eastlake-rfc9231bis-xmlsec-uris-12 (§3.6.9), which doesn't say how a message describes
// the way that the content encryption key is made. xmlenc.MLKEM documents what is written here. It will follow the
// draft if that comes to define this, without support for what it does now. Unlike with RSA and ECDH-ES, no random
// content encryption key is wrapped: the draft has the key be derived from the shared secret of ML-KEM, which is new
// for each message. Nor does the EncryptedKey identify the key of the SP, so an SP with several has to try each. The
// key exchange is ML-KEM alone and not a hybrid with an elliptic curve, so it is up to the SP to register such a key
// only if that is acceptable to it. It protects the content of the assertion only: whether the TLS connections of the
// IdP and the SP use a post-quantum key exchange is up to the application.
//
// The content is always encrypted with AES-256-GCM. If the EncryptionMethod elements of the ML-KEM key list algorithms
// of either type but not those used, the assertion is not sent. [Config.KeyTransportMethods] and
// ContentEncryptionMethods restrict ML-KEM too: with a list that lacks it or AES-256-GCM, an ML-KEM key is passed over
// for another key of the SP. So it is when the [Issuance] names other algorithms. Only the IdP encrypts with ML-KEM.
// Neither it nor an [authelia.com/provider/saml/samlsp.Provider] decrypts it, so neither publishes such a key.
//
// # EncryptedID and EncryptedAttribute
//
// The [saml.NameID] of an assertion is sent as an EncryptedID when the [saml.NameIDPolicy] has the encrypted format, or
// when [Config.ElementEncryptionPolicy] requires it for the SP, and that policy also chooses the attributes sent as
// EncryptedAttribute. [DefaultElementEncryptionPolicy] lists the SPs for either, and encrypts nothing by default. They
// are encrypted before the assertion is signed (SAMLCore §6.2), to the key and with the algorithms that Identity
// Provider: Encrypt Assertion describes, and the assertion is still encrypted as a whole afterwards. If one can't be
// encrypted, no assertion is sent. A [saml.LogoutRequest] may identify the principal with an EncryptedID on any
// binding, which is decrypted with the encryption key of the IdP after the signature is verified (see Identity
// Provider: Encryption key and its rollover). The metadata lists an encryption key only when the IdP has one, with the
// algorithms the IdP allows and GCM first. One that can't be decrypted is answered like a NameID which names no
// session, with Success, so that the answer says nothing about the ciphertext, and the reason is only reported to the
// [saml.Observer] ([LogoutRequest.Unidentified]). An SP that was sent an EncryptedID is sent one again in the
// LogoutRequest of a propagated logout, and is skipped if it can no longer be encrypted to. An EncryptedID is accepted
// wherever a NameID is, as SAMLConformance §3.4 requires: in a LogoutRequest, a [saml.ManageNameIDRequest], a
// [saml.NameIDMappingRequest], and the [saml.Subject] of a [saml.AuthnRequest] or of a query. One in an AuthnRequest is
// only decrypted when the request is signed, as SAMLCore §6.2 has the SP encrypt and then sign and errata E93 has the
// receiver require the integrity of a ciphertext before it acts on it, so an unsigned one is answered
// Requester/RequestUnsupported. So is one in the Subject of an AuthnRequest or a query from an SP with no encryption
// key, as the identifier is sent back encrypted. A BaseID is answered the same way, as SAMLCore defines no concrete
// type of it that an IdP could act on. The answer to a query is made like any other assertion, so its NameID and
// attributes are encrypted when the policy says so, and [AssertionStore] is given the assertion as it was signed, with
// those parts encrypted.
//
// # Name Identifier Management
//
// [Provider.ServeManageNameID] handles a [saml.ManageNameIDRequest] from an SP on the HTTP Redirect or HTTP POST
// binding at [Config.ManageNameIDURL], and ServeSOAPManageNameID on the SOAP binding at SOAPManageNameIDURL, and answer
// with a signed [saml.ManageNameIDResponse] (SAMLProfiles §4.5). The request must be signed on every binding, except
// that on SOAP it may instead be authenticated by the binding, as for a [saml.LogoutRequest] over SOAP. The metadata
// lists the services, and they are served, only when [Config.NameIDProvider] implements [NameIDManagementProvider],
// which stores the SPProvidedID of a NewID or NewEncryptedID and ends the use of an identifier on Terminate; otherwise
// a request is answered Responder/RequestUnsupported. No session is ended (errata E8). A request that was already
// answered is a replay, and is answered Requester/RequestDenied, so that an older request can't undo a later change.
//
// An identifier that the provider doesn't recognize is answered Requester/UnknownPrincipal, and so are a transient
// identifier (errata E12), one of another SP, and an EncryptedID that can't be decrypted, which is not told apart. For
// those the provider is not called at all: SetSPProvidedID and TerminateNameID are only ever given an identifier that
// the SP sent and may use.
//
// Once an SP has registered a NewID, it is the SPProvidedID of the identifier (SAMLCore §3.6.3, §8.3.7). The IdP asks
// [NameIDManagementProvider.SPProvidedID] for it when it handles a logout, so sessions that were established before
// follow the change without their [SessionParticipant] records being rewritten: a [saml.LogoutRequest] from the SP
// which carries the registered SPProvidedID finds them, and a LogoutRequest that is propagated to the SP carries it.
// After Terminate the sessions remain (errata E8) and are matched and propagated with the identifier they were
// established with, without the SPProvidedID.
//
// A NewEncryptedID must be encrypted with a block cipher in GCM mode, which the IdP metadata lists first.
//
// [Provider.SendManageNameIDRequest] tells an SP that the IdP changed or retired an identifier, over SOAP only, with
// HTTPClient. SAMLConformance §2 also requires the IdP to send it over HTTP Redirect, which isn't supported. It is for
// the application to call. The IdP doesn't send the request through the browser, and accepts no ManageNameIDResponse
// there. HTTP Artifact is not supported.
//
// # Name Identifier Mapping
//
// [Provider.ServeNameIDMapping] handles a [saml.NameIDMappingRequest], signed or authenticated by the binding as for a
// [saml.LogoutRequest] over SOAP, on the SOAP binding at [Config.NameIDMappingURL] (SAMLProfiles §7). The request may
// name the principal with a [saml.NameID] or an EncryptedID. The metadata lists it when [Config.NameIDProvider]
// implements [NameIDMappingProvider] and [Config.NameIDMappingPolicy] is set. Without a policy every request is
// refused: [DefaultNameIDMappingPolicy] lists, for each requester, the SPs whose identifiers it may obtain. A request
// that was already answered is a replay, and is answered Requester/RequestDenied.
//
// The mapped identifier is always an EncryptedID that is encrypted to the SP it is for, the one that the
// SPNameQualifier of the [saml.NameIDPolicy] names, so a requester can pass it on and can't read it. There is no option
// to return it in plaintext, or inside an assertion (SAMLProfiles §7.4.2.1).
//
// A target that is unknown, not allowed, or has no usable encryption key is answered Requester/InvalidNameIDPolicy
// without telling which, and an unknown principal Requester/UnknownPrincipal. A response with an error status holds an
// empty NameID, as the schema requires an identifier.
//
// A BaseID, and an affiliation as the target, are not supported.
//
// # Metadata
//
// [Provider.ServeMetadata] serves the metadata from SignedMetadata, whose [saml.EntityDescriptor] has a random ID and
// an enveloped signature by the first of [Config.SigningKeys] that signs, which refers to it, as the first child
// (SAMLMeta §3). It is signed for each request, and isn't cached. [saml.Metadata] returns it unsigned.
//
// [saml.MetadataVerifier.Verify] verifies the signature of an EntityDescriptor or [saml.EntitiesDescriptor] before it
// is parsed, for metadata from a source that doesn't authenticate it, such as the aggregate of a federation. The root
// element must have an ID and a signature as its child with a single reference to it (SAMLMeta §3.1.2), by a key of one
// of [saml.MetadataVerifier.Certificates], whatever certificate the metadata holds for that key. The configured
// certificate must be within its validity period, and there is no setting to ignore that, because nothing else bounds
// how long it is trusted. Signatures within the root are ignored. Only the XML that Verify returns is authenticated, so
// it is what must be parsed.
//
// Metadata whose validUntil has passed is refused. [saml.MetadataVerifier.MaxValidity] also refuses metadata with no
// validUntil, or one further in the future, so that old metadata with a withdrawn key can't be replayed (Metadata
// Interoperability Profile §2.7).
//
// The metadata that a [ServiceProviderProvider] returns must have the exact entity ID that was asked for (SAMLCore
// §1.3.1). The IdP takes the SP for unknown otherwise, and reports a [saml.EventMetadataMismatch] to the
// [saml.Observer].
//
// XML with a DOCTYPE or a second root element is refused, in metadata and in messages (SAML2Int SDP-G03).
//
// The signatures of metadata are not kept when it is parsed, as they would not verify once it is marshalled again.
//
// Extensions: [saml.Extensions] on an EntityDescriptor, an EntitiesDescriptor, every role descriptor, a
// [saml.Organization] and a [saml.ContactPerson] has typed fields for mdui:UIInfo and mdui:DiscoHints (Metadata
// Extensions for Login and Discovery User Interface), mdattr:EntityAttributes (Metadata Extension for Entity
// Attributes), shibmd:Scope, and mdrpi:RegistrationInfo and mdrpi:PublicationInfo (Metadata Extensions for Registration
// and Publication Information). Any other extension is kept in [saml.Extensions.Other] with its attributes, text and
// children, so metadata that is parsed and marshalled again keeps it. They are marshalled with their conventional
// prefixes, the typed ones first. Not kept: a saml:Assertion in [saml.EntityAttributes], the order of text and elements
// in an unknown extension that mixes them, and the namespace of a prefix inside a value. Unmarshalling an
// EntitiesDescriptor doesn't pass its entity attributes on to the entities in it; [saml.ParseServiceProvidersMetadata]
// does, as described below.
//
// What the IdP publishes: [Config.MetadataInfo] holds what a federation and the SAML V2.0 Deployment Profile for
// Federation Interoperability (SAML2Int) ask of IdP metadata, and nothing of it is published by default:
//
//   - [MetadataInfo.UIInfo]: published as mdui:UIInfo in the [saml.IDPSSODescriptor] (SDP-MD09, SDP-MD10).
//   - [MetadataInfo.DiscoHints]: published as mdui:DiscoHints in the IDPSSODescriptor.
//   - [MetadataInfo.Organization]: published as Organization of the EntityDescriptor.
//   - [MetadataInfo.ContactPeople]: published as ContactPerson of the EntityDescriptor (SDP-MD11).
//   - [MetadataInfo.ErrorURL]: published as errorURL of the IDPSSODescriptor (SDP-MD12).
//   - [MetadataInfo.Scopes]: published as shibmd:Scope in the IDPSSODescriptor and [saml.AttributeAuthorityDescriptor],
//     regexp="false" (SDP-IDP14).
//   - [MetadataInfo.EntityAttributes]: published as mdattr:EntityAttributes of the EntityDescriptor.
//
// EntityAttributes is where the IdP claims the entity categories it supports
// ([saml.EntityCategorySupportAttributeName]) or a certification such as Sirtfi
// ([saml.AssuranceCertificationAttributeName], [saml.AssuranceCertificationSIRTFI]), whose security contact is a
// ContactPerson with ContactType other and REFEDSContactType [saml.REFEDSSecurityContactType]. The scope of a
// [PersistentNameIDProvider], or of any [NameIDProvider] that is a [SubjectIdentifierScopeProvider], is published
// without being listed; the scopes of [saml.Session.SubjectID] and of other scoped attributes are not known to the IdP
// and must be listed in Scopes.
//
// [MetadataInfo.Validate] refuses what can't be published, and what SAML2Int forbids in what is published: an ErrorURL
// that isn't an https URL, a logo that is neither an https URL nor a data URI or has no size, a localized value with no
// language, no value or a language used twice, an InformationURL, PrivacyStatementURL or OrganizationURL that isn't an
// absolute URL, an Organization without a name, display name and URL, an unknown contactType, a scope that isn't a
// domain-like scope, and an entity attribute with no name or no value. SignedMetadata returns the same error, so
// ServeMetadata answers 500 and serves nothing, as for an invalid entity ID; Metadata doesn't check. It does not
// require what SAML2Int requires to be present (a display name and logo, a technical contact with an email address, an
// errorURL, a scope), as an IdP outside a federation needs none of it.
//
// [Config.MetadataHook] is called by Metadata with the finished EntityDescriptor, for whatever has no setting, such as
// mdrpi:RegistrationInfo or an extension in Extensions.Other. What it changes is signed and is not checked.
//
// Reading SP metadata: [saml.EntityDescriptor.EntityAttributeValues], EntityCategories and HasEntityCategory
// ([saml.EntityCategoryResearchAndScholarship], [saml.EntityCategoryCodeOfConductV1] and others) and
// [saml.SubjectIDRequirement] read the entity attributes of an SP, for an [AttributeReleasePolicy], which has the
// metadata as [AttributeReleaseRequest.ServiceProviderMetadata]. [saml.EntityDescriptor.UIInfo] and DisplayName, and
// [saml.UIInfo.DisplayName], Description, InformationURL, PrivacyStatementURL and LocalizedLogos, choose what to show a
// user in their language, for a consent page. [DefaultAttributeReleasePolicy] acts on SubjectIDRequirement, and on the
// entity categories that it is configured with. An entity category is only worth what the source of the metadata is, so
// release on one only for metadata from a registrar that is trusted to assign it, such as a verified aggregate. The
// MDUI of an SP is its own description of itself: escape it, and don't let the browser load or render its logo
// unchecked.
//
// A ContactPerson whose REFEDS remd:contactType attribute came after its contactType was parsed with the REFEDS value
// as its ContactType; each is now read from its own namespace. EntityDescriptor.ContactPerson, which kept only the last
// contact, is now ContactPeople.
//
// [saml.ParseServiceProvidersMetadata] returns every entity with a [saml.SPSSODescriptor] in an EntitiesDescriptor and
// the groups within it, each expiring with the earliest validUntil around it (SAMLMeta §2.3.1), and each with the
// entity attributes of the groups around it after its own, as those are bound to every entity within the group (SAML
// V2.0 Metadata Extension for Entity Attributes §2.3). [ParseServiceProviderMetadata] returns the first. Neither
// fetches or refreshes metadata, and neither refuses metadata for its validUntil: they are parsers, also for metadata
// that an operator configured by hand, which usually has none. Verify the metadata of a service provider with a
// [saml.MetadataVerifier] before it is registered, when it comes from a source that doesn't authenticate it.
//
// Metadata from settings: for a service provider that publishes no metadata, [saml.NewServiceProviderMetadata] makes
// its EntityDescriptor from a [ServiceProviderSettings]: the entity ID, the assertion consumer and single logout
// services, the signing and encryption certificates, the NameID formats and the AuthnRequestsSigned and
// WantAssertionsSigned attributes. It refuses what a parser would refuse or drop: an entity ID that is not an absolute
// URI of at most 1024 characters, no assertion consumer service, an endpoint whose binding it doesn't know or whose
// location is not an absolute http or https URL, an index that is not an unsigned short or is used twice, and a missing
// certificate. The result has no validUntil, and is registered like parsed metadata once CheckServiceProviderMetadata
// accepts it. If the metadata has an HTTP-POST or HTTP-POST-SimpleSign assertion consumer service, that check refuses
// it when the IdP would send a response to none of them: an http one is refused unless it is on a loopback host or
// AllowInsecureServiceProviderEndpoints is set. Every endpoint is checked again when it is used. The example of
// NewServiceProviderMetadata makes and checks such metadata.
//
// Metadata that refreshes itself: [ServiceProviderMetadataResolver] is a ServiceProviderProvider that loads the
// metadata of service providers from one or more [saml.MetadataSource] values, each a URL or a File that holds an
// EntityDescriptor or an EntitiesDescriptor, and keeps it fresh, which is what SAML2Int asks of a deployment (SDP-MD01,
// SDP-MD02, SDP-MD03). The example of [NewServiceProviderMetadataResolver] loads a local file and the aggregate of a
// federation.
//
// Lifecycle: NewServiceProviderMetadataResolver only checks the options. Refresh loads every source now and returns the
// errors of those that failed. Start refreshes each source in the background, and one that was never loaded at once.
// Close, or the end of the context given to Start, stops that, including a request that is being made, and Close waits
// until it has stopped. [saml.Status] reports for each source the number of entities, the validUntil, the last attempt
// and success, the next refresh and the last error. Lookups take no lock, and the EntityDescriptor that is returned is
// shared and must not be changed.
//
// Sources in order: a service provider that several sources have is served from the first that has it and has not
// expired, so local metadata is listed before a federation. [saml.MetadataSource.Filter] chooses which of the service
// providers of a source are served; the aggregate of a federation names all of them.
//
// Signature (SDP-MD02): a URL must have a Verifier, a MetadataVerifier with the certificates that may sign the
// metadata, and only the element that the signature covers is parsed, checked and served. The opt-out is AllowUnsigned,
// which requires an https URL, also after a redirect, as the certificate of the server is then all that authenticates the
// metadata. A File needs no signature, and is verified if it has a Verifier.
//
// Validity (SDP-MD03): metadata whose root element has no validUntil, one that has passed, or one further ahead than
// [saml.MetadataSource.MaxValidity] is refused, from a URL and from a file. The MaxClockSkew of the options is allowed
// for in both directions (SDP-G01), so a validUntil has passed three minutes after it, and a publisher whose clock is
// ahead may state exactly MaxValidity. MaxValidity defaults to 14 days ([saml.DefaultMetadataMaxValidity]), which is
// what large federations publish and is how long a key that was withdrawn can still be used by replaying old metadata.
// AllowMissingValidUntil accepts metadata with no validUntil, against SDP-MD03, for the metadata of a service provider
// that is maintained by hand; it then never expires. A validUntil that is present is always checked. Metadata that
// reaches the IdP in another way, through ParseServiceProvidersMetadata or a ServiceProviderProvider of the
// application, is not checked for this, and MetadataVerifier.MaxValidity is there for it.
//
// Schedule: a source is asked again after the cacheDuration of the root element (SAMLMeta §4.3.1), and after no more
// than three quarters of the time until its validUntil, within MinRefreshInterval (5 minutes) and MaxRefreshInterval (4
// hours), less a random part of up to RefreshJitter (a tenth). The minimum wins over a shorter cacheDuration, such as
// one of zero, which asks for no caching at all. After a failure it is asked again after the minimum, doubled for each
// failure in a row up to the maximum. Requests are conditional (If-None-Match, If-Modified-Since), and a 304 keeps the
// copy and its validUntil. A file is read again when its modification time or size has changed.
//
// Failure: when a refresh fails, for the network, the signature, the validity or the content, the last copy that was
// accepted is served until MaxClockSkew after its validUntil, and then nothing is. A document with no service provider
// in it is a failure.
//
// Bounds: MaxSize (128 MiB) limits the document that is read, and FetchTimeout (1 minute) the whole request. HTTPClient
// makes the requests, and decides about other redirects and which servers are trusted. Without one only public addresses
// are connected to, see [saml.PublicTransport]. [saml.Clock] is a [saml.MetadataClock] for tests; without it the time is
// that of the system.
//
// Not supported: keeping the cache across a restart.
//
// Metadata of one service provider at a time: [ServiceProviderMetadataQuery] is a ServiceProviderProvider that asks a
// responder of the Metadata Query Protocol (MDQ) for the metadata of a service provider when it is first needed, for a
// federation whose aggregate is too large to load. It follows draft-young-md-query-21 and its SAML profile
// draft-young-md-query-saml-21, which are Internet-Drafts and not standards. The example of
// [NewServiceProviderMetadataQuery] sets one up.
//
// Trust: the same as for a source of a ServiceProviderMetadataResolver: a Verifier, or AllowUnsigned with an https URL,
// which then may only redirect to https, and the same MaxValidity, AllowMissingValidUntil and Filter. The answer must
// have an entity with exactly the entity ID that was asked for.
//
// Keeping it: the metadata is asked for again by the first lookup after its cacheDuration, within MinRefreshInterval
// and MaxRefreshInterval, with If-None-Match. The caching headers of HTTP are not used. If that fails, what was loaded
// is served until MaxClockSkew after its validUntil. If the answer is 404, the service provider is no longer served.
//
// Bounds: the entity ID of a lookup is usually the [saml.Issuer] of a message that can't be verified yet, so anyone can
// cause a request to the responder. Lookups of one entity ID share a request, and one that failed or found nothing is
// not repeated for RetryInterval (1 minute). MaxRequests (10) limits the requests at the same time, FetchTimeout (10
// seconds) how long a login waits, MaxSize (4 MiB) the answer, and MaxEntities (1000) the metadata that is kept, which
// entity IDs that don't exist never displace.
//
// Not supported: the {sha1} form of an identifier, which is for a requester that doesn't have the entity ID, and the
// query for all entities, for which a MetadataSource with the URL does.
//
// # Accepted signature algorithms
//
// [Config.SignatureMethods] and DigestMethods list the identifiers of the signature and digest algorithms the IdP
// accepts on every signature it verifies: the SigAlg of the HTTP Redirect binding and the XML signature of a
// [saml.AuthnRequest], a [saml.LogoutRequest], a [saml.LogoutResponse], a [saml.ManageNameIDRequest] or its response,
// and every message on the SOAP binding. Empty means RSA and ECDSA with SHA-256, SHA-384 or SHA-512, and the SHA-256,
// SHA-384 and SHA-512 digests, so a signature made with SHA-1, or whose SignedInfo has a Reference with a SHA-1 digest,
// is refused exactly as one that doesn't verify is. To accept SHA-1 from an SP that can't do better, list every
// algorithm to accept, including http://www.w3.org/2000/09/xmldsig#rsa-sha1 or
// http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1, and http://www.w3.org/2000/09/xmldsig#sha1 in DigestMethods. An
// identifier that isn't supported is a configuration error, which refuses every signed message. [saml.MetadataVerifier]
// has the same two fields, with the same default, for the signature of metadata. An empty SignatureMethods also means
// ML-DSA for an SP that registered such a key (see the section ML-DSA signatures). The lists don't restrict the
// SignatureMethods of a [saml.SigningKey], which are what the IdP signs with. An
// [authelia.com/provider/saml/samlsp.Config] has SignatureMethods and DigestMethods of its own, with the same default,
// so it accepts SHA-1 from an IdP only when both list it.
//
// To accept SHA-1 from one SP only, replace GetSignatureMethods and GetDigestMethods of the
// [SignatureVerificationConfigProvider]: they are asked with a context from which [ServiceProviderFromContext] returns
// the metadata of the SP whose message is verified, the Issuer whose keys verify it.
//
// # ML-DSA signatures
//
// ML-DSA (FIPS 204) is a signature algorithm that is expected to withstand a quantum computer. The identifiers of
// ML-DSA-44, ML-DSA-65 and ML-DSA-87 that are implemented are those of an individual Internet-Draft,
// draft-eastlake-rfc9231bis-xmlsec-uris-12 (§3.3.15), such as http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65. No SAML
// specification or profile mentions them. If the draft changes this package follows it, without the old identifiers, so
// treat it as experimental and agree on it with the SP.
//
// Verification: an SP opts in by its registration. If [Config.SignatureMethods] is empty, the IdP accepts ML-DSA from
// an SP whose metadata has a certificate with an ML-DSA key as a signing key, for the parameter set of that key, and
// from no other. If the list isn't empty, it is held to and must name the identifier. An SP with keys of several types
// may sign with any of them, so for signatures of an SP that only a post-quantum key can make, register no other key. A
// ds:KeyValue can't hold an ML-DSA key.
//
// Signing: SigningKeys may hold an ML-DSA key, which the metadata then publishes to every SP, as it does the others. It
// is only signed with for an SP whose metadata lists its identifier in an alg:SigningMethod, or that the
// [IssuancePolicy] chooses it for. The first key that signs must be an RSA or ECDSA key, as it signs the metadata and
// for every SP that lists nothing.
//
// Context string: ML-DSA has one, which is always empty here, as SAML gives none. A SignatureContext that isn't empty,
// that is repeated, or that comes with another algorithm is refused (§3.3.17).
//
// Size: a signature with its certificate takes about 12 KB with ML-DSA-65 and 16 KB with ML-DSA-87, and the signature
// alone 4 KB and 6 KB in the URL of the HTTP-Redirect binding, which some browsers, proxies and servers don't accept.
// Use the HTTP-POST binding.
//
// An [authelia.com/provider/saml/samlsp.Provider] signs with an ML-DSA key if its SignatureMethod names the identifier,
// and accepts ML-DSA from its IdP if its SignatureMethods lists it, as does a [saml.MetadataVerifier]. The sessions of
// samlsp/middleware can't be signed with such a key.
//
// # Expired signing certificates
//
// By default neither the IdP nor the SP verifies a signature with the key of a certificate that is expired or not yet
// valid, whether the signature is an XML signature or one of the HTTP-Redirect or HTTP-POST-SimpleSign binding. That is
// a local policy, which SAMLMeta §2.4.1.1 (errata E69) leaves to the relying party. The Metadata Interoperability
// Profile treats a certificate in metadata only as a container for a key, which may be expired (§2.5.1), and doesn't
// allow a consumer to use anything else in it (§2.6.1).
//
// Set IgnoreSigningCertificateValidityPeriod of the [Config], the [authelia.com/provider/saml/samlsp.Config] or
// middleware.Options to follow the profile. The signature must still be made with a trusted key. On the SP it also
// applies to the certificate of IDPCertificate or IDPCertificateFingerprint.
//
// A key is then trusted for as long as it is in the metadata, so refresh the metadata, or have it carry a validUntil,
// so that a key which was withdrawn stops being trusted. The validUntil is still enforced, unless
// [authelia.com/provider/saml/samlsp.Config.AllowExpiredIDPMetadata] is also set: then only replacing the metadata
// withdraws a key.
//
// The certificate whose validity period counts is the trusted one, never the one in the signature, which may be another
// for the same key. With IDPCertificateFingerprint an XML signature must hold the certificate with that fingerprint, so
// a renewed certificate needs the new fingerprint.
//
// It doesn't apply to the certificates that are encrypted to, for which there is
// [DefaultEncryptionKeyEnforcer.IgnoreValidityPeriod], or to [saml.MetadataVerifier.Certificates].
//
// # Published signature algorithms
//
// The metadata of the IdP lists what the section Accepted signature algorithms describes, as the Metadata Profile for
// Algorithm Support defines: an alg:DigestMethod for each of DigestMethods and an alg:SigningMethod for each of
// SignatureMethods, or for the defaults, in the [saml.Extensions] of the [saml.EntityDescriptor]. They are at the
// entity because the lists hold for every signature the IdP verifies, whichever role the message is for, and what an
// entity lists applies to each role that lists nothing of its own (§2.5). The order of the two settings is the order
// published, which an SP takes as the order of preference, so list SHA-1 last if it must be accepted; it is never
// published unless it is listed. The lists are those for a context without an SP, so an algorithm that is accepted only
// from some SPs is not published. Nothing is published that the IdP would refuse (SAML2Int SDP-MD04), and nothing at
// all while a list names an algorithm that isn't supported. The MinKeySize is that of the [DefaultSigningKeyEnforcer],
// 2048 for RSA and 256 for ECDSA by default, and is left out with a [SigningKeyEnforcer] of the application, as what
// that refuses isn't known. There is no setting to turn it off: remove the elements in MetadataHook
// (metadata.Extensions.SigningMethods, metadata.Extensions.DigestMethods = nil, nil), and a hook that added them
// through [saml.Extensions.Other] should stop, as they would be listed twice.
//
// In metadata that is parsed the two elements are [saml.Extensions.DigestMethods] and [saml.Extensions.SigningMethods]
// (with MinKeySize, MaxKeySize and whatever else the element holds), and no longer in Extensions.Other.
// EntityDescriptor.SigningMethods(role) and DigestMethods(role) return those that apply to a role, such as
// &metadata.SPSSODescriptors[0].RoleDescriptor: those of the role if it lists any, and otherwise those of the entity,
// each of the two types on its own. None means the entity says nothing, not that it supports nothing.
//
// # Signing keys
//
// [Config.SigningKeys] are the keys the IdP signs with, in order of preference. Each [saml.SigningKey] holds an ID, a
// Signer in memory or in an HSM, its Certificate and Intermediates, and the SignatureMethods it is used with, the
// preferred one first.
//
// Selection: a message to an SP is signed with the key that the [IssuancePolicy] names by SigningKeyID; or else the
// first that can be used with the SignatureMethod that the policy names; or else the one negotiated from the metadata
// of the SP; or else the first. What the policy names is used or nothing is sent. The metadata, and an answer to an SP
// that isn't known, is signed with the first key. So an IdP with an RSA and an ECDSA key can serve SPs that only
// support either.
//
// Consistency: the keys are read once for each request, so the [saml.Response] and the [saml.Assertion] in it are
// always signed with the same key, also when GetSigningKeys returns other keys from one moment to the next.
//
// Signature defaults: a key without SignatureMethods prefers RSA-SHA256, or ECDSA with the hash matching the curve:
// SHA-256 for P-256, SHA-384 for P-384 and SHA-512 for P-521. SHA-1 is only used if it is listed there or named by the
// policy. A key that has SignatureMethods is used with no other, whatever the policy names.
//
// Validation: [Provider.CheckSigningKeys] requires a key that signs, the first of which is not an ML-DSA key, IDs that
// differ, the private key of each certificate, and methods for its type of key. An ECDSA key on a curve of fewer than
// 256 bits, such as P-224, is refused (SAML2Int SDP-MD07), as is an RSA key longer than [saml.MaximumRSAKeySize].
// Whether an RSA signing key is too short and the validity period of a certificate are not checked. Call it at startup.
// If it fails, nothing is signed and ServeMetadata answers 500.
//
// Events: [saml.Event.SigningKeyID] is the ID of the key that the answer to a request was signed with, which shows
// whether an old key is still used. A key that fails to sign is not named.
//
// # Issuance for each service provider
//
// [Config.IssuancePolicy] decides, for each SP, what is signed, with which algorithms, and how its assertions are
// issued. Without one, every SP gets the settings of the IdP and both signatures, with the algorithms its metadata
// lists if it lists any (see Negotiated from metadata below). [DefaultIssuancePolicy.ServiceProviders] maps an entity
// ID to what differs for it, and a field that is zero leaves the setting of the IdP as it is, as the example of
// [DefaultIssuancePolicy] shows.
//
// A policy of your own implements the Issuance method of [IssuancePolicy], and returns req.Defaults, which holds the
// settings of the IdP and the algorithms negotiated with the SP, changed as it wants. It is given the metadata of the
// SP, the assertion consumer service and the session.
//
// Sign is [saml.SignResponseAndAssertion] (the default), [saml.SignAssertion] or [saml.SignResponse]. One of the two is
// always signed, on every binding, and a [saml.Response] that reports an error is always signed, as it has no
// assertion. SignResponse still signs the assertion for an SP whose metadata sets WantAssertionsSigned, which is what
// SAML2Int requires (SDP-IDP09, SDP-MD01), so a change of that metadata never breaks a login. The
// [saml.ArtifactResponse] of the HTTP-Artifact binding and the Response to a query are always signed, whatever is
// signed inside them.
//
// SigningKeyID, SignatureMethod and [saml.DigestMethod] apply to every message the IdP signs for that SP: the Response
// and [saml.Assertion], an ArtifactResponse, the Response to a query, a [saml.LogoutRequest] or [saml.LogoutResponse]
// (as the SigAlg on the HTTP-Redirect binding), and the messages of name identifier management and mapping. The
// metadata of the IdP is always signed with the first signing key. The digest is that of the signature method unless
// DigestMethod names SHA-1, SHA-256, SHA-384 or SHA-512, so naming RSA-SHA1 for an SP is all it takes to sign with
// SHA-1 for it, and for no other. A method that no signing key can be used with, or one that isn't supported, sends
// nothing to that SP. With only a SigningKeyID, the method is negotiated for that key.
//
// Negotiated from metadata: for an SP that the policy names no algorithm for, the IdP reads the alg:SigningMethod and
// alg:DigestMethod elements of its metadata (those of its [saml.SPSSODescriptor] before those of its
// [saml.EntityDescriptor]) and signs with the first of each, in the order of the SP, that it can use: a method that one
// of its signing keys is used with, whose MinKeySize and MaxKeySize hold the size of that key (the modulus of an RSA
// key, the curve of an ECDSA key), and a digest with SHA-256, SHA-384 or SHA-512. The first such key signs.
// req.Defaults holds the result, so a policy of your own sees it and replaces it by setting another. An SP that lists
// none of a type gets the first key, the method it prefers and its digest. SHA-1 is never chosen this way, whatever the
// SP lists first, unless it is one of the SignatureMethods of a key. If the SP lists algorithms and the IdP can use
// none of them (only ECDSA methods and only RSA keys, only RSASSA-PSS, only SHA-1), the message is signed with the
// settings of the IdP anyway and the reason is reported to the [saml.Observer], once for a response: the profile
// doesn't make the list a policy, the signature is no weaker than the one every other SP gets, and it is what that SP
// was sent before its metadata was read for this. Return an error from an [IssuancePolicy] to refuse instead. The two
// types are negotiated separately, so naming only a SignatureMethod for an SP whose metadata lists digests still uses
// the first of those digests; name the DigestMethod as well to fix both.
//
// AssertionLifetime and IncludeSessionNotOnOrAfter replace those of the IdP for the assertions of single sign-on, and
// AdditionalAudiences adds audiences to their [saml.AudienceRestriction] after the entity ID of the SP.
// [saml.ProxyRestriction] states what an SP that is a proxy may issue on the basis of them, see Identity Provider:
// Scoping and ProxyRestriction. IncludeOneTimeUse adds a [saml.OneTimeUse] condition (SAMLCore §2.5.1.5) for an SP that
// asks for one. They are applied by [DefaultAssertionMaker]; another [AssertionMaker] reads them from
// [AuthnRequest.Issuance].
//
// [saml.SignatureKeyName] puts a ds:KeyName before the [saml.X509Data] of every XML signature that the IdP makes for
// that SP: the ID of the [saml.SigningKey] with [saml.SignatureKeyNameKeyID], or the subject of its certificate with
// [saml.SignatureKeyNameCertificateSubject], either of which must then not be empty, for an SP such as AD FS that looks
// the key up that way. A signature in the query string of the HTTP Redirect binding has no [saml.KeyInfo], and so no
// KeyName. It is a hint (XML Signature §4.4.1), and no SP should trust a key for it, as this library's SP doesn't.
//
// ContentEncryptionMethod is the block cipher, and KeyTransportMethod with KeyTransportDigestMethod and KeyTransportMGF
// the key transport, that the IdP encrypts with for that SP, whatever the [saml.EncryptionMethod] elements of its key
// list, for an SP whose metadata lists nothing or the wrong thing and can't be changed. KeyTransportMethod may be
// ECDH-ES for an SP with an elliptic curve key, and KeyWrapMethod is then the key wrap. A key transport can't be used
// with an elliptic curve key, nor ECDH-ES with an RSA key, and the login then fails; KeyWrapMethod is not used for an
// RSA key, so a policy for every SP may set it. The example of DefaultIssuancePolicy names AES-128-CBC for an SP.
//
// They apply to everything the IdP encrypts for the SP: the EncryptedAssertion of single sign-on on every binding, of
// the answer to a query and of a [saml.AssertionIDRequest], an EncryptedID and EncryptedAttribute in it, and the
// EncryptedID of a LogoutRequest, a [saml.ManageNameIDRequest] (with its NewEncryptedID) and a
// [saml.NameIDMappingResponse]. The two are chosen separately, and the one that isn't named is still negotiated from
// metadata. The key transport is read like an EncryptionMethod of metadata, so a digest or mask generation function
// that isn't named is SHA-1 or MGF1 with SHA-1, and neither can be named without the method. Each must be supported and
// within ContentEncryptionMethods, KeyTransportMethods and KeyTransportDigestMethods, which stay the limit of what the
// IdP ever encrypts with: 3DES, RSA PKCS#1 v1.5 or a cipher those lists exclude sends nothing to that SP, signed or
// encrypted, and is not replaced by another.
//
// [saml.AssertionEncryption] is whether the assertion is encrypted as a whole. [saml.EncryptAssertionWhenPossible], the
// default, encrypts it for an SP that has an encryption key and sends it in plaintext to one that has none.
// [saml.RequireAssertionEncryption] refuses to issue an assertion in plaintext: an SP with no encryption key gets a
// Response with the Responder status in place of it, and no assertion in answer to a query (SAML2Int SDP-IDP11).
// [saml.NoAssertionEncryption] never wraps the assertion in an EncryptedAssertion, for an SP that can't decrypt one
// although its metadata has a key, or that wants a readable assertion with only an EncryptedID or EncryptedAttribute
// elements in it. Those are still sent when the request or [ElementEncryptionPolicy] asks, encrypted before the
// assertion is signed (SAMLCore §6.2), and the assertion is still refused if one is needed and the key is missing or
// the [EncryptionKeyEnforcer] refuses it. The key is not looked at when nothing is encrypted.
// [DefaultIssuancePolicy.AssertionEncryption] sets it for every SP, and the AssertionEncryption of an entry in
// ServiceProviders, which is a pointer, for one. It applies to single sign-on on every binding, to the answer to a
// query, and to an assertion returned for an AssertionIDRequest.
//
// With SignAssertion and an assertion encrypted in CBC mode the [saml.Response] is signed too, as SAMLProfiles §4.1.3.5
// recommends since errata E93, because nothing else covers the ciphertext. [Issuance.AllowUnsignedCBC] leaves it
// unsigned, for an SP that can do neither GCM nor a signed Response. With SignResponse the assertion that
// [AssertionStore] keeps, and an AssertionIDRequest returns in a signed Response, is not signed itself.
//
// # SP encryption keys
//
// The IdP encrypts to the first [saml.KeyDescriptor] of the SP with use="encryption" that has a key it can encrypt to,
// or else the first with no use, which is a key for both signing and encryption (SAMLMeta §2.4.1.1). The key is an RSA
// key in either of the forms the SAML V2.0 Metadata Interoperability Profile §2.6.1 requires a consumer of metadata to
// support: a [saml.X509Certificate], or a bare key in a ds:KeyValue with a [saml.RSAKeyValue], or an elliptic curve key
// on P-256, P-384 or P-521 in an X509Certificate. When a descriptor has both, the certificate is used. The EncryptedKey
// names the key in the form the metadata gave it: the certificate in a [saml.X509Data], or the ds:KeyValue. A
// descriptor with no such key is passed over for the next: one whose X509Certificate is empty or only whitespace, one
// with a key of another type or curve, an elliptic curve key given only as a dsig11:ECKeyValue, which is not read, and
// one that only names its key with a KeyName, which the IdP can't resolve. A certificate or RSAKeyValue that is there
// and can't be parsed is an error instead, and the assertion is not sent.
//
// # SPs with no usable encryption key
//
// When the metadata of an SP has a [saml.KeyDescriptor] that might be for encryption, which is any that is not
// use="signing", and no key the IdP can encrypt to, the login fails rather than send the assertion in plaintext. An SP
// whose only key is an ECDSA certificate on another curve than P-256, P-384 or P-521 must therefore set use="signing"
// on it.
//
// # SP encryption key policy
//
// By default the IdP refuses to encrypt to an RSA key shorter than 2048 bits, to an elliptic curve key on a curve of
// fewer than 256 bits (MinimumECKeySize, SAML2Int SDP-MD07), and to a certificate that is expired or not yet valid at
// the time of the request (allowing MaxClockSkew) or whose KeyUsage extension does not assert keyEncipherment for an
// RSA key or keyAgreement for an elliptic curve key (RFC 5280 §4.2.1.3). A certificate without a KeyUsage extension is
// accepted, and a key given as a ds:KeyValue has no certificate, so only its size is checked. The login then fails with
// an HTTP error, and the assertion is neither sent in plaintext nor encrypted to another key. This is a local policy:
// the SAML V2.0 Metadata Interoperability Profile treats the certificate as a container for the key, which may be
// expired or carry any usage flags. To interoperate with SPs following it, set [Config.EncryptionKeyEnforcer] to a
// [DefaultEncryptionKeyEnforcer] with IgnoreValidityPeriod, IgnoreKeyUsage or a lower MinimumRSAKeySize, each of which
// relaxes only its own check, or to a custom enforcer to decide differently for each SP: it is given a
// [ServiceProviderEncryptionKey] with the PublicKey and the Certificate, which is nil for a ds:KeyValue, and is asked
// before anything is encrypted to any key. This policy doesn't apply to the signing keys of SPs, which have their own,
// described below.
//
// # ECDSA signatures in DER
//
// XML Signature 1.1 §6.4.3 has an ECDSA signature be r||s, and the IdP signs with that and by default accepts nothing
// else. Some SPs write DER instead: those that sign with goxmldsig, and OpenSAML on the HTTP-Redirect and
// HTTP-POST-SimpleSign bindings. To accept both from every SP, set [Config.AcceptDERSignatures]. To accept DER from one
// SP only, wrap the [Config] in a type of your own whose GetAcceptDERSignatures returns true if
// [ServiceProviderFromContext] is that SP. It applies to an XML signature and to one of either of those bindings, but
// not to a [saml.MetadataVerifier], which only accepts r||s. An [authelia.com/provider/saml/samlsp.Config] has a
// setting of its own, [authelia.com/provider/saml/samlsp.Config.AcceptDERSignatures].
//
// # SP signing key policy
//
// By default the IdP doesn't trust an RSA signing key of an SP shorter than 2048 bits (SAML2Int SDP-MD06) or an
// elliptic curve key on a curve of fewer than 256 bits (SDP-MD07), whether the metadata gives it as a certificate or as
// a ds:KeyValue. Such a key verifies nothing, on any binding and for any message, and a message that is signed with it
// is refused as one whose signature is invalid, with the reason in the debug message. The other signing keys of the SP
// are still tried, and a message that need not be signed and isn't is not affected.
//
// To trust a shorter key, set [Config.SigningKeyEnforcer] to a [DefaultSigningKeyEnforcer] with a lower
// MinimumRSAKeySize or MinimumECKeySize. That is for every SP, so prefer a [SigningKeyEnforcer] that does so only for
// the entity ID of the SP that can't replace its key, and gives every other to DefaultSigningKeyEnforcer{}. A
// [TLSClientCertificateAuthenticator] has a SigningKeyEnforcer of its own, as it trusts the same keys.
//
// What this doesn't cover is up to the application: the size of the RSA keys in SigningKeys, which the IdP signs with,
// and the [saml.MetadataVerifier.Certificates] that metadata is trusted by. An
// [authelia.com/provider/saml/samlsp.Provider] doesn't check whether the key of its IdP is too short.
//
// An RSA key longer than [saml.MaximumRSAKeySize], which is 16384 bits, is never used, by an IdP or an SP, whether it
// is the key of the entity or of another, public or private, and in a certificate or a ds:KeyValue. Nothing is signed,
// verified, encrypted or decrypted with it, the session and request tracking tokens of samlsp/middleware included, and
// no option or enforcer allows it. An operation with an RSA key costs in proportion to the square of its size and
// crypto/rsa has no limit, so a key of a million bits in the metadata of a peer would cost seconds of processing for
// each message. A signature that such a key would verify is refused as one that is invalid, an assertion is not
// encrypted to it, a ds:RSAKeyValue that holds it is metadata that can't be read, and CheckSigningKeys and
// CheckEncryptionKeys refuse it as a key of the entity.
//
// # Signing key rollover
//
// The metadata publishes the certificate of every one of SigningKeys, each in its own [saml.KeyDescriptor], as the
// Metadata Interoperability Profile §2.5 allows, those that sign first. To change the key without downtime:
//
//  1. Add the next key with PublishOnly, which is never signed with, until every SP has refreshed the metadata.
//
//  2. Put it first without PublishOnly. An SP that was given the previous certificate by hand can be kept on the
//     previous key with [ServiceProviderIssuance.SigningKeyID], and be moved on its own when it is given the next one.
//     An SP that reads the metadata but only trusts the first certificate in it can't: it stops trusting the previous
//     key when it refreshes the metadata after this step, and doesn't trust the next one before. Its key has to change
//     when it refreshes, so that has to be arranged with it.
//
//  3. Once [saml.Event.SigningKeyID] no longer shows the previous key, set PublishOnly on it, and remove it when
//     nothing that it signed can still be in flight. A compromised key must be removed at once instead.
//
// # Encryption key and its rollover
//
// [Config.EncryptionCertificate] and EncryptionKey are the key pair that SPs encrypt an EncryptedID or NewEncryptedID
// to. The metadata publishes the certificate in the one [saml.KeyDescriptor] with use="encryption", and the signing
// keys with use="signing" only. The IdP can sign with an ECDSA key or a key in an HSM and still be encrypted to.
//
// RSA: an RSA key of at least 2048 bits is a [crypto.Decrypter], so it can be an *[rsa.PrivateKey] or a key in an HSM,
// the key of an EncryptedKey is transported to it with RSA-OAEP, and it is given *[rsa.OAEPOptions] with the digest and
// MGF1 hash of the sender. A device that can't do every combination needs KeyTransportMethods and
// KeyTransportDigestMethods set to those it can.
//
// Elliptic curve: a key on P-256, P-384 or P-521 is an *[ecdsa.PrivateKey], an *[ecdh.PrivateKey], or an
// xmlenc.KeyAgreer for a key in an HSM, which is given the ephemeral public key of the sender and returns the shared
// secret. A key is agreed with it by ECDH-ES (XML Encryption 1.1 §5.6.4), and the metadata lists ECDH-ES and
// KeyWrapMethods for it, after the block ciphers, and no key transport. The IdP accepts an EncryptedKey whose
// AgreementMethod is ECDH-ES with ConcatKDF and SHA-256, SHA-384 or SHA-512, and whose key wrap is one of
// KeyWrapMethods. SHA-1, which XML Encryption 1.1 keeps for backwards compatibility, is not accepted. Its certificate
// must have no KeyUsage extension or one with keyAgreement. What xmlsec1 1.3.13 encrypts to it is decrypted, and the SP
// of this package encrypts to it.
//
// Separate from the signing key: a signing key is never used for encryption. When they are not set, the metadata lists
// no encryption key, nothing but DecryptionKeys decrypts, and an SP must identify the principal in plaintext. The key
// of one of SigningKeys is refused as the encryption key, also in another certificate.
//
// Rollover: [Config.DecryptionKeys] are key pairs which are decrypted with but never published. To change the
// encryption key without downtime:
//
//  1. Add the next key pair to DecryptionKeys, on every instance of the IdP.
//
//  2. Make it EncryptionCertificate and EncryptionKey, and move the previous pair to DecryptionKeys. An SP with either
//     version of the metadata is understood.
//
//  3. Remove the previous pair once no SP can still hold the old metadata, which is ValidDuration after the switch for
//     an SP that refreshes it, and no message encrypted to the old key can still arrive. A compromised key must be
//     removed at once instead.
//
// A signing key that older metadata published for encryption too can be kept in DecryptionKeys in the same way. The two
// keys may be of different types, so an RSA encryption key can be replaced by an elliptic curve one, and the other way
// round. The next encryption certificate is not published ahead of the switch, unlike a [saml.SigningKey] that is
// PublishOnly: an SP may encrypt to any encryption key in the metadata as soon as it sees it (Metadata Interoperability
// Profile §2.6.1), so the IdP must decrypt with a key before it publishes it, and only ever publishes one.
//
// Key selection: the keys tried for an EncryptedKey are those of the type it is for, elliptic curve keys when it has an
// AgreementMethod and RSA keys otherwise, and of them those whose certificate its [saml.KeyInfo], or the
// RecipientKeyInfo of its AgreementMethod, identifies, by [saml.X509Certificate], X509SKI, X509SubjectName, X509Digest,
// [saml.RSAKeyValue], or a KeyName which is the subject or its common name, and every key if it identifies none.
// X509IssuerSerial is not read. Every key that is tried is used, also after one has decrypted, so the number of private
// key operations depends on the KeyInfo and the configuration but not on which key decrypts or whether any does, and
// the answer is the same in every case: a requester learns nothing about the keys or the ciphertext from the answer or
// from how many keys were tried. The time within one private key operation, and of the content decryption that follows
// a key that was unwrapped, is not equalised. There can be at most four DecryptionKeys.
//
// Validation: [Provider.CheckEncryptionKeys] requires each certificate to have its private key and the other way round,
// and a private key that matches the certificate. An RSA key must have at least 2048 bits (saml2int SDP-MD06), and its
// certificate keyEncipherment if it has a KeyUsage extension. An EC key must be on P-256, P-384 or P-521, and its
// certificate keyAgreement if it has a KeyUsage extension. The validity period is not checked, as a key that is being
// retired may have expired. Call it at startup. If it fails, ServeMetadata responds with 500, [saml.Metadata] lists no
// encryption key and nothing is decrypted; no other key is used instead.
package samlidp
