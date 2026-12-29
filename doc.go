// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// Package saml implements SAML 2.0 for identity providers and service providers.
//
// SAML is a standard for identity federation, that is either allowing a third party to authenticate your users or
// allowing third parties to rely on you to authenticate their users.
//
// # Introduction
//
// In SAML parlance an identity provider (IdP) is a service that knows how to authenticate users. A service provider
// (SP) is a service that delegates authentication to an IdP. If you are building a service where users log in with
// someone else's credentials, then you are a service provider.
//
// This package holds what both roles share: the messages and the metadata of SAML, the errors, the session, the keys
// and the stores. Package [authelia.com/provider/saml/samlidp] implements an identity provider and package
// [authelia.com/provider/saml/samlsp] a service provider. Package [authelia.com/provider/saml/samlsp/middleware]
// provides middleware for the applications of a service provider, and package [authelia.com/provider/saml/xmlenc] the
// XML Encryption that both roles use.
//
// # Support
//
// The SAML standard is huge and complex with many dark corners and strange, unused features. This module implements
// the most commonly used subset of these features required to provide a single sign on experience. The module supports
// at least the subset of SAML known as interoperable SAML, the SAML V2.0 Deployment Profile for Federation
// Interoperability (SAML2Int).
//
// The README of the module has a support matrix, which shows for the identity provider and the service provider each
// which profiles, bindings, protocol features, signing and encryption features and metadata features are supported, in
// part or not at all. The documentation of package samlidp and of package samlsp describes what each role does in
// detail, and the limitations that the matrix refers to.
//
// # RelayState
//
// The RelayState parameter allows you to pass user state information across the authentication flow. The most common
// use for this is to allow a user to request a deep link into your site, be redirected through the SAML login flow, and
// upon successful completion, be directed to the originally requested link, rather than the root.
//
// Unfortunately, RelayState is less useful than it could be. Firstly, it is not authenticated, so anything you supply
// must be signed to avoid XSS or CSRF. Secondly, it is limited to [MaxRelayStateLength] (80) bytes in length, which
// precludes signing (SAMLBind §3.4.3, §3.5.3 and §3.6.3.1).
//
// A request of the service provider or an IdP-initiated response with a longer RelayState is refused, with an error
// that matches [ErrRelayStateTooLong] or with 400 Bad Request. Set
// [authelia.com/provider/saml/samlsp.Config.AllowLongRelayState],
// [authelia.com/provider/saml/samlidp.Config.AllowLongRelayState] or AllowLongRelayState of middleware.Options to send
// it anyway, such as for a deep link to a peer that is known to accept it. A response always returns the RelayState of
// its request unchanged, whatever its length.
//
// [authelia.com/provider/saml/samlsp.Provider.PostForm] and
// [authelia.com/provider/saml/samlsp.Provider.PostSimpleSignForm] return the content of a <body>. The page around it
// must be XHTML (SAMLBind §3.5.4), as the pages that this package writes itself are.
//
// # OWASP ASVS
//
// The OWASP Application Security Verification Standard is for applications, so it is usually the application which is
// verified, and not a library. This is here to assist the audit of an application which uses this module: it says which
// requirements the module takes care of, where the code does so, and what is left for the application to show.
//
// The code of every package of the module has been compared with version 5.0.0. This was a review by the project, and
// is not a certification. A comment such as the following is where the code meets a requirement or does its part:
//
//	// ASVS v5.0.0-6.8.3: an assertion is accepted only once.
//
// One that begins with DEFAULT MISS ASVS is where the default does not meet the requirement and a setting or a choice
// of the application does, and one that begins with MISS ASVS is where no setting does. The individual lines are
// annotated so that it is simple to find every one which is about a requirement. Each comment has the full identifier
// of the requirement, with the version of the standard, so one search for it finds them all, and another finds every
// miss:
//
//	grep -rnwF --include='*.go' 'v5.0.0-6.8.3' .
//	grep -rnF --include='*.go' 'MISS ASVS v5.0.0-' .
//
// The parsing of XML (Section 1.5), the authentication by an identity provider (6.8) and the self-contained tokens (9.1
// and 9.2), which are the assertions and the signed messages here, are met by default as far as a library can, other
// than what is listed below. So are random values (11.5), TLS to the other party (12.2 and 12.3) other than for
// metadata, and errors that say nothing of the cause and fail closed (16.5.1 and 16.5.3).
//
// These settings give some of that up:
//
//   - 12.2.1 and 12.3.1: AllowInsecureServiceProviderEndpoints of samlidp.Config, and AllowInsecureArtifactResolution,
//     AllowInsecureQuery and AllowInsecureIdentityProviderEndpoints of samlsp.Config.
//   - 3.5.1 and 9.1.1: UnsignedLogoutPolicy of samlidp.Config, and AllowIDPInitiated, ValidateRequestID and
//     AllowUnsignedLogoutResponse of samlsp.Config.
//   - 9.1.3: [MetadataSource.AllowUnsigned] and [MetadataSource.AllowMissingValidUntil], and AllowExpiredIDPMetadata of
//     samlsp.Config.
//   - 9.2.3: ValidateAudienceRestriction of samlsp.Config, which replaces the check of the audience.
//   - 11.1.1: IgnoreSigningCertificateValidityPeriod of either Config.
//   - 11.3.3: AllowUnsignedCBC of samlidp.Issuance.
//   - 13.4.2, 16.2.5 and 16.5.1: ExposeDebug and MessageObserver of samlidp.Config, and WithErrorDebug of package otel.
//
// The strength of the authentication (6.8.4) and the lifetime of a session (7.6.1) are for both parties. The identity
// provider states what its application says of the session, and the service provider only verifies what it is set to
// expect, with RequestedAuthnContext, ForceAuthn and MaxAuthnAge of samlsp.Config.
//
// Defaults to change. These requirements are not met until the application sets or avoids something. Most of the
// algorithms are what SAML2Int has every party support, so check that the other party supports the replacement:
//
//   - 6.8.3 and 7.4.1: replays, and the logouts of package middleware, are only remembered in the memory of the
//     process, which a restart empties and other instances don't share. Set the ReplayStore of
//     [authelia.com/provider/saml/samlidp.Store] or [authelia.com/provider/saml/samlsp.Store], and
//     [authelia.com/provider/saml/samlsp/middleware.Options.SessionRevocationStore], to ones that are persistent and
//     shared.
//   - 9.1.3, 12.3.1 and 15.3.2: the clients that load metadata follow redirects. That of
//     [authelia.com/provider/saml/samlidp.ServiceProviderMetadataResolver] also follows one from https to http for a
//     source with AllowUnsigned, so that anybody on the way can replace the keys. Give every source a
//     [MetadataVerifier], and set HTTPClient to one whose CheckRedirect refuses.
//   - 11.6.1: an RSA key signs with PKCS #1 v1.5, which the standard disallows, and signatures with it are accepted.
//     RSASSA-PSS is not supported. Sign with an ECDSA key, also for the SessionKey of middleware.Options, and list only
//     the ECDSA algorithms in SignatureMethods of either Config and of [MetadataVerifier].
//   - 11.2.3: RSA keys of 2048 bits, which have 112 bits of security, are accepted from a service provider. Set
//     MinimumRSAKeySize to 3072 in a [authelia.com/provider/saml/samlidp.DefaultSigningKeyEnforcer] and a
//     [authelia.com/provider/saml/samlidp.DefaultEncryptionKeyEnforcer].
//   - 11.3.2: assertions are encrypted with AES-128-GCM unless the service provider lists something else, and CBC mode
//     is allowed. List only AES-256-GCM in ContentEncryptionMethods of either Config, and only kw-aes256 in
//     KeyWrapMethods of samlidp.Config.
//   - 11.4.1: RSA-OAEP uses SHA-1 unless the other party asks for another hash. Leave SHA-1 out of
//     KeyTransportDigestMethods and rsa-oaep-mgf1p out of KeyTransportMethods, of either Config. One without the other
//     is not enough.
//   - 14.2.1: a LogoutRequest on the HTTP-Redirect binding has the NameID in the URL. Set EncryptNameID of
//     samlsp.Config, or an ElementEncryptionPolicy of samlidp.Config. The session indexes remain readable.
//   - 4.1.5 and 7.6.1: an identity provider accepts an AuthnRequest without a signature unless the metadata says that
//     they are signed, and doesn't say when its session ends. Set WantAuthnRequestsSigned and
//     IncludeSessionNotOnOrAfter of samlidp.Config.
//   - 8.2.2: without a SessionParticipantProvider in samlidp.Store, a service provider can end a session that it takes
//     no part in, if it knows the NameID.
//   - 3.3.1, 3.3.2, 3.3.3 and 3.3.5: the cookies of package middleware have no SameSite attribute, and no __Host- or
//     __Secure- prefix. Set the Session of [authelia.com/provider/saml/samlsp/middleware.Middleware] to a
//     DefaultSessionProvider with SameSite Lax, an empty Domain and a Name that begins with __Host-, and its
//     RequestTracker and LogoutRequestTracker to ones with another NamePrefix and SameSite None, as the answer may be
//     posted from another site. The cookie of a tracked request has the URL that was requested and may be too large for
//     a browser, and the one that removes it is not Secure: only a RequestTracker of your own avoids both.
//   - 7.2.4, 7.3.1 and 14.3.3: the session of package middleware is a signed cookie, which has the attributes of the
//     user in plaintext, does not end for inactivity, and is still accepted after another login. Set Session of the
//     Middleware to a SessionProvider that keeps the sessions on the server.
//   - 7.6.2: a visit to a page starts a login, which the identity provider may complete unseen. Set ForceAuthn.
//   - 16.2.5 and 16.3.1: package middleware logs up to 4096 bytes of a response that it refuses, which can hold an
//     assertion that is still valid, and does not log a login that succeeds. Set OnError and AssertionHandler of the
//     Middleware.
//   - 16.2.2: the default logger of [log/slog] writes the local time with no offset. Set another with
//     [log/slog.SetDefault], which package middleware also uses.
//   - 8.3.2 and 16.3.2: RequireAttribute of package middleware goes by the attributes at the time of the login, and
//     does not log a refusal. Write a check of your own where that matters.
//   - 11.2.2 and 13.3.4: the Secret of a [authelia.com/provider/saml/samlidp.PersistentNameIDProvider] can't be
//     replaced without changing every identifier. Use a ManagedPersistentNameIDProvider.
//
// The settings of samlsp.Config that middleware.Options does not have, such as SignatureMethods, are set on the
// *samlsp.Config in the ServiceProvider.Config of the Middleware. The functions of package xmlenc have none of these
// settings, and decrypt 3DES and CBC mode without a signature, so an application should not use them by themselves.
//
// Not met. No setting changes these:
//
//   - 3.5.3: the HTTP-Redirect binding is a GET, which starts a login or ends a session. The Sec-Fetch headers are not
//     checked. A logout needs a signature by default, which stands in for that.
//   - 4.1.1: metadata, an assertion on the URI binding, and the page that posts a request to log in are sent without a
//     charset.
//   - 9.2.1: a NotBefore in the SubjectConfirmationData, which SAML forbids for a bearer assertion, is ignored. That of
//     the Conditions is checked.
//   - 11.2.1: AES Key Wrap and ConcatKDF, which are only used with an elliptic curve encryption key, are implemented
//     here, as the standard library has neither.
//   - 11.3.2: a service provider encrypts to the identity provider with the first algorithm that its metadata lists, or
//     AES-128-GCM if it lists none.
//   - 16.5.4: a panic while a logout is sent to a service provider over SOAP, such as in the transport of HTTPClient,
//     ends the process.
//
// Controls which the application owns. The module cannot see or enforce these, so no setting of it meets them alone:
//
//   - 3.4.1, 3.4.3 to 3.4.6, 3.4.8 and 14.3.2: add the security headers to every response, and Cache-Control: no-store
//     to that of the assertion consumer service of package middleware. The pages that post a message have an inline
//     script, which a Content-Security-Policy must allow. Package samlsp sets one of its own on some of them, which has
//     no frame-ancestors and replaces one that was set before, so add yours after it, such as in a proxy.
//   - 3.5.1: only call HandleStartLogout of package middleware, StartLogout and ServeIDPInitiated for a request that
//     comes from the application itself. With a samlsp.Provider alone, only pass ParseResponse the IDs of the requests
//     that the same browser was sent with.
//   - 3.7.2: check the return URL against an allowlist before it is given to StartLogout.
//   - 4.1.4: route only GET to the metadata, and only the methods of the bindings to the other endpoints.
//   - 1.2.2 and 1.3.4: check the scheme of the URLs in [EntityDescriptor.UIInfo], and sanitize a logo, before showing
//     them.
//   - 6.3.1 and 6.3.3: authenticate the user, with protection against guessing and with more than one factor. The
//     SessionProvider of samlidp does this, and must state the AuthnContext that was really used.
//   - 6.8.1: identify a user by the entity ID of the identity provider together with the NameID, and never by an
//     attribute such as an email address alone.
//   - 7.4.1: end the session in the LogoutSessionProvider of samlidp.Store so that no copy of its token is accepted.
//   - 2.4.1: limit how often the endpoints are called, and set [Session.PrincipalKey] so that the replay store can
//     limit each user.
//   - 11.2.3 and 13.3.1: keep the keys in a vault or a hardware module, which a [crypto.Signer] allows, and use RSA
//     keys of at least 3072 bits or P-256. No minimum is held to for your own signing keys, for the signing keys of an
//     identity provider, or for the certificates of a [MetadataVerifier].
//   - 16.2.5: decide who may read the events, as they name the user, see "Observer" in the documentation of package
//     samlidp.
//
// # References
//
// The SAML specification is a collection of PDFs, each linked below to the original published by OASIS. The spec
// directory of the repository has a plain text conversion of each, under the name of the original with the extension
// .txt, and of SAML2Int as kantara-saml2int-v2.0.txt. The doc comments cite them by the names below and a section, such
// as SAMLCore §3.4.1 and SAMLMeta §2.2.3.
//
// The core SAML V2.0 standard:
//
//   - [SAMLCore] defines data types.
//   - [SAMLBindings] (SAMLBind) defines the details of the HTTP requests in play.
//   - [SAMLProfiles] (SAMLProf) describes data flows.
//   - [SAMLMetadata] (SAMLMeta) defines the metadata format used to describe entities.
//   - [SAMLAuthnContext] (SAMLAuthnCxt) defines the authentication context classes.
//   - [SAMLConformance] includes a support matrix for various parts of the protocol.
//   - [SAMLSecurity] covers security and privacy considerations.
//   - [SAMLGloss] is the glossary of terms.
//   - [SAML V2.0 Errata 05] amends all of the above, and is cited by the number of an erratum, such as errata E93.
//   - [SAML V2.0 Technical Overview] is a non-normative introduction.
//
// Extensions and profiles published after SAML V2.0:
//
//   - [Metadata Interoperability Profile]
//   - [Metadata Extension for Entity Attributes]
//   - [Metadata Extensions for Login and Discovery User Interface]
//   - [Metadata Extensions for Registration and Publication Info]
//   - [Metadata Profile for Algorithm Support]
//   - [Metadata Extension for SAML V2.0 and V1.x Query Requesters]
//   - [HTTP POST "SimpleSign" Binding] (SimpleSign)
//   - [Service Provider Request Initiation Protocol and Profile]
//   - [Identity Provider Discovery Service Protocol and Profile]
//   - [Asynchronous Single Logout Profile Extension]
//   - [Enhanced Client or Proxy (ECP) Profile Version 2.0] (ECP v2.0)
//   - [Channel Binding Extensions]
//   - [Holder-of-Key Assertion Profile]
//   - [Holder-of-Key Web Browser SSO Profile]
//   - [Condition for Delegation Restriction]
//   - [Identity Assurance Profiles]
//   - [Session Token Profile]
//   - [Change Notify Protocol]
//   - [Attribute Extensions]
//   - [Attribute Predicate Profile]
//   - [X.500/LDAP Attribute Profile]
//   - [Attribute Sharing Profile for X.509 Authentication-Based Systems]
//   - [Deployment Profiles for X.509 Subjects]
//   - [Kerberos Attribute Profile]
//   - [Kerberos Subject Confirmation Method]
//   - [Kerberos Web Browser SSO Profile]
//   - [Deployment Profile for Federation Interoperability Version 2.0] (SAML2Int)
//
// # Acknowledgements
//
// This is a hard fork of the SAML library of Ross Kinder, github.com/crewjam/saml, under the BSD 2-Clause License, for
// the purpose of performing self-maintenance of this critical Authelia dependency. We acknowledge the hard work of Ross
// Kinder and the other contributors in making the library that this is built on, plan to continue to contribute back to
// the original repository and related projects should Ross return, and have kept the licensing of the library
// unchanged. We have no formal affiliation with Ross Kinder, and the use of this library should not reflect on him, as
// he does not maintain it and it intentionally diverges from the original.
//
// [SAMLCore]: https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
// [SAMLBindings]: https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf
// [SAMLProfiles]: https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf
// [SAMLMetadata]: https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf
// [SAMLAuthnContext]: https://docs.oasis-open.org/security/saml/v2.0/saml-authn-context-2.0-os.pdf
// [SAMLConformance]: https://docs.oasis-open.org/security/saml/v2.0/saml-conformance-2.0-os.pdf
// [SAMLSecurity]: https://docs.oasis-open.org/security/saml/v2.0/saml-sec-consider-2.0-os.pdf
// [SAMLGloss]: https://docs.oasis-open.org/security/saml/v2.0/saml-glossary-2.0-os.pdf
// [SAML V2.0 Errata 05]: https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.pdf
// [SAML V2.0 Technical Overview]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-tech-overview-2.0.pdf
// [Metadata Interoperability Profile]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-metadata-iop-os.pdf
// [Metadata Extension for Entity Attributes]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-metadata-attr-cs-01.pdf
// [Metadata Extensions for Login and Discovery User Interface]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-metadata-ui/v1.0/os/sstc-saml-metadata-ui-v1.0-os.pdf
// [Metadata Extensions for Registration and Publication Info]: https://docs.oasis-open.org/security/saml/Post2.0/saml-metadata-rpi/v1.0/cs01/saml-metadata-rpi-v1.0-cs01.pdf
// [Metadata Profile for Algorithm Support]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-metadata-algsupport-v1.0-cs01.pdf
// [Metadata Extension for SAML V2.0 and V1.x Query Requesters]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-metadata-ext-query-os.pdf
// [HTTP POST "SimpleSign" Binding]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-binding-simplesign-cs-01.pdf
// [Service Provider Request Initiation Protocol and Profile]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-request-initiation-cs-01.pdf
// [Identity Provider Discovery Service Protocol and Profile]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-idp-discovery-cs-01.pdf
// [Asynchronous Single Logout Profile Extension]: https://docs.oasis-open.org/security/saml/Post2.0/saml-async-slo/v1.0/cs01/saml-async-slo-v1.0-cs01.pdf
// [Enhanced Client or Proxy (ECP) Profile Version 2.0]: https://docs.oasis-open.org/security/saml/Post2.0/saml-ecp/v2.0/cs01/saml-ecp-v2.0-cs01.pdf
// [Channel Binding Extensions]: https://docs.oasis-open.org/security/saml/Post2.0/saml-channel-binding-ext/v1.0/cs01/saml-channel-binding-ext-v1.0-cs01.pdf
// [Holder-of-Key Assertion Profile]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml2-holder-of-key-cs-02.pdf
// [Holder-of-Key Web Browser SSO Profile]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-holder-of-key-browser-sso-cs-02.pdf
// [Condition for Delegation Restriction]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-delegation-cs-01.pdf
// [Identity Assurance Profiles]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-assurance-profile-cs-01.pdf
// [Session Token Profile]: https://docs.oasis-open.org/security/saml/Post2.0/saml-session-token/v1.0/cs01/saml-session-token-v1.0-cs01.pdf
// [Change Notify Protocol]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml2-notify-protocol/v1.0/cs01/sstc-saml2-notify-protocol-v1.0-cs01.pdf
// [Attribute Extensions]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-attribute-ext-cs-01.pdf
// [Attribute Predicate Profile]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-attr-predicate/v1.0/cs01/sstc-saml-attr-predicate-v1.0-cs01.pdf
// [X.500/LDAP Attribute Profile]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-attribute-x500-cs-01.pdf
// [Attribute Sharing Profile for X.509 Authentication-Based Systems]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-x509-authn-attrib-profile-cs-01.pdf
// [Deployment Profiles for X.509 Subjects]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml2-profiles-deploy-x509-cs-01.pdf
// [Kerberos Attribute Profile]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-attribute-kerberos-cs01.pdf
// [Kerberos Subject Confirmation Method]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-kerberos-subject-confirmation-method-cs01.pdf
// [Kerberos Web Browser SSO Profile]: https://docs.oasis-open.org/security/saml/Post2.0/saml-kerberos-browser-sso/v1.0/cs01/saml-kerberos-browser-sso-v1.0-cs01.pdf
// [Deployment Profile for Federation Interoperability Version 2.0]: https://kantarainitiative.github.io/SAMLprofiles/saml2int.html
package saml
