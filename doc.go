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
