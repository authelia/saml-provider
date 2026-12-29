<!--
SPDX-FileCopyrightText: 2026 Authelia

SPDX-License-Identifier: BSD-2-Clause
-->

# SAML

<p>
  <a href="https://pkg.go.dev/authelia.com/provider/saml"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/go-reference-blue.svg?logo=go&logoColor=%2300add8&mode=dark&size=sm&variant=outline"><img alt="Go Reference" src="https://shieldcn.dev/badge/go-reference-blue.svg?logo=go&logoColor=%2300add8&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/authelia/saml-provider/actions/workflows/go.yml"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Factions%2Fworkflow%2Fstatus%2Fauthelia%2Fsaml-provider%2Fgo.yml.json%3Fbranch%3Dmaster&query=%24.message&label=build&logo=githubactions&logoColor=%232088ff&mode=dark&size=sm&variant=outline"><img alt="Build" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Factions%2Fworkflow%2Fstatus%2Fauthelia%2Fsaml-provider%2Fgo.yml.json%3Fbranch%3Dmaster&query=%24.message&label=build&logo=githubactions&logoColor=%232088ff&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/authelia/saml-provider/tags"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fv%2Ftag%2Fauthelia%2Fsaml-provider.json%3Fsort%3Dsemver&query=%24.message&label=tag&logo=github&logoColor=%23181717&mode=dark&size=sm&variant=outline"><img alt="GitHub Tag" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fv%2Ftag%2Fauthelia%2Fsaml-provider.json%3Fsort%3Dsemver&query=%24.message&label=tag&logo=github&logoColor=%23181717&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/authelia/saml-provider/blob/master/go.mod"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fgo-mod%2Fgo-version%2Fauthelia%2Fsaml-provider.json&query=%24.message&label=go&logo=go&logoColor=%2300add8&mode=dark&size=sm&variant=outline"><img alt="Go Version" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fgo-mod%2Fgo-version%2Fauthelia%2Fsaml-provider.json&query=%24.message&label=go&logo=go&logoColor=%2300add8&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://codecov.io/gh/authelia/saml-provider"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fcodecov%2Fc%2Fgithub%2Fauthelia%2Fsaml-provider.json&query=%24.message&label=coverage&logo=codecov&logoColor=%23f01f7a&mode=dark&size=sm&variant=outline"><img alt="Codecov" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fcodecov%2Fc%2Fgithub%2Fauthelia%2Fsaml-provider.json&query=%24.message&label=coverage&logo=codecov&logoColor=%23f01f7a&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/authelia/saml-provider"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fossf-scorecard%2Fgithub.com%2Fauthelia%2Fsaml-provider.json&query=%24.message&label=openssf%20scorecard&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyMzAgMjMwIiBmaWxsLXJ1bGU9ImV2ZW5vZGQiPjxwYXRoIGQ9Ik0xMTgsMiAxMzIsMiAxNDUsNyAxNTYsMTcgMTYzLDM0IDE2MSw1MiAxNDUsNzcgMTM0LDEwNCAxMjksMTIzIDEzNCwxMjUgMTQ2LDEzOSAxNTksMTQxIDE2MywxMzYgMTY2LDEzNiAxODEsMTQ4IDE5NCwxNTMgMjEyLDE1MyAyMTYsMTUxIDIyMSwxNTMgMjI3LDE4NyAyMjUsMjI5IDI3LDIyOSAyNywyMjQgMzUsMjE2IDI0LDE5NCAyNCwxODUgMjcsMTc5IDU0LDE1MCA3MCwxMzkgODMsMTM0IDg2LDEyNSA5OCwxMTggMTAyLDEwNyAxMjAsNzggMTEyLDc1IDg2LDgyIDYxLDgyIDU2LDc4IDU2LDc1IDYzLDY2IDg4LDQ0IDg4LDMxIDk1LDE2IDEwNSw3IDExOCwyWiIvPjwvc3ZnPg%3D%3D&logoColor=%230f3b63&mode=dark&size=sm&variant=outline"><img alt="OpenSSF Scorecard" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fossf-scorecard%2Fgithub.com%2Fauthelia%2Fsaml-provider.json&query=%24.message&label=openssf%20scorecard&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyMzAgMjMwIiBmaWxsLXJ1bGU9ImV2ZW5vZGQiPjxwYXRoIGQ9Ik0xMTgsMiAxMzIsMiAxNDUsNyAxNTYsMTcgMTYzLDM0IDE2MSw1MiAxNDUsNzcgMTM0LDEwNCAxMjksMTIzIDEzNCwxMjUgMTQ2LDEzOSAxNTksMTQxIDE2MywxMzYgMTY2LDEzNiAxODEsMTQ4IDE5NCwxNTMgMjEyLDE1MyAyMTYsMTUxIDIyMSwxNTMgMjI3LDE4NyAyMjUsMjI5IDI3LDIyOSAyNywyMjQgMzUsMjE2IDI0LDE5NCAyNCwxODUgMjcsMTc5IDU0LDE1MCA3MCwxMzkgODMsMTM0IDg2LDEyNSA5OCwxMTggMTAyLDEwNyAxMjAsNzggMTEyLDc1IDg2LDgyIDYxLDgyIDU2LDc4IDU2LDc1IDYzLDY2IDg4LDQ0IDg4LDMxIDk1LDE2IDEwNSw3IDExOCwyWiIvPjwvc3ZnPg%3D%3D&logoColor=%230f3b63&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/authelia/saml-provider/blob/master/LICENSE"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/github/authelia/saml-provider/license.svg?logo=opensourceinitiative&logoColor=%233da639&mode=dark&size=sm&variant=outline"><img alt="License" src="https://shieldcn.dev/github/authelia/saml-provider/license.svg?logo=opensourceinitiative&logoColor=%233da639&mode=light&size=sm&variant=outline"></picture></a>
</p>

<p align="center">
  <img src=".github/assets/gopher.svg" alt="A Go gopher in front of a shield, presenting a signed SAML assertion scroll sealed with red wax and holding up an encrypted envelope, beneath a federation arc from the identity provider to the service provider" width="280">
</p>

Package saml contains an implementation of the SAML / SAML 2.0 standard in golang.

SAML is a standard for identity federation, i.e. either allowing a third party to authenticate your users or allowing
third parties to rely on us to authenticate their users.

## Introduction

In SAML parlance an **Identity Provider** (IdP) is a service that knows how to authenticate users. A 
**Service Provider** (SP) is a service that delegates authentication to an IDP. If you are building a service where
users log in with someone else's credentials, then you are a **Service Provider**. This module supports implementing 
both service providers and identity providers.

The packages of the module are:

- [`samlidp`](https://pkg.go.dev/authelia.com/provider/saml/samlidp) implements an identity provider.
- [`samlsp`](https://pkg.go.dev/authelia.com/provider/saml/samlsp) implements a service provider.
- [`samlsp/middleware`](https://pkg.go.dev/authelia.com/provider/saml/samlsp/middleware) provides helper middleware
  suitable for use in Service Provider applications.
- [`saml`](https://pkg.go.dev/authelia.com/provider/saml) holds what both roles share, such as the messages, the metadata
  and the errors.

The documentation of `samlidp` and of `samlsp` describes how to set up each role, every setting and the limitations of the
role in detail, and has examples. That of `saml` lists the specifications that are cited, and its
section **OWASP ASVS** says which requirements of the OWASP Application Security Verification Standard are met, and what is
left to an application.

## Observability

Tracing and metrics with [OpenTelemetry](https://opentelemetry.io) are provided by `authelia.com/provider/saml/otel`. It is
a separate module, so an application only depends on OpenTelemetry when it imports it.

```go
import samlotel "authelia.com/provider/saml/otel"

instrumentation, err := samlotel.New()
if err != nil {
	return err
}

config.Observer = saml.Observers{saml.SlogObserver{}, instrumentation.Observer()}
config.HTTPClient = instrumentation.HTTPClient(config.HTTPClient)
```

This adds a span and a duration for each operation of the identity provider and each refresh of metadata, a counter of the
events that they report, and a span and a duration for each outbound request. See the
[package documentation](https://pkg.go.dev/authelia.com/provider/saml/otel) for what is and is not recorded. Another
implementation can be used by setting `Observer` to one of your own.

## Support

The SAML standard is huge and complex with many dark corners and strange, unused features. This package implements the 
most commonly used subset of these features required to provide a single sign on experience. The package supports at 
least the subset of SAML known as [interoperable SAML](https://kantarainitiative.github.io/SAMLprofiles/saml2int.html).

### Interoperability

[docs/interop](docs/interop/README.md) lists the identity providers and service providers that this library has been tried
with, and says how to set up each, where it departs from the specifications, and which setting helps with that.

### Support Matrix

| Symbol | Meaning                                                                                |
|:------:|:---------------------------------------------------------------------------------------|
|   ✅   | Full: supported                                                                        |
|   ⚠️   | Partial: supported with limitations, see the notes below and the package documentation |
|   ❌   | None: not supported                                                                    |
|  N/A   | Not applicable to this role                                                            |

#### Profiles

| Feature                                     | IdP | SP |
|:--------------------------------------------|:---:|:--:|
| Web Browser SSO (SP-initiated)              | ✅  | ✅ |
| Web Browser SSO (IdP-initiated/unsolicited) | ✅  | ✅ |
| Single Logout                               | ✅  | ✅ |
| Artifact Resolution                         | ✅  | ✅ |
| Enhanced Client or Proxy (ECP)[^ecp]        | ✅  | ❌ |
| Holder-of-Key Web Browser SSO               | ❌  | ❌ |
| Name Identifier Management                  | ⚠️  | ❌ |
| Name Identifier Mapping                     | ✅  | ❌ |
| Assertion Query/Request and Attribute Query | ⚠️  | ⚠️  |
| Identity Provider Discovery                 | ❌  | ❌ |
| SP Request Initiation                       | N/A | ❌ |

#### Bindings

| Feature                        | IdP | SP |
|:-------------------------------|:---:|:--:|
| HTTP Redirect (`AuthnRequest`) | ✅  | ✅ |
| HTTP POST (`AuthnRequest`)     | ✅  | ✅ |
| HTTP POST (`Response`)         | ✅  | ✅ |
| HTTP Artifact (`Response`)     | ✅  | ✅ |
| SOAP                           | ✅  | ⚠️ |
| SAML URI                       | ✅  | ❌ |
| HTTP POST "SimpleSign"         | ✅  | ✅ |
| Reverse SOAP (PAOS)            | N/A | ❌ |

#### Protocol

| Feature                                           | IdP | SP  |
|:--------------------------------------------------|:---:|:---:|
| `AssertionConsumerServiceURL` / `Index` selection | ✅  | N/A |
| `RelayState`                                      | ✅  | ✅  |
| `NameIDPolicy`                                    | ✅  | ✅  |
| `ForceAuthn` / `IsPassive`                        | ✅  | ✅  |
| `RequestedAuthnContext`                           | ✅  | ✅  |
| `AuthnContextDeclRef` and `AuthenticatingAuthority` | ✅  | ⚠️  |
| `AttributeConsumingService` attribute release     | ✅  | ❌  |
| `Scoping` (`ProxyCount`, `IDPList`, `RequesterID`)[^scoping] | ✅  | ✅  |
| `ProxyRestriction`, for each SP[^scoping]         | ✅  | ⚠️  |
| Proxying an `AuthnRequest` to another IdP         | ❌  | N/A |
| Error status responses                            | ✅  | ✅  |
| Multiple assertions in a single `Response`        | N/A | ⚠️  |
| Replay detection                                  | ✅  | ✅  |
| Protocol `Extensions`[^protoext]                  | ✅  | ⚠️  |
| Attribute Extensions (`ext:OriginalIssuer`, `ext:LastModified`)[^attrext] | ✅  | ✅  |
| X.500/LDAP Attribute Profile (`x500:Encoding`)[^x500] | ✅  | ⚠️  |

#### Signing and Encryption

| Feature                                      | IdP | SP  |
|:---------------------------------------------|:---:|:---:|
| Sign `Response` and `Assertion`              | ✅  | N/A |
| Sign only the `Response` or the `Assertion`, for each SP | ✅  | N/A |
| Signing key, signature and digest algorithm for each SP | ✅  | N/A |
| Negotiate signature and digest algorithms from metadata[^algsupport] | ✅  | ✅  |
| Verify signed `Response` and `Assertion`     | N/A | ✅  |
| Sign `AuthnRequest`                          | N/A | ✅  |
| Verify signed `AuthnRequest`                 | ✅  | N/A |
| RSA signatures (SHA-1/256/384/512)[^sha1]           | ✅  | ✅  |
| ECDSA signatures (SHA-1/256/384/512)[^ecdsa][^sha1] | ✅  | ✅  |
| ML-DSA signatures, experimental[^mldsa]      | ✅  | ✅  |
| Encrypt `Assertion`                          | ✅  | N/A |
| Encrypt to an ML-KEM key, experimental[^mlkem] | ✅  | N/A |
| Decrypt `EncryptedAssertion`[^spdecrypt]     | N/A | ✅  |
| `EncryptedID` and `EncryptedAttribute`       | ✅  | ✅  |

[^sha1]: The IdP and the SP refuse a signature that they receive if its signature or digest algorithm is SHA-1,
    unless `SignatureMethods` and `DigestMethods` of the `samlidp.Config` or the `samlsp.Config` list it. The SP
    holds every signature it verifies to them: of a `Response`, an `Assertion`, an `ArtifactResponse` and a
    `LogoutResponse`, the `SigAlg` of the HTTP-Redirect binding, and a signature that a `SignatureVerifier` verifies.

[^mldsa]: The post-quantum signatures of FIPS 204, with identifiers from an Internet-Draft that may change. The IdP
    accepts them from an SP that registered an ML-DSA key, and signs with them for an SP whose metadata lists them. The SP
    accepts them if its `SignatureMethods` lists them. See **ML-DSA signatures** in the documentation
    of `samlidp`.

[^mlkem]: The post-quantum key encapsulation of FIPS 203, with ML-KEM-768 and ML-KEM-1024. The IdP encrypts with it to an
    SP that registered such a key, and only to that SP. The identifiers are from an Internet-Draft that doesn't define the
    whole message, so it interoperates with `github.com/crewjam/saml` and probably nothing else. The SP of this library
    does not decrypt it. See **ML-KEM encryption** in the documentation of `samlidp`.

[^spdecrypt]: The SP decrypts an `EncryptedAssertion`, `EncryptedID` or `EncryptedAttribute` only with the
    algorithms of `samlsp.Config.ContentEncryptionMethods`, `KeyTransportMethods` and `KeyTransportDigestMethods`,
    which default to AES-128/192/256-GCM and -CBC, RSA-OAEP-MGF1P and RSA-OAEP, and SHA-1, SHA-256, SHA-384 and SHA-512, and
    its metadata lists exactly those, GCM first. CBC is only decrypted when a signature that verified covers the
    ciphertext, whether it is listed or not (errata E93): the signature of the `Response`, or of the
    `ArtifactResponse` that holds it, for an `EncryptedAssertion`, and for an `EncryptedID` or `EncryptedAttribute`
    also the signature of its assertion. Anything else is refused before any key is decrypted, so an IdP that signs
    only an assertion that it encrypts must encrypt with GCM. 3DES and RSA PKCS#1 v1.5, which SAML Conformance §4.2 requires,
    are weak and only decrypted if the lists name them, and only when a signature that verified covers the ciphertext.

[^algsupport]: The Metadata Profile for Algorithm Support. The IdP publishes the algorithms it accepts as
    `alg:SigningMethod` and `alg:DigestMethod`, and signs for each SP with the first algorithms its metadata lists
    that the IdP can use. The SP does the same with the metadata of its IdP, unless its `SignatureMethod` is set. Encryption algorithms are
    negotiated from the `EncryptionMethod` elements of a key, see **Encrypt Assertion** in the documentation of `samlidp`.

[^ecdsa]: Signatures use the `r||s` encoding XML Signature requires, and DER signatures are rejected unless
    `samlidp.Config.AcceptDERSignatures`, or the `SignatureVerifier` of the SP, is set. The IdP encrypts to the elliptic curve key of an SP by ECDH-ES (see **Encrypt
    Assertion** in the documentation of `samlidp`), and decrypts with an elliptic curve `EncryptionKey` (see **Encryption key and its rollover** in the documentation of `samlidp`),
    but never with a signing key, so its metadata does not advertise encryption for its signing certificate. The SP
    only decrypts with an RSA key, so its metadata does not advertise encryption for an ECDSA certificate. An IdP that
    signs with ECDSA can have an RSA or an elliptic curve `EncryptionKey`. XML signatures are verified against `xmlsec1` 1.3.13
    in both directions, on P-256, P-384 and P-521. HTTP-Redirect signatures are covered by unit tests only, and other
    implementations have not been tested.

[^scoping]: The IdP parses `Scoping` and hands it to the application, and never proxies, so no `Scoping` makes it
refuse a request. The SP sends `samlsp.Config.Scoping`, and returns a `ProxyRestriction` with the assertion
without acting on it. See **Scoping and ProxyRestriction** in the documentation of `samlidp`.

[^protoext]: Every request and response has `Extensions`, a `*ProtocolExtensions` that keeps each extension element
    whole, with its attributes, text and children, and `Find` to look one up by namespace and name. The IdP hands
    those of a request to the application (`samlidp.AuthnRequest.Request.Extensions`) without acting on any, but for the
    channel bindings that ECP refuses. `samlidp.Issuance.ResponseExtensions` (`samlidp.ServiceProviderIssuance.ResponseExtensions`
    for each SP) are sent in the `Response` of single sign-on, and an error `Response`, after its `Signature` and
    covered by it, which signs the `Response` even if only the assertion is otherwise. Each must be in a namespace
    other than the SAML assertion and protocol namespaces (SAMLCore §3.2.1), or nothing is sent. The SP parses them
    on what it receives, and doesn't send any.

[^attrext]: `Attribute.OriginalIssuer` and `Attribute.LastModified` are the XML attributes of the SAML V2.0 Attribute
    Extensions, marshalled with the prefix `ext`, and `Attribute.Attrs` keeps any other XML attribute, such as
    `x500:Encoding`, with its namespace, which an assertion writes with the prefix `x500`. They are kept in assertions,
    metadata (`RequestedAttribute` and `mdattr:EntityAttributes`) and queries. An attribute of the `Session` with them
    is released with them. A `LastModified` that isn't a time is kept in `Attrs` rather than refused.

[^x500]: The SAML V2.0 X.500/LDAP Attribute Profile, whose §2.4 has an attribute named by an OID in the URI name format
    state `x500:Encoding="LDAP"`. Every `urn:oid:` attribute `samlidp.DefaultAssertionMaker` makes does. `NewX500Attribute` and
    `NewX500BinaryAttribute` build one for `Session.CustomAttributes`, which are otherwise sent as given, and so are
    not given the encoding unless built with them. An `AttributeReleasePolicy` can drop the encoding for a service
    provider that objects to it by clearing `Attrs` on the candidate. The subject-id and pairwise-id attributes belong
    to another profile and don't state it, nor does an attribute under a name the SP chose.
    `AttributeNameFormatUnspecified`, `AttributeNameFormatURI` and `AttributeNameFormatBasic` are the name formats.
    The SP keeps the XML attribute in `Attribute.Attrs` and doesn't act on it. The Kerberos Attribute Profile is not
    supported.

[^ecp]: The base profile of SAMLProfiles §4.2. The channel bindings, holder-of-key confirmation and delegation of the
    ECP v2.0 extension are not supported, see the package documentation.

#### Metadata

| Feature                      | IdP | SP |
|:-----------------------------|:---:|:--:|
| Publish own metadata         | ✅  | ✅ |
| Consume `EntityDescriptor`   | ✅  | ✅ |
| Consume `EntitiesDescriptor` | ✅  | ✅ |
| Sign published metadata      | ✅  | ✅ |
| Verify metadata signatures   | ✅  | ✅ |
| Load metadata from a URL or a file, and refresh it[^mdrefresh] | ✅  | ✅ |
| Refuse metadata with no `validUntil`, or one too far ahead (SAML2Int SDP-MD03)[^mdrefresh] | ✅  | ⚠️ |
| Publish UI, organization, contacts, scopes, entity attributes[^mdext] | ✅  | ❌ |
| Consume metadata extensions[^mdext] | ✅  | ⚠️ |

[^mdext]: `mdui:UIInfo` and `mdui:DiscoHints`, `mdattr:EntityAttributes`, `shibmd:Scope`, `mdrpi:RegistrationInfo`
    and `mdrpi:PublicationInfo`, `alg:DigestMethod` and `alg:SigningMethod` are typed, and every other extension is kept as it was parsed. The SP parses them
    with the metadata of an IdP but doesn't act on them, except for `alg:SigningMethod` and `alg:DigestMethod`, which
    it signs by, see the package documentation.

[^mdrefresh]: `samlidp.ServiceProviderMetadataResolver` for the IdP and `samlsp.IdentityProviderMetadataResolver` for the SP, see the
    package documentation. The SP always refuses metadata that has expired, and refuses metadata with no `validUntil`, or one too
    far ahead, only if `MaxValidity` is set.
