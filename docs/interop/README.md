<!--
SPDX-FileCopyrightText: 2026 Authelia

SPDX-License-Identifier: BSD-2-Clause
-->

# Interoperability

What this library has been tried with, and what to know when you use it with each. Every page has a section for each version that was
tested. The pages mark each **spec violation**, with a link to the section of the specification. Other versions may differ, and so may a
server that someone else has set up in another way, or built with one of these libraries.

## Identity providers, for `samlsp.Provider` and `samlsp/middleware`

| Identity provider                                                        | Version   | Login             | Logout                          | Encrypted assertions            |
| ------------------------------------------------------------------------ | --------- | ----------------- | ------------------------------- | ------------------------------- |
| [authentik](authentik.md#as-the-identity-provider)                       | 2026.11.1 | Yes               | With settings in authentik      | Yes                             |
| [crewjam/saml](crewjam-saml.md#as-the-identity-provider)                 | 2361eaa   | Yes               | Yes                             | Yes                             |
| [Keycloak](keycloak.md#as-the-identity-provider)                         | 26.8.4    | Yes               | Yes                             | Yes                             |
| [pysaml2](pysaml2.md#as-the-identity-provider)                           | 7.5.5     | With its settings | With its settings               | With `ContentEncryptionMethods` |
| [Shibboleth](shibboleth.md#as-the-identity-provider)                     | 5.3.0     | Yes               | Yes                             | Yes                             |
| [SimpleSAMLphp](simplesamlphp.md#as-the-identity-provider)               | 2.5.6     | Yes               | With a setting in SimpleSAMLphp | Yes                             |
| [WSO2 Identity Server](wso2-identity-server.md#as-the-identity-provider) | 7.3.0     | Yes               | With a setting in WSO2          | Yes                             |

## Service providers, for `samlidp.Provider`

| Service provider                                                        | Version   | Login             | Logout                          | Encrypted assertions |
| ----------------------------------------------------------------------- | --------- | ----------------- | ------------------------------- | -------------------- |
| [authentik](authentik.md#as-the-service-provider)                       | 2026.11.1 | With its settings | No                              | Yes                  |
| [crewjam/saml](crewjam-saml.md#as-the-service-provider)                 | 2361eaa   | Yes               | Yes                             | Yes                  |
| [Keycloak](keycloak.md#as-the-service-provider)                         | 26.8.4    | Yes               | With a setting in Keycloak      | Yes                  |
| [node-saml](node-saml.md#as-the-service-provider)                       | 5.2.0     | With its settings | With its settings               | Yes                  |
| [pysaml2](pysaml2.md#as-the-service-provider)                           | 7.5.5     | With its settings | With its settings               | Yes                  |
| [Shibboleth](shibboleth.md#as-the-service-provider)                     | 3.6.1     | Yes               | With a setting in Shibboleth    | Yes                  |
| [SimpleSAMLphp](simplesamlphp.md#as-the-service-provider)               | 2.5.6     | Yes               | With a setting in SimpleSAMLphp | Yes                  |
| [WSO2 Identity Server](wso2-identity-server.md#as-the-service-provider) | 7.3.0     | Yes               | Only from WSO2, with a setting  | Yes                  |

"With its settings" means that the default settings of the product don't work, and that its page has those that do. A setting of this
library is named where one is needed.

pysaml2 and node-saml are libraries, and were tried by exchanging messages, without a browser. The tests log in to and out of the others,
which run as servers. For crewjam/saml, which is a library too, that is the test server in its repository, and the version is a commit. See [testdata/interop](../../testdata/interop/README.md) and
[testdata/interop/live](../../testdata/interop/live/README.md) to run them again.

## Settings

By default this library does as the specifications say, which includes what they recommend. These settings are for others that don't. Each
gives something up, which its documentation describes, so only use one if you can't change the other side.

For `samlsp.Config`:

| Setting                                           | What it is for                                                                                                                                    | Without it                                 |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------ |
| `AllowUnsignedLogoutResponse`                     | An identity provider that doesn't sign the answer to a logout, such as [Keycloak](keycloak.md#as-the-identity-provider) with _Sign documents_ off | Logout ends with `ErrSignatureRequired`    |
| `AllowMissingResponseIssuer`                      | An identity provider that leaves the `Issuer` out of a signed or encrypted response                                                               | Login ends with `ErrIssuerMismatch`        |
| `AllowOtherNameIDFormat`                          | An identity provider that ignores `AuthnNameIDFormat`, such as [WSO2 Identity Server](wso2-identity-server.md#as-the-identity-provider)           | Login ends with `ErrNameIDPolicyNotMet`    |
| `AllowPlaintextNameID`                            | An identity provider that ignores `EncryptNameID`, such as [SimpleSAMLphp](simplesamlphp.md#as-the-identity-provider) without `nameid.encryption` | Login ends with `ErrNameIDPolicyNotMet`    |
| `ContentEncryptionMethods`, `KeyTransportMethods` | An identity provider that can only encrypt with Triple DES, such as [pysaml2](pysaml2.md#as-the-identity-provider), or with RSA PKCS #1 v1.5      | Both are refused                           |
| `AcceptDERSignatures`                             | ECDSA signatures in DER, such as those of [Shibboleth](shibboleth.md#as-the-identity-provider) with the HTTP-Redirect binding                     | They are refused                           |
| `SendUnsignedAuthnRequests`                       | An identity provider that refuses a signed request                                                                                                | Each request is signed if there is a `Key` |
| `SignatureMethods`, `DigestMethods`               | An identity provider that can only sign with SHA-1                                                                                                | SHA-1 is refused                           |
| `middleware.Options.IgnoreSessionNotOnOrAfter`    | An identity provider that states a time which is of no use                                                                                        | The session ends at that time              |

For `samlidp.Config`:

| Setting                                                   | What it is for                                                                                                                                         | Without it                                               |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------- |
| `UnsignedLogoutPolicy`                                    | A service provider that doesn't sign its `LogoutRequest`, such as [Keycloak](keycloak.md#as-the-service-provider) with _Want AuthnRequests signed_ off | **The user stays logged in,** and the request is refused |
| `samlidp.DefaultAttributeReleasePolicy.MatchFriendlyName` | Metadata that asks for an attribute without its `Name`, such as that of [Keycloak](keycloak.md#as-the-service-provider)                                | The attribute isn't released                             |
| `AcceptDERSignatures`                                     | ECDSA signatures in DER                                                                                                                                | They are refused                                         |
| `LogoutNameIDValueOnly`                                   | A service provider that leaves out the format or the qualifiers of the NameID when it logs out                                                         | The session isn't found                                  |
| `samlidp.ServiceProviderIssuance.AllowUnsignedCBC`        | A service provider that can only decrypt AES-CBC, and refuses a signed response                                                                        | The response is signed too                               |
| `SignatureMethods`, `DigestMethods`                       | A service provider that can only sign with SHA-1                                                                                                       | SHA-1 is refused                                         |

## Not tried yet

- Microsoft Entra ID, Active Directory Federation Services, Okta and Google Workspace, which can't be run in a test.
- ML-DSA signatures and ML-KEM encryption with crewjam/saml, whose test server doesn't turn them on.
- pysaml2 with HTTP-Artifact as the identity provider, and either library with HTTP-POST-SimpleSign or ECP.
