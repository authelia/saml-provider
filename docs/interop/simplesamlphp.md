<!--
SPDX-FileCopyrightText: 2026 Authelia

SPDX-License-Identifier: BSD-2-Clause
-->

# SimpleSAMLphp

[SimpleSAMLphp](https://simplesamlphp.org) is a SAML implementation in PHP that is configured with PHP files. It works in both roles: as an
identity provider in front of a source of users, and as the service provider of a PHP application.

Where SimpleSAMLphp departs from the specifications, this page says **spec violation** and links to the section. Everything else is allowed
by the specifications.

## Version 2.5.6

Tested over HTTP on PHP 8.4, with an image that the tests build. To run the tests again, see
[testdata/interop/live/README.md](../../testdata/interop/live/README.md).

### As the identity provider

These work, with `ServiceProvider`:

- Login with the HTTP-Redirect and HTTP-POST bindings, a response by HTTP-POST or HTTP-Artifact, and login that SimpleSAMLphp starts.
- Responses where the response, the assertion or both are signed, with RSA-SHA256 or RSA-SHA512.
- Encrypted assertions, and an encrypted NameID in the assertion and in logout messages.
- The NameID formats email address, persistent, transient and unspecified.
- `ForceAuthn`, `IsPassive` and `RequestAcsByIndex`.
- Logout with HTTP-Redirect and HTTP-POST that starts at either side, and logout that SimpleSAMLphp passes on to another application. If
  another application fails to log out, the answer says `PartialLogout`, and `ServiceProvider` returns `ErrPartialLogout`.

```go
metadata, err := middleware.FetchMetadata(ctx, http.DefaultClient, url.URL{
	Scheme: "https", Host: "idp.example.com", Path: "/simplesaml/module.php/saml/idp/metadata",
}, middleware.MetadataOptions{})
if err != nil {
	return err
}

sp := saml.NewServiceProvider(&saml.ServiceProviderStore{
	IDPMetadata: metadata,
}, &saml.ServiceProviderConfig{
	EntityID:       "https://app.example.com/saml/metadata",
	Key:            key,
	Certificate:    certificate,
	MetadataURL:    url.URL{Scheme: "https", Host: "app.example.com", Path: "/saml/metadata"},
	AcsURL:         url.URL{Scheme: "https", Host: "app.example.com", Path: "/saml/acs"},
	SloURL:         url.URL{Scheme: "https", Host: "app.example.com", Path: "/saml/slo"},
	LogoutBindings: []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding},
})
```

#### Before you start

- **Turn on signatures for logout,** in `saml20-idp-hosted.php`. Both are off by default:

  ```php
  'sign.logout' => true,
  'validate.logout' => true,
  ```

- **Name the attributes by OID,** with this in `authproc`. By default they have the names of the user source, such as `mail`:

  ```php
  90 => ['class' => 'core:AttributeMap', 'name2oid'],
  ```

- **Convert the metadata of the service provider** with the metadata converter of SimpleSAMLphp, and put the result in
  `saml20-sp-remote.php`. That has SimpleSAMLphp require signed requests, which `ServiceProvider` sends.

#### Spec violations

- **Set `sign.logout`.** Without it no logout message is signed. The user is logged out at SimpleSAMLphp, but `ServiceProvider` refuses the
  answer with `ErrSignatureRequired`. `AllowUnsignedLogoutResponse` accepts it. Nothing accepts an unsigned `LogoutRequest`, so a logout
  that starts at another application stops at yours with an error, and doesn't end the session there.

  **Spec violation:** the sender of a logout message has to authenticate itself, and with these bindings only a signature does that:
  [SAML Profiles §4.4.4.1 and §4.4.4.2](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **Set `validate.logout`.** Without it a `LogoutRequest` with no signature is accepted, so any website can log your users out.

  **Spec violation:** the sender has to be authenticated:
  [SAML Core §3.7.3.2](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **`RequestedAuthnContext` is ignored.** SimpleSAMLphp answers with success and the context that it always has, so `ServiceProvider` refuses
  the login with `ErrAuthnContextMismatch` if that isn't the one you asked for.

  **Spec violation:** the context has to be one that satisfies the request, or the status `NoAuthnContext`:
  [SAML Core §3.3.2.2.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **Configure each NameID format that you ask for.** SimpleSAMLphp only has transient identifiers until you add a filter to `authproc`, such as
  `saml:PersistentNameID` or `saml:AttributeNameID`. If you set `AuthnNameIDFormat` to one that it doesn't have, it sends another format
  without an error, and `ServiceProvider` refuses the login with `ErrNameIDPolicyNotMet`. `AllowOtherNameIDFormat` accepts it. Then check
  the `Format` before you use the NameID.

  **Spec violation:** the format has to be the one that was requested, or the answer an error:
  [SAML Errata E15](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.pdf).
- **Set `nameid.encryption` if you set `EncryptNameID`,** in the metadata of the service provider. Otherwise the NameID is sent in plaintext,
  and `ServiceProvider` refuses the login with `ErrNameIDPolicyNotMet`. `AllowPlaintextNameID` accepts it.

  **Spec violation:** the assertion has to have an `EncryptedID` if that is requested:
  [SAML Core §3.4.1.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **The `Destination` of a request isn't checked,** so a signed request that was made for another identity provider is accepted. There is
  nothing to do about it.

  **Spec violation:** the recipient has to verify it if the message is signed:
  [SAML Bindings §3.4.5.2 and §3.5.5.2](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf).

#### Allowed, but good to know

- **Keep `saml20.sign.response` on if you encrypt assertions.** `assertion.encryption` uses AES-128 in CBC mode, whatever the metadata lists,
  and `ServiceProvider` refuses that unless the response is signed, since ciphertext that nothing protects can be used to find out what
  is in it ([SAML Errata E93](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.pdf)). It is on by default.
- **HTTP-Artifact breaks the metadata.** With `saml20.sendartifact`, the metadata page is an internal server error that says "Missing default
  binding for ArtifactResolutionService". Load the metadata before you turn it on, and then add the endpoint:

  ```go
  metadata.IDPSSODescriptors[0].ArtifactResolutionServices = []saml.IndexedEndpoint{{
  	Binding:  saml.SOAPBinding,
  	Location: "https://idp.example.com/simplesaml/module.php/saml/idp/artifactResolutionService",
  }}
  ```

- **The metadata only lists HTTP-Redirect.** Add HTTP-POST to `SingleSignOnServiceBinding` and `SingleLogoutServiceBinding` if you want it.
- **A logout ends the session of the browser,** whoever the `LogoutRequest` names, and the answer is success. The specification says that the
  session it names should be ended ([SAML Core §3.7.3.2](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf)).
- **Logout isn't sent over SOAP.** If `SOAPBinding` is the only one in `LogoutBindings`, SimpleSAMLphp sends the browser to that endpoint with
  HTTP-Redirect. `HandleLogoutRequest` answers that too.
- **`IsPassive` without a session** is answered with the status `Responder` and no `NoPassive`, so you can't tell it from another error.
- **Login that SimpleSAMLphp starts** is at `/simplesaml/module.php/saml/idp/singleSignOnService?spentityid=<entity ID>`, and needs
  `AllowIDPInitiated`.

### As the service provider

These work, with `IdentityProvider`:

- Login with the HTTP-Redirect and HTTP-POST bindings, a response by HTTP-POST or HTTP-Artifact, and login that `IdentityProvider` starts.
- Responses where the response, the assertion or both are signed, and requests signed with RSA-SHA256 or RSA-SHA512.
- Assertions encrypted with AES-GCM or AES-CBC, and an encrypted NameID in the assertion and in the logout request.
- The NameID formats email address, persistent, transient and unspecified.
- `ForceAuthn`, `isPassive`, `AuthnContextClassRef`, `ProxyCount` and `IDPList`.
- Logout that starts at either side. `IdentityProvider` can send it with HTTP-Redirect, HTTP-POST or SOAP.

```go
idp := saml.NewIdentityProvider(store, &saml.IdentityProviderConfig{
	SigningKeys:     []saml.SigningKey{{Signer: signer, Certificate: certificate}}, // An RSA key.
	MetadataURL:     url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/metadata"},
	SSOURL:          url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/sso"},
	LogoutURL:       url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/slo"},
	SessionProvider: sessions,
	NameIDProvider:  saml.PersistentNameIDProvider{Secret: secret},
})
```

#### Before you start

- **Give the authentication source a key, and turn on signatures,** in `authsources.php`. The signatures are off by default:

  ```php
  'privatekey' => 'sp.pem',
  'certificate' => 'sp.crt',
  'sign.authnrequest' => true,
  'sign.logout' => true,
  'validate.logout' => true,
  ```

- **List the attributes that you need,** by OID. `IdentityProvider` releases what the metadata asks for, and without this it asks for
  nothing. SimpleSAMLphp only puts them in the metadata if there is a `name`:

  ```php
  'name' => ['en' => 'Example'],
  'attributes' => ['urn:oid:0.9.2342.19200300.100.1.3'],
  ```

- **Set `NameIDPolicy`** if you need a particular format. Without it none is requested:

  ```php
  'NameIDPolicy' => ['Format' => 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', 'AllowCreate' => true],
  ```

- **Convert the metadata of the identity provider** with the metadata converter, and put the result in `saml20-idp-remote.php`.
- **Register the metadata that SimpleSAMLphp has** at `/simplesaml/module.php/saml/sp/metadata/<authentication source>`, after you have done all
  of this, and again when you change it.

#### Spec violations

- **Set `sign.logout`.** Without it a `LogoutRequest` isn't signed, so `IdentityProvider` refuses it and its session goes on, although the user
  has asked to log out. The answer to a `LogoutRequest` isn't signed either, so a logout that starts at the identity provider is reported
  as partial. If you can't change the setting, `UnsignedLogoutPolicy` accepts the request, but only ends the session of the browser that
  sent it. The `LogoutSessionProvider` then has to be a `BrowserLogoutSessionProvider`:

  ```go
  config.UnsignedLogoutPolicy = saml.UnsignedLogoutServiceProviders{"https://app.example.com/simplesaml"}
  ```

  **Spec violation:** both have to be signed with the HTTP-Redirect and HTTP-POST bindings:
  [SAML Profiles §4.4.3.1 and §4.4.3.4](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **Set `validate.logout`.** Without it a `LogoutRequest` with no signature is accepted, and ends the session.

  **Spec violation:** the message has to be authenticated:
  [SAML Core §3.7.3.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **The `RelayState` can be too long.** It is the URL that the user returns to. `IdentityProvider` returns it whatever its length, but keep
  `ReturnTo` short if you use other identity providers too.

  **Spec violation:** it must not be longer than 80 bytes:
  [SAML Bindings §3.4.3](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf).

#### Allowed, but good to know

- **Sign with an RSA key.** SimpleSAMLphp refuses a response that is signed with ECDSA, and says that the certificate signature is invalid.
- **RSA-SHA1 is refused.** Don't choose it as the `signature.algorithm`. The default, RSA-SHA256, works.
- **HTTP-Artifact needs `'AssertionConsumerServiceIndex' => 1`,** which is the endpoint for artifacts in the metadata. Don't set
  `ProtocolBinding` to HTTP-Artifact, as its documentation says: SimpleSAMLphp then looks for a single sign-on service with that binding, and
  fails before it sends anything. It also needs the `soap` extension of PHP.
- **HTTP-Artifact doesn't work with an ordinary TLS certificate.** SimpleSAMLphp only trusts authorities whose certificate is in the metadata of
  the identity provider as a signing key, and publishing one there would have it trusted to sign assertions as well. Use HTTP-POST. A
  self-signed certificate is accepted, whoever made it.
- **Passive login without a session** shows an error page with `NoPassive`, unless the application handles it.
