<!--
SPDX-FileCopyrightText: 2026 Authelia

SPDX-License-Identifier: BSD-2-Clause
-->

# Keycloak

[Keycloak](https://www.keycloak.org) is an identity server. It works in both roles: a SAML client makes it the identity provider of an
application, and a SAML identity provider in one of its realms makes it a service provider that sends its users elsewhere to log in.

Where Keycloak departs from the specifications, this page says **spec violation** and links to the section. Everything else is allowed by
the specifications.

## Version 26.8.4

Tested in development mode, with a realm that the tests make. To run the tests again, see
[testdata/interop/live/README.md](../../testdata/interop/live/README.md).

### As the identity provider

These work, with `ServiceProvider`:

- Login with the HTTP-Redirect and HTTP-POST bindings, a response by HTTP-POST or HTTP-Artifact, and login that Keycloak starts.
- Responses where the response, the assertion or both are signed, with RSA-SHA256 or RSA-SHA512, and assertions encrypted with AES-GCM or
  AES-CBC.
- The NameID formats email address, persistent, transient and unspecified.
- `ForceAuthn`, `IsPassive` and `RequestAcsByIndex`.
- Logout with HTTP-Redirect and HTTP-POST, and logout that Keycloak passes on through the browser, over SOAP, or from its server by
  HTTP-POST.

```go
metadata, err := middleware.FetchMetadata(ctx, http.DefaultClient, url.URL{
	Scheme: "https", Host: "keycloak.example.com", Path: "/realms/example/protocol/saml/descriptor",
}, middleware.MetadataOptions{})
if err != nil {
	return err
}

sp := saml.NewServiceProvider(&saml.ServiceProviderStore{
	IDPMetadata: metadata,
}, &saml.ServiceProviderConfig{
	EntityID:          "https://app.example.com/saml/metadata",
	Key:               key,
	Certificate:       certificate,
	MetadataURL:       url.URL{Scheme: "https", Host: "app.example.com", Path: "/saml/metadata"},
	AcsURL:            url.URL{Scheme: "https", Host: "app.example.com", Path: "/saml/acs"},
	SloURL:            url.URL{Scheme: "https", Host: "app.example.com", Path: "/saml/slo"},
	LogoutBindings:    []string{saml.HTTPPostBinding, saml.HTTPRedirectBinding},
	AuthnNameIDFormat: saml.PersistentNameIDFormat, // Otherwise the NameID is the username.
})
```

#### Before you start

- **Import the metadata of the service provider** as a new client. That takes over the endpoints and the certificates, requires signed
  requests, which `ServiceProvider` sends, and turns on _Sign documents_, _Sign assertions_, _Encrypt assertions_ and
  _Front channel logout_. Leave those on.
- **Add mappers for attributes.** A client that is imported has none for the email address or the name.

#### Spec violations

- **Leave _Sign documents_ on.** Without it, no logout message is signed. The user is logged out at Keycloak, but `ServiceProvider`
  refuses the answer with `ErrSignatureRequired`. `AllowUnsignedLogoutResponse` accepts it. Nothing accepts an unsigned `LogoutRequest`, so
  a logout that starts at another application doesn't end the session at yours, and stops there with an error.

  **Spec violation:** the sender of a logout message has to authenticate itself, and with these bindings only a signature does that:
  [SAML Profiles §4.4.4.1 and §4.4.4.2](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **Don't set `RequestedAuthnContext`** with the comparison `exact`. Keycloak ignores it and answers with success and the context
  `unspecified`, so `ServiceProvider` refuses the login with `ErrAuthnContextMismatch`. That is the right answer, since nothing says that the
  user logged in the way you asked for.

  **Spec violation:** the context has to be one of those requested, or the status `NoAuthnContext`:
  [SAML Core §3.3.2.2.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **A successful logout can be partial.** Keycloak answers with plain success when it could not reach another application, whose session
  then goes on. Nothing in the answer tells you.

  **Spec violation:** the answer has to have the second-level status `PartialLogout`:
  [SAML Core §3.7.3.2](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **Don't set `EncryptNameID`.** The user is left on an error page of Keycloak that says "Unsupported NameIDFormat", and your application
  isn't told. _Encrypt assertions_ hides the NameID as well.

  **Spec violation:** a `NameIDPolicy` that isn't accepted has to be answered with a `Response` that has an error status:
  [SAML Core §3.4.1.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **Leave _Force name ID format_ off** if you set `AuthnNameIDFormat`. With it, the NameID has the format of the client, whatever was
  requested, and `ServiceProvider` refuses the login with `ErrNameIDPolicyNotMet`. If you can't change the setting,
  `AllowOtherNameIDFormat` accepts it. Then check the `Format` before you use the NameID.

  **Spec violation:** the format has to be the one that was requested:
  [SAML Errata E15](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.pdf).

#### Allowed, but good to know

- **AES-CBC needs a signed response.** If you choose a CBC algorithm for the client and turn off _Sign documents_, the login is refused,
  since ciphertext that nothing protects can be used to find out what is in it
  ([SAML Errata E93](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.pdf)). The default is AES-GCM.
- **The NameID is the username by default,** with the format `unspecified`. Set `AuthnNameIDFormat` for another.
- **Without _Front channel logout_, Keycloak sends the logout from its server.** It uses the _Logout Service SOAP Binding URL_ of the
  client if there is one, and otherwise posts the form of the HTTP-POST binding, which is made for a browser. `HandleLogoutRequest` answers
  both, but Keycloak has to be able to reach your application, and there is no cookie, so find the session by the NameID and the
  `SessionIndex`.
- **Login that Keycloak starts** needs an _IDP-Initiated SSO URL name_ for the client, and `AllowIDPInitiated`.

### As the service provider

These work, with `IdentityProvider`:

- Login with the HTTP-Redirect and HTTP-POST bindings, a response by HTTP-POST or HTTP-Artifact, and login that `IdentityProvider` starts.
- Signed and encrypted assertions, an encrypted NameID, and requests signed with RSA-SHA256 or RSA-SHA512.
- The NameID formats persistent, transient and email address.
- `ForceAuthn` and an `exact` `RequestedAuthnContext`.
- Logout that starts at either side.

```go
idp := saml.NewIdentityProvider(store, &saml.IdentityProviderConfig{
	SigningKeys:     []saml.SigningKey{{Signer: signer, Certificate: certificate}},
	MetadataURL:     url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/metadata"},
	SSOURL:          url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/sso"},
	LogoutURL:       url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/slo"},
	SessionProvider: sessions,
	NameIDProvider:  saml.PersistentNameIDProvider{Secret: secret}, // Keycloak needs an identifier that stays the same.
})
```

#### Before you start

- **Import the metadata of the identity provider** in Keycloak. That turns on the validation of signatures.
- **Turn on _Want AuthnRequests signed_.** The import leaves it off, and it is also what has Keycloak sign its logout messages.
- **Check _NameID policy format_.** The import takes the first format in the metadata. That is persistent with a
  `PersistentNameIDProvider`. Without one it is transient, which Keycloak refuses to save unless _Principal type_ is an attribute, since a
  transient identifier is another one each time.
- **Add mappers for the email address and the name,** by _Attribute Name_. Without them Keycloak asks the user.
- **Register the metadata that Keycloak has** at `/realms/<realm>/broker/<alias>/endpoint/descriptor`, after you have done all of this, and
  again when you change it. It lists the attributes that the mappers need, and the certificates.

#### Spec violations

- **Turn on _Want AuthnRequests signed_,** as above. Without it a `LogoutRequest` isn't signed, so `IdentityProvider` refuses it and the
  session goes on, although the user has asked to log out. The answer to a `LogoutRequest` isn't signed either, so a logout that starts at the
  identity provider is reported as partial. If you can't change the setting, `UnsignedLogoutPolicy` accepts the request, but only ends the
  session of the browser that sent it. The `LogoutSessionProvider` then has to be a `BrowserLogoutSessionProvider`:

  ```go
  config.UnsignedLogoutPolicy = saml.UnsignedLogoutServiceProviders{"https://keycloak.example.com/realms/example"}
  ```

  **Spec violation:** both have to be signed with the HTTP-Redirect and HTTP-POST bindings:
  [SAML Profiles §4.4.3.1 and §4.4.3.4](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **Give each mapper an _Attribute Name_,** not only a _Friendly name_. The metadata of Keycloak otherwise asks for an attribute without a
  name, which `IdentityProvider` doesn't release, so Keycloak asks the user for it. If you can't change the mappers, match the friendly
  name:

  ```go
  config.AttributeReleasePolicy = saml.DefaultAttributeReleasePolicy{MatchFriendlyName: true}
  ```

  **Spec violation:** `Name` is required, and a friendly name must not identify an attribute:
  [SAML Core §2.7.3.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf), which
  [SAML Metadata §2.4.4.2](https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf) extends.
- **Leave _HTTP-POST binding response_ on.** Without it Keycloak asks for the response with the HTTP-Redirect binding, and
  `IdentityProvider` refuses the login.

  **Spec violation:** a response must not use that binding:
  [SAML Profiles §4.1.2](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **Don't encrypt single attributes,** which `AttributeServiceProviders` of `DefaultElementEncryptionPolicy` does. Keycloak fails with an
  internal server error. Turn on _Want Assertions encrypted_ in Keycloak instead, which encrypts all of them with the assertion.

  **Spec violation:** an `EncryptedAttribute` has to be understood wherever an `Attribute` is:
  [SAML Conformance §3.4](https://docs.oasis-open.org/security/saml/v2.0/saml-conformance-2.0-os.pdf).

#### Allowed, but good to know

- **RSA-SHA1 is refused.** Choose another _Signature algorithm_ in Keycloak. The one that it uses by default works.
- **The realm needs a key for encryption** if you turn on _Want Assertions encrypted_. A new realm has one, with the algorithm RSA-OAEP. If
  you replace the keys of a realm, add one.
- **Login that the identity provider starts** isn't accepted at the endpoint in the metadata. Keycloak wants to know the client that the user
  goes to, so give a SAML client an _IDP-Initiated SSO URL name_, and add
  `/realms/<realm>/broker/<alias>/endpoint/clients/<name>` as an `AssertionConsumerService` to the metadata that you register.
