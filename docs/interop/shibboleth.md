<!--
SPDX-FileCopyrightText: 2026 Authelia

SPDX-License-Identifier: BSD-2-Clause
-->

# Shibboleth

[Shibboleth](https://www.shibboleth.net) is two products that are used apart from each other: an identity provider, which is written in
Java, and a service provider, which is a module for a web server. This page is about both. Both are built on OpenSAML.

Where Shibboleth departs from the specifications, this page says **spec violation** and links to the section. Everything else is allowed by
the specifications.

To run the tests again, see [testdata/interop/live/README.md](../../testdata/interop/live/README.md).

## Shibboleth IdP, version 5.3.0

Tested on Tomcat 10.1, with a password file for the login.

These work, with `ServiceProvider`:

- Login with the HTTP-Redirect, HTTP-POST and HTTP-POST-SimpleSign bindings, a response by HTTP-POST, HTTP-POST-SimpleSign or
  HTTP-Artifact, and login that Shibboleth starts.
- Responses where the response, the assertion or both are signed, with RSA-SHA256, RSA-SHA512 or ECDSA-SHA256.
- Assertions encrypted with AES-GCM or AES-CBC, and RSA-OAEP with SHA-1 or SHA-256. Shibboleth takes the algorithms from the metadata of
  the service provider.
- The NameID formats email address, persistent and transient, and an encrypted NameID.
- `ForceAuthn`, `IsPassive`, `RequestedAuthnContext` and `RequestAcsByIndex`.
- Logout with HTTP-Redirect, HTTP-POST and HTTP-POST-SimpleSign, and logout that Shibboleth passes on with those or over SOAP.
- Attribute queries, and the Enhanced Client or Proxy profile.

```go
metadata, err := middleware.FetchMetadata(ctx, http.DefaultClient, url.URL{
	Scheme: "https", Host: "idp.example.org", Path: "/idp/shibboleth",
}, middleware.MetadataOptions{})
if err != nil {
	return err
}

config := &saml.ServiceProviderConfig{
	EntityID:          "https://app.example.com/saml/metadata",
	Key:               key,
	Certificate:       certificate,
	MetadataURL:       url.URL{Scheme: "https", Host: "app.example.com", Path: "/saml/metadata"},
	AcsURL:            url.URL{Scheme: "https", Host: "app.example.com", Path: "/saml/acs"},
	SloURL:            url.URL{Scheme: "https", Host: "app.example.com", Path: "/saml/slo"},
	AuthnNameIDFormat: saml.PersistentNameIDFormat, // Otherwise the NameID is transient.
}

sp := saml.NewServiceProvider(&saml.ServiceProviderStore{
	IDPMetadata: metadata,
}, config)
```

#### Before you start

- **Give Shibboleth the metadata of the service provider,** with a `MetadataProvider` in `metadata-providers.xml`.
- **Release the attributes** to it in `attribute-filter.xml`. Without a rule for your service provider there are none in the assertion.
- **Check the endpoints in `idp-metadata.xml`.** Shibboleth doesn't change that file when you change its settings, so add what you turn on,
  such as the logout endpoints.
- **Turn on what you need.** Attribute queries are a profile that a relying party has to be given in `relying-party.xml`, and a NameID that
  is persistent or an email address needs a generator in `saml-nameid.xml`.

#### Spec violations

- **Use an RSA key, or only HTTP-POST.** With an elliptic curve key, Shibboleth writes the signatures of the HTTP-Redirect and
  HTTP-POST-SimpleSign bindings in another encoding, and only accepts that encoding from others.

  If Shibboleth signs with such a key, `ServiceProvider` refuses its logout messages. List only HTTP-POST in `LogoutBindings`, or accept the
  other encoding:

  ```go
  config.AcceptDERSignatures = true
  ```

  If your service provider has such a key, Shibboleth refuses its requests with those two bindings, and no setting changes that. Send them
  with HTTP-POST. Signatures inside the XML are right on both sides.

  **Spec violation:** the value of an ECDSA signature is the two numbers r and s, one after the other, and not DER:
  [XML Signature §6.4.3](https://www.w3.org/TR/xmldsig-core1/#sec-ECDSA), which defines the algorithm that
  [SAML Bindings §3.4.4.1](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf) has the message name.
- **A successful logout can be partial.** Through the browser, Shibboleth answers with plain success when it could not reach another
  application, whose session then goes on. Nothing in the answer tells you.

  **Spec violation:** the answer has to have the second-level status `PartialLogout`:
  [SAML Core §3.7.3.2](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).

#### Allowed, but good to know

- **The user stays at Shibboleth after a logout.** If there are other applications, it first asks whether to log out of those too. It then
  sends the answer to your application in a hidden frame, so the page at `SloURL` has to work in one.
- **Login that Shibboleth starts is refused if your metadata has `AuthnRequestsSigned`,** since such a login has no signed request. Set
  `SendUnsignedAuthnRequests` if you need it, as well as `AllowIDPInitiated`.
- **An `IDPList` is ignored.** Shibboleth logs the user in itself, also when the list only names other identity providers.
- **A wrong password in the Enhanced Client or Proxy profile** is answered with a `Response` that has the status `AuthnFailed`, and not with
  the HTTP status 401.

## Shibboleth SP, version 3.6.1

Tested with Apache httpd on Rocky Linux 9. Version 4, which is newer, has not been tested.

These work, with `IdentityProvider`:

- Login with the HTTP-Redirect, HTTP-POST and HTTP-POST-SimpleSign bindings, a response by HTTP-POST, HTTP-POST-SimpleSign or
  HTTP-Artifact, and login that `IdentityProvider` starts.
- Responses where the response, the assertion or both are signed, with RSA-SHA512 or ECDSA-SHA256, and requests that Shibboleth signs with
  RSA-SHA256 or ECDSA-SHA256.
- Assertions encrypted with AES-GCM or AES-CBC, and an encrypted NameID in either direction.
- The NameID formats email address, persistent and transient.
- `forceAuthn`, `isPassive` and `authnContextClassRef`.
- Logout that starts at either side, with HTTP-Redirect or HTTP-POST, and over SOAP from the identity provider.
- Attribute queries, and the Enhanced Client or Proxy profile.

```go
idp := saml.NewIdentityProvider(store, &saml.IdentityProviderConfig{
	SigningKeys:     []saml.SigningKey{{Signer: signer, Certificate: certificate}},
	MetadataURL:     url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/metadata"},
	SSOURL:          url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/sso"},
	LogoutURL:       url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/slo"},
	SessionProvider: sessions,
	MetadataInfo:    saml.MetadataInfo{Scopes: []string{"example.com"}}, // For attributes such as eduPersonPrincipalName.
})
```

#### Before you start

- **Set `signing="true"`** in `ApplicationDefaults` of `shibboleth2.xml`. `IdentityProvider` refuses a `LogoutRequest` that isn't signed.
- **Give Shibboleth the metadata of the identity provider,** with a `MetadataProvider`.
- **Register the metadata that Shibboleth has** at `/Shibboleth.sso/Metadata`, which is only an example until you have read it. It asks for no
  attributes, so `IdentityProvider` releases none. Add an `AttributeConsumingService` to the `MetadataGenerator`, or decide with an
  `AttributeReleasePolicy`.
- **Look at `attribute-map.xml`.** The entries for the email address and the name are there, but commented out.
- **Set `Scopes`,** as above. Shibboleth drops an `eduPersonPrincipalName` whose part after the @ isn't one of them.

#### Spec violations

- **Don't encrypt every attribute on its own,** which `AttributeServiceProviders` of `DefaultElementEncryptionPolicy` does. Shibboleth
  refuses the login with "AttributeStatement must have at least one Attribute". Assertions are encrypted as a whole by default, which hides
  the attributes as well.

  **Spec violation:** a statement needs an `Attribute` or an `EncryptedAttribute`, and either is enough:
  [SAML Core §2.7.3](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **Don't set `signing="false"`** for the identity provider. The `LogoutRequest` is then not signed, so `IdentityProvider` refuses it and its
  session goes on. If you can't change that, `UnsignedLogoutPolicy` accepts the request, but only ends the session of the browser that sent
  it. The `LogoutSessionProvider` then has to be a `BrowserLogoutSessionProvider`:

  ```go
  config.UnsignedLogoutPolicy = saml.UnsignedLogoutServiceProviders{"https://app.example.org/shibboleth"}
  ```

  **Spec violation:** it has to be signed with the HTTP-Redirect and HTTP-POST bindings:
  [SAML Profiles §4.4.3.1](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).

#### Allowed, but good to know

- **Give each session an `Index` of its own.** After a logout that starts at the identity provider, Shibboleth refuses another login with the
  same `SessionIndex`: "A logout message from your identity provider has blocked your login attempt".
- **Artifacts and attribute queries need https.** Shibboleth refuses to send them to an http address unless `requireConfidentiality` is
  `false`.
- **Shibboleth says that it needs no answer to its `LogoutRequest`,** with the `Asynchronous` extension. `IdentityProvider` doesn't support
  that extension and answers, which Shibboleth accepts. `asynchronous="false"` leaves the extension out.
