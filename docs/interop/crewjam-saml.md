<!--
SPDX-FileCopyrightText: 2026 Authelia

SPDX-License-Identifier: BSD-2-Clause
-->

# crewjam/saml

[github.com/crewjam/saml](https://github.com/crewjam/saml) is the Go library that this one is a fork of. Its repository has a server,
[gosamldev](https://github.com/crewjam/saml/tree/main/tools/gosamldev), which runs at [gosaml.dev](https://gosaml.dev). It makes identity
providers and service providers to test with, and is what was tried here in both roles.

An application that is built with the library can be set up in another way than the server is. Where the server departs from the
specifications, this page says **spec violation** and links to the section. Everything else is allowed by the specifications.

## Commit 2361eaa, of 2026-12-24

The server isn't in a release, so this is the commit that was tested, over HTTP. The server only connects to public addresses, and the image
of the tests takes that check out, so that artifacts and logout over SOAP can be tested on one machine. Nothing else is changed. To run the
tests again, see [testdata/interop/live/README.md](../../testdata/interop/live/README.md).

### As the identity provider

These work, with `ServiceProvider`:

- Login with the HTTP-Redirect and HTTP-POST bindings, a response by HTTP-POST or HTTP-Artifact, and login that the server starts.
- Responses where the response, the assertion or both are signed, with RSA-SHA256, RSA-SHA384 or RSA-SHA512, and requests that are signed
  with RSA or ECDSA.
- Assertions encrypted with AES-GCM or AES-CBC, and an encrypted NameID.
- The NameID formats email address, persistent and transient.
- `ForceAuthn`, `IsPassive`, `RequestedAuthnContext` and `RequestAcsByIndex`. What can't be satisfied is answered with the right status,
  such as `NoPassive`, `NoAuthnContext` or `InvalidNameIDPolicy`.
- Logout with HTTP-Redirect and HTTP-POST, and logout that the server starts or passes on through the browser or over SOAP. If another
  application fails to log out, the answer says `PartialLogout`, and `ServiceProvider` returns `ErrPartialLogout`.

```go
metadata, err := middleware.FetchMetadata(ctx, http.DefaultClient, url.URL{
	Scheme: "https", Host: "gosaml.dev", Path: "/idp/comic-krill/metadata",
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

- **Paste the metadata of the service provider** on the page of the identity provider. The server also fetches it from the entity ID if that
  is a URL, but only from a public address.
- **Fetch the metadata again** when you make a new identity provider. They are deleted after a day.

#### Spec violations

These are in the server and not in the library, which leaves the identifiers to the application.

- **The persistent NameID isn't opaque.** It is the NameID that the user has on the page of the identity provider, by default the email
  address, and the same for every service provider. Give the user another NameID if your application depends on what it looks like.

  **Spec violation:** it has to be a pseudo-random value that doesn't reveal who the user is, and be specific to the service provider:
  [SAML Core §8.3.7](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **The transient NameID is short.** It has 63 random bits. That does no harm in a test, but don't take it as an example.

  **Spec violation:** the probability that two are the same must be at most 2<sup>-128</sup>:
  [SAML Core §8.3.8 and §1.3.4](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **Any NameID format is accepted.** If you set `AuthnNameIDFormat` to one that isn't in the metadata, such as `X509SubjectName`, the server
  sends the NameID of the user with that format, so a login with it says nothing about whether your application reads it correctly.

  **Spec violation:** the value has to be what the format says, or the answer an error:
  [SAML Core §8.3 and §3.4.1.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).

#### Allowed, but good to know

- **Don't set `EncryptNameID` if you need logout.** Login works, but the metadata of the server has no encryption key. `ServiceProvider`
  doesn't send the NameID in plaintext then, so `MakeSessionLogoutRequest` returns an error. The assertion is encrypted as a whole anyway,
  which hides the NameID as well.
- **The Entra ID profile is refused as it is.** It encrypts with AES-CBC and only signs the assertion, and `ServiceProvider` refuses that,
  since ciphertext that nothing protects can be used to find out what is in it
  ([SAML Errata E93](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.pdf)). Set _Encryption_ to AES-GCM or
  off, or sign the response too. The profiles of Okta and Shibboleth work. They only imitate those products, so they don't replace a test
  with the real one.
- **The `SessionIndex` is the same for every service provider,** except with the Entra ID profile. The specification recommends one that
  can't be used to correlate what a user does ([SAML Core §2.7.2](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf)).
- **Requests don't have to be signed,** unless you turn that on. `ServiceProvider` signs them.

### As the service provider

These work, with `IdentityProvider`:

- Login with the HTTP-Redirect, HTTP-POST and HTTP-POST-SimpleSign bindings, a response by HTTP-POST or HTTP-Artifact, and login that
  `IdentityProvider` starts.
- Responses where the response, the assertion or both are signed, with RSA or ECDSA.
- Assertions encrypted with AES-GCM or AES-CBC, and an encrypted NameID or encrypted attributes.
- The NameID formats email address, persistent and transient.
- `ForceAuthn`, `IsPassive` and `RequestedAuthnContext`.
- Logout that starts at either side. `IdentityProvider` can send it with HTTP-Redirect, HTTP-POST or SOAP, and with an encrypted NameID.

The server refuses a response that was changed or that it has seen before, and a `LogoutRequest` with no signature.

```go
idp := saml.NewIdentityProvider(store, &saml.IdentityProviderConfig{
	SigningKeys:     []saml.SigningKey{{Signer: signer, Certificate: certificate}},
	MetadataURL:     url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/metadata"},
	SSOURL:          url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/sso"},
	LogoutURL:       url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/slo"},
	SessionProvider: sessions,
	NameIDProvider:  saml.PersistentNameIDProvider{Secret: secret},
})
```

#### Before you start

- **Paste the metadata of the identity provider** on the page of the service provider.
- **Add the attributes that you want to see.** The metadata of the server asks for none, so `IdentityProvider` releases none. Add them to
  the metadata that you register:

  ```go
  metadata.SPSSODescriptors[0].AttributeConsumingServices = []saml.AttributeConsumingService{{
  	ServiceNames: []saml.LocalizedName{{Lang: "en", Value: "gosaml.dev"}},
  	RequestedAttributes: []saml.RequestedAttribute{{Attribute: saml.Attribute{
  		Name: saml.MailAttributeName, NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
  	}}},
  }}
  ```

#### Allowed, but good to know

- **A response that answers no request is accepted,** unless you turn off _Accept IdP-initiated logins_.
- **AES-CBC needs a signed response,** as `ServiceProvider` does. Don't set `AllowUnsignedCBC` for it.
- **The metadata has `validUntil` twice,** on the root and on the role. The specification recommends only the root
  ([SAML Metadata §2.3.2](https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf)).
