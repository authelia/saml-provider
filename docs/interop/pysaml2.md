<!--
SPDX-FileCopyrightText: 2026 Authelia

SPDX-License-Identifier: BSD-2-Clause
-->

# pysaml2

[pysaml2](https://github.com/IdentityPython/pysaml2) is a SAML library for Python, for both roles. Other software is built on it, such as
djangosaml2 and SATOSA, and may set it up in another way. It signs, verifies, encrypts and decrypts with the program xmlsec1.

Where pysaml2 departs from the specifications, this page says **spec violation** and links to the section. Everything else is allowed by
the specifications.

## Version 7.5.5

Tested without a server, with xmlsec1 1.3.13: pysaml2 made the messages in `testdata/interop`, which `go test ./...` replays, and it checked
the messages of this library. To make and check them again, which needs Docker, run `testdata/interop/generate.sh`. See
[testdata/interop/README.md](../../testdata/interop/README.md).

### As the identity provider

These work, with `ServiceProvider`:

- Login requests with the HTTP-Redirect and HTTP-POST bindings, a response by HTTP-POST, and login that pysaml2 starts.
- Responses where the response, the assertion or both are signed, with RSA-SHA256 or RSA-SHA512.
- The NameID formats email address, persistent and transient.
- An error response, such as `NoPassive`.
- Logout with HTTP-Redirect and HTTP-POST, that starts at either side.

```go
config := &saml.ServiceProviderConfig{
	EntityID:       "https://app.example.com/saml/metadata",
	Key:            key,
	Certificate:    certificate,
	MetadataURL:    url.URL{Scheme: "https", Host: "app.example.com", Path: "/saml/metadata"},
	AcsURL:         url.URL{Scheme: "https", Host: "app.example.com", Path: "/saml/acs"},
	SloURL:         url.URL{Scheme: "https", Host: "app.example.com", Path: "/saml/slo"},
	LogoutBindings: []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding},
}

sp := saml.NewServiceProvider(&saml.ServiceProviderStore{
	IDPMetadata: metadata,
}, config)
```

#### Before you start

Set these for the service `idp` of pysaml2:

```python
"sign_response": True,
"signing_algorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
"digest_algorithm": "http://www.w3.org/2001/04/xmlenc#sha256",
"want_authn_requests_signed": True,
"encrypt_assertion": False,
```

- **`signing_algorithm` and `digest_algorithm`** are SHA-1 without them, which `ServiceProvider` refuses unless `SignatureMethods` and
  `DigestMethods` list it.
- **`encrypt_assertion` needs a setting of `ServiceProvider`.** It is off by default. See below.

#### Spec violations

- **Set `sign_response` or `sign_assertion`.** By default pysaml2 signs neither, and `ServiceProvider` refuses the login. There is no setting to
  accept it.

  **Spec violation:** an assertion that is sent by HTTP-POST has to be signed: [SAML Profiles §4.1.4.5](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **Set `want_authn_requests_signed`.** Without it pysaml2 doesn't look at the signature of a request with the HTTP-Redirect binding, even if
  there is one, and also accepts a `LogoutRequest` without one, so anybody can log a user out. `ServiceProvider` signs all of them.

  **Spec violation:** the sender of a `LogoutRequest` has to be authenticated:
  [SAML Core §3.7.3.2](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).

#### Allowed, but good to know

- **Encrypted assertions need Triple DES,** which pysaml2 always encrypts with, whatever the metadata of the service provider lists. It is
  one of the ciphers that [SAML Conformance §4.2](https://docs.oasis-open.org/security/saml/v2.0/saml-conformance-2.0-os.pdf) requires, but it
  is weak, so `ServiceProvider` refuses it unless you list it, and you have to set `sign_response` too. Read the warning of the field first.
  The browser can read an assertion that isn't encrypted, so the other way is to leave out what the user must not see.

  ```go
  config.ContentEncryptionMethods = []string{
  	"http://www.w3.org/2009/xmlenc11#aes128-gcm",
  	"http://www.w3.org/2009/xmlenc11#aes256-gcm",
  	"http://www.w3.org/2001/04/xmlenc#tripledes-cbc",
  }
  ```

  pysaml2 also needs a version of xmlsec1 that it can encrypt with. With 1.3.13 it fails before it sends anything, with an `EncryptError`.
  With the 1.2.37 of Debian 12 the same command works.

### As the service provider

These work, with `IdentityProvider`:

- Login with the HTTP-Redirect and HTTP-POST bindings, and a response by HTTP-POST.
- Assertions encrypted with AES-GCM or AES-CBC, to an RSA key, and an encrypted NameID.
- A request for a user whose NameID is encrypted, and the answer if somebody else is logged in.
- Logout with HTTP-Redirect and HTTP-POST, and logout that starts at the identity provider with HTTP-Redirect.
- An assertion that is fetched with the SAML URI binding.

```go
idp := saml.NewIdentityProvider(store, &saml.IdentityProviderConfig{
	SigningKeys:     []saml.SigningKey{{Signer: signer, Certificate: certificate}},
	MetadataURL:     url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/metadata"},
	SSOURL:          url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/sso"},
	LogoutURL:       url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/slo"},
	SessionProvider: sessions,
})
```

#### Before you start

Set these for the service `sp` of pysaml2:

```python
"authn_requests_signed": True,
"logout_requests_signed": True,
"logout_responses_signed": True,
"signing_algorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
"digest_algorithm": "http://www.w3.org/2001/04/xmlenc#sha256",
"required_attributes": ["mail"],
```

- **`signing_algorithm` and `digest_algorithm`** are SHA-1 without them, which `IdentityProvider` refuses unless `SignatureMethods` and
  `DigestMethods` list it.
- **`required_attributes` or `optional_attributes`** put the attributes in the metadata. `IdentityProvider` only releases those by default.

#### Spec violations

- **Set `logout_requests_signed` and `logout_responses_signed`.** By default pysaml2 signs neither. `IdentityProvider` then refuses its
  `LogoutRequest`, unless an `UnsignedLogoutPolicy` accepts it, and counts a logout that pysaml2 answers as failed.

  **Spec violation:** both have to be signed with the HTTP-Redirect and HTTP-POST bindings:
  [SAML Profiles §4.4.3.1 and §4.4.3.4](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **pysaml2 accepts a `LogoutRequest` from anybody.** With the HTTP-Redirect binding it doesn't look at the signature, so a wrong one is
  accepted, and so is none. The setting that changes this is for an identity provider, but works for a service provider if you set it on the
  configuration:

  ```python
  client.config.setattr("idp", "want_authn_requests_signed", True)
  ```

  Then pass `relay_state`, `sigalg` and `signature` to `handle_logout_request`.

  **Spec violation:** a session participant has to authenticate the message:
  [SAML Core §3.7.3.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **Don't encrypt single attributes,** which `AttributeServiceProviders` of `DefaultElementEncryptionPolicy` does. pysaml2 fails with a
  `TypeError`, and the login with it. Encrypt the assertion instead.

  **Spec violation:** an `EncryptedAttribute` has to be understood wherever an `Attribute` is:
  [SAML Conformance §3.4](https://docs.oasis-open.org/security/saml/v2.0/saml-conformance-2.0-os.pdf).
- **Don't use HTTP-Artifact.** pysaml2 can't verify the signature of any message that it gets over SOAP, since it changes the namespace
  prefixes before it looks. The signature is right: pysaml2 verifies it once that function is replaced by one that leaves the message as it
  is. The same goes for the answers to its queries. Use HTTP-POST for the response.

  **Spec violation:** a service provider has to support Artifact Resolution over SOAP:
  [SAML Conformance §3.2](https://docs.oasis-open.org/security/saml/v2.0/saml-conformance-2.0-os.pdf).

#### Allowed, but good to know

- **Attribute and authentication queries don't work,** for the reason above, and would not if that were fixed. pysaml2 requires a
  `SubjectConfirmation` in the assertion, which is optional ([SAML Core §2.4.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf))
  and has no purpose in the answer to a query without one. For an attribute query that matches nothing it raises `InvalidAssertion`, although
  that answer has to be a success without an assertion ([SAML Core §3.3.4](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf)).
- **It can only ask for an assertion by its ID with the SAML URI binding,** and not over SOAP.
- **pysaml2 only signs with RSA.** It refuses to make a request with an elliptic curve key.
- **It can't decrypt what is encrypted to an elliptic curve key.** xmlsec1 can, but needs options that pysaml2 doesn't give. Use an RSA key for
  `encryption_keypairs`.
- **The signature of a `LogoutResponse` with the HTTP-Redirect binding isn't checked,** and there is no setting for it. Log the user out of
  the application before you send the `LogoutRequest`.
