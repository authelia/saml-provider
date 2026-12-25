<!--
SPDX-FileCopyrightText: 2026 Authelia

SPDX-License-Identifier: BSD-2-Clause
-->

# node-saml

[node-saml](https://github.com/node-saml/node-saml) is a SAML library for service providers on Node.js. passport-saml, which many
applications use with Passport, is built on it. It has no identity provider.

Where node-saml departs from the specifications, this page says **spec violation** and links to the section. Everything else is allowed by
the specifications.

## Version 5.2.0

Tested without a server: node-saml made the messages in `testdata/interop/node-saml`, which `go test ./...` replays, and it checked the
messages of this library. To make and check them again, which needs Node.js and npm, run `testdata/interop/node-saml/generate.sh`. See
[testdata/interop/node-saml/README.md](../../testdata/interop/node-saml/README.md).

### As the service provider

These work, with `IdentityProvider`:

- Login with the HTTP-Redirect and HTTP-POST bindings, with requests signed with RSA-SHA256 or RSA-SHA512, and a response by HTTP-POST.
- Signed responses and assertions, and encrypted assertions.
- The NameID formats transient and email address.
- Logout that starts at node-saml, with HTTP-Redirect.
- Logout that starts at the identity provider, with HTTP-POST, which node-saml answers with HTTP-Redirect.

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

These are the options of node-saml that matter here:

```js
const saml = new SAML({
  issuer: "https://app.example.com/saml/metadata",
  callbackUrl: "https://app.example.com/saml/acs",
  logoutCallbackUrl: "https://app.example.com/saml/slo",
  entryPoint: "https://idp.example.com/saml/sso",
  logoutUrl: "https://idp.example.com/saml/slo",
  idpIssuer: "https://idp.example.com/saml/metadata",
  idpCert,
  privateKey,
  publicCert,
  signatureAlgorithm: "sha256",
  digestAlgorithm: "sha256",
  skipRequestCompression: false, // Login with the HTTP-POST binding needs a second SAML, see below.
  validateInResponseTo: "always",
  rejectReplayedAssertions: true,
  metadataAttributeConsumingServices: [{
    "@index": "0",
    ServiceName: [{ "@xml:lang": "en", "#text": "Example" }],
    RequestedAttribute: [{
      "@Name": "urn:oid:0.9.2342.19200300.100.1.3",
      "@NameFormat": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
    }],
  }],
});
```

- **Register the metadata** that `generateServiceProviderMetadata` makes.
- **`signatureAlgorithm` and `digestAlgorithm`** are SHA-1 without them, which `IdentityProvider` refuses unless `SignatureMethods` and
  `DigestMethods` list it.
- **`metadataAttributeConsumingServices`** puts the attributes in the metadata. `IdentityProvider` only releases those by default, so
  without it there are none.
- **`identifierFormat`** is the email address by default. Set it to the format that your identity provider gives out.

#### Spec violations

- **Use a second `SAML` with `skipRequestCompression` for login with HTTP-POST,** and only for that. By default node-saml compresses a
  login request with that binding too, and `IdentityProvider` refuses it. The option is for every message that a `SAML` sends, and the
  HTTP-Redirect binding needs the compression, so one that has it can't log in or out with HTTP-Redirect. Give both the same
  `cacheProvider`, which is where the IDs of the requests and of the assertions are kept.

  **Spec violation:** with HTTP-POST the message is the XML in base64, and nothing else:
  [SAML Bindings §3.5.4](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf).
- **Set `validateInResponseTo` and `rejectReplayedAssertions`.** By default node-saml accepts the same response again, and one that
  answers a request it never made.

  **Spec violation:** the service provider has to refuse an assertion that is replayed, and one with an `InResponseTo` that isn't the ID of
  its request: [SAML Profiles §4.1.4.3 and §4.1.4.5](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **The `Recipient` isn't checked.** node-saml accepts a response that was meant for another address, and only logs it if `NODE_DEBUG` is
  `node-saml`. It does check the `Audience`, so give every application its own `issuer`.

  **Spec violation:** the `Recipient` has to match the address that the response was sent to:
  [SAML Profiles §4.1.4.3](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **Give `validateRedirectAsync` the query string,** and not a parsed query. With a parsed query it accepts a `LogoutRequest` that isn't
  signed, so anybody can log a user out:

  ```js
  await saml.validateRedirectAsync(req.url.split("?")[1]);
  ```

  **Spec violation:** a session participant has to authenticate the message:
  [SAML Core §3.7.3.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **Only the first `SessionIndex` is returned,** if a `LogoutRequest` has more than one. End every session of the NameID, unless you read the
  others yourself.

  **Spec violation:** the sessions of every `SessionIndex` have to end:
  [SAML Core §3.7.3.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **Set `allowCreate` to `false` for transient identifiers.** node-saml sends `AllowCreate` by default with every format. `IdentityProvider`
  ignores it for this one, so the login works either way, but another identity provider may not.

  **Spec violation:** `AllowCreate` must not be used with the transient format:
  [SAML Errata E14](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.pdf).
- **Don't encrypt the NameID or single attributes,** which `DefaultElementEncryptionPolicy` does. node-saml accepts the login but leaves them out
  of the profile, without an error, also if it has the key. Encrypt the assertion instead: set `decryptionPvk`, and give the certificate to
  `generateServiceProviderMetadata`.

  **Spec violation:** an `EncryptedID` and an `EncryptedAttribute` have to be understood wherever the plain ones are:
  [SAML Conformance §3.4](https://docs.oasis-open.org/security/saml/v2.0/saml-conformance-2.0-os.pdf).

#### Allowed, but good to know

- **It asks for a login with a password.** By default the request has a `RequestedAuthnContext` with `PasswordProtectedTransport` and the
  comparison `exact`. If your users log in with something else, set `authnContext`, or `disableRequestedAuthnContext` to leave it out.
- **The metadata has HTTP-POST for logout, and nothing else,** so that is how `IdentityProvider` sends its logout messages. Handle a
  `LogoutRequest` with `validatePostRequestAsync` and a `LogoutResponse` with `validatePostResponseAsync`.
