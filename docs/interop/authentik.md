<!--
SPDX-FileCopyrightText: 2026 Authelia

SPDX-License-Identifier: BSD-2-Clause
-->

# authentik

[authentik](https://goauthentik.io) is an identity server. It works in both roles: a SAML provider makes it the identity provider of an
application, and a SAML source makes it a service provider that sends its users elsewhere to log in.

Where authentik departs from the specifications, this page says **spec violation** and links to the section. Everything else is allowed by
the specifications.

## Version 2026.11.1

Tested with the flows and property mappings that authentik makes when it is installed. To run the tests again, see
[testdata/interop/live/README.md](../../testdata/interop/live/README.md).

### As the identity provider

These work, with `ServiceProvider`:

- Login with the HTTP-Redirect and HTTP-POST bindings, a response by HTTP-POST, and login that authentik starts.
- Responses where the response, the assertion or both are signed, with RSA-SHA256, RSA-SHA512 or ECDSA-SHA256, and assertions encrypted
  with AES-GCM or AES-CBC.
- The NameID formats email address, persistent, transient and unspecified.
- `RequestAcsByIndex`.
- Logout with HTTP-Redirect and HTTP-POST, and logout that authentik passes on through the browser or from its server.

```go
metadata, err := middleware.FetchMetadata(ctx, http.DefaultClient, url.URL{
	Scheme: "https", Host: "authentik.example.com", Path: "/application/saml/example/metadata/",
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
	AuthnNameIDFormat: saml.PersistentNameIDFormat,
})
```

#### Before you start

- **Import the metadata of the service provider** with the provider type _SAML Provider from Metadata_. That takes over the endpoints and the certificates,
  requires signed requests, which `ServiceProvider` sends, and turns on the encryption of assertions.
- **Then edit the provider.** Choose the _Signing Certificate_, as the import takes the first key that authentik has, and turn on
  _Sign logout requests_ and _Sign logout response_, which the import leaves off.
- **Choose how logout works.** Only _Back-channel (POST)_ as the _Logout Method_, together with `default-invalidation-flow` as the
  invalidation flow of the provider, ended every session and also answered the application. authentik then has to be able to reach the
  `SloURL` of every application. The first two points below say what happens otherwise.
- **Set the _Issuer override_** to the entity ID in the metadata of authentik, which is the URL of the metadata.
- **Create the application** before you fetch the metadata. Its slug is part of the URL.

#### Spec violations

- **Don't expect a logout to end the session at authentik,** or at other applications, with `default-provider-invalidation-flow`. That flow
  does nothing. authentik answers with success, so `ServiceProvider` reports a logout that worked, but the next login needs no password.

  **Spec violation:** success means that the session at the identity provider has ended, and the answer has to have the second-level status
  `PartialLogout` if a session elsewhere goes on:
  [SAML Core §3.7.3.2](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **Don't combine `default-invalidation-flow` with a front-channel _Logout Method_** if your application waits for the answer. The sessions
  end everywhere, but the browser stays at authentik, and your application never gets a `LogoutResponse`. End your own session before you
  send the request. This is not a problem with _Back-channel (POST)_.

  **Spec violation:** the identity provider has to answer the request:
  [SAML Profiles §4.4.3.5](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **Turn on _Sign logout requests_ and _Sign logout response_.** Without the first, `ServiceProvider` refuses the request with
  `ErrSignatureRequired`, and the session at your application goes on. With _Front-channel (Native)_ the browser also stops there. Nothing
  accepts an unsigned `LogoutRequest`. Without the second, it refuses the answer with the same error, unless you set
  `AllowUnsignedLogoutResponse`.

  **Spec violation:** the sender of a logout message has to authenticate itself, and with these bindings only a signature does that:
  [SAML Profiles §4.4.4.1 and §4.4.4.2](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **Set the _Issuer override_.** A user whose session at authentik has already ended has to log in before the logout goes on. The answer then
  names `authentik` as its issuer, so `ServiceProvider` refuses it. That is with HTTP-Redirect. With HTTP-POST the user ends on an error page
  that says that the request is not signed, whatever the setting, so send the request with HTTP-Redirect.

  **Spec violation:** the issuer has to be the entity ID of the identity provider:
  [SAML Profiles §4.4.4.2](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf). An answer has to be sent in either
  case: [§4.4.3.5](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **A successful logout can be partial.** authentik answers with plain success when it could not reach another application, whose session then
  goes on. Nothing in the answer tells you.

  **Spec violation:** the answer has to have the second-level status `PartialLogout`:
  [SAML Core §3.7.3.2](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **A logout ends the session of the browser, whoever you name.** authentik answers with success to a request with the NameID and the
  `SessionIndex` of someone else. There is no setting for it.

  **Spec violation:** the identity provider has to find the sessions by both:
  [SAML Profiles §4.4.3.2](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **A `LogoutRequest` of authentik doesn't expire.** It has no `NotOnOrAfter`. `ServiceProvider` accepts that, and there is nothing to set.

  **Spec violation:** the identity provider has to set it:
  [SAML Core §3.7.3.2](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **Set _Service Provider Binding_ to Post** if you make the provider by hand or through the API. With Redirect the response arrives in the
  query of the URL, where `ServiceProvider` doesn't read it, and the login fails.

  **Spec violation:** a response must not use the HTTP-Redirect binding:
  [SAML Profiles §4.1.2](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **Set `MaxAuthnAge` if you use `ForceAuthn`.** authentik asks for the password the first time in a session. After that it answers further
  requests from the same session without asking, with the time of the earlier login. `ServiceProvider` refuses such a login with
  `ErrAuthnTooOld`, but only when it is older than `MaxIssueDelay`, or than `MaxAuthnAge` if you set it.

  **Spec violation:** the user has to be authenticated each time:
  [SAML Core §3.4.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **Don't use `IsPassive`.** authentik ignores it. A user who isn't logged in gets the login page, and your application gets no answer.

  **Spec violation:** the identity provider must not take control of the user interface:
  [SAML Core §3.4.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **Don't set `RequestedAuthnContext`** with the comparison `exact`, unless it lists what authentik states. authentik ignores it and answers
  with success, so `ServiceProvider` refuses the login with `ErrAuthnContextMismatch`. That is the right answer, since nothing says that the
  user logged in the way you asked for.

  **Spec violation:** the context has to be one of those requested, or the status `NoAuthnContext`:
  [SAML Core §3.3.2.2.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **Check who logged in** if your request has a `Subject`. authentik ignores it, and answers for whoever is logged in.

  **Spec violation:** the subject of the assertion has to match that of the request:
  [SAML Core §3.4.1.4](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **Don't set `EncryptNameID`,** or ask for a Kerberos or Windows name. The user is left on an error page of authentik that says "Failed to
  process SAML assertion", and your application isn't told. The encryption of assertions hides the NameID as well.

  **Spec violation:** a `NameIDPolicy` that isn't accepted has to be answered with a `Response` that has an error status:
  [SAML Core §3.4.1.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **A persistent NameID is the same for every application,** so two of them can find out that they have the same user. If that matters, make
  a property mapping with this expression, and choose it as the _NameID Property Mapping_ of the provider. Do it before anyone has logged in,
  since it changes the NameID:

  ```python
  import hashlib
  return hashlib.sha256(f"{provider.pk}-{request.user.uid}".encode()).hexdigest()
  ```

  The value also changes if you delete the provider and make it again. The `SessionIndex`, and the attributes that authentik sends by default,
  are still the same for every application.

  **Spec violation:** a persistent identifier has to be specific to the service provider:
  [SAML Core §8.3.7](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf). A `SessionIndex` should not connect them either:
  [§2.7.2](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).

#### Allowed, but good to know

- **AES-CBC needs a signed response.** If you choose a CBC algorithm and turn off _Sign responses_, the login is refused, since ciphertext
  that nothing protects can be used to find out what is in it
  ([SAML Errata E93](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.pdf)). The import chooses AES-GCM.
- **_Back-channel (POST)_ posts the form of the HTTP-POST binding,** which is made for a browser, from the server of authentik.
  `HandleLogoutRequest` answers it, but there is no cookie, so find the session by the NameID and the `SessionIndex`.
- **A provider has one assertion consumer service.** A request that names another URL gets an error page.
- **Unsigned requests get an error page** once the provider has a _Verification Certificate_, which the import sets. Leave
  `SendUnsignedAuthnRequests` off.
- **Login that authentik starts** needs `AllowIDPInitiated`. It begins at `/application/saml/<slug>/init/`.
- **Delete the certificates too** if you delete a provider and import it again with the same name. They are called
  _Provider &lt;name&gt; - SAML Signing Certificate_ and _Provider &lt;name&gt; - SAML Encryption Certificate_, and the import fails with a
  server error while they exist.

### As the service provider

These work, with `IdentityProvider`:

- Login with the HTTP-Redirect and HTTP-POST bindings, a response by HTTP-POST, and login that `IdentityProvider` starts.
- Responses where the response, the assertion or both are signed, and assertions encrypted with AES-GCM or AES-CBC.
- Requests signed with RSA-SHA256, RSA-SHA512 or ECDSA-SHA256, and unsigned requests.
- The NameID formats persistent, email address and unspecified.
- _Force authentication_.

Single logout does not work.

```go
metadata, err := middleware.FetchMetadata(ctx, http.DefaultClient, url.URL{
	Scheme: "https", Host: "authentik.example.com", Path: "/source/saml/example/metadata/",
}, middleware.MetadataOptions{})
if err != nil {
	return err
}

// authentik needs an attribute, and its metadata asks for none.
metadata.SPSSODescriptors[0].AttributeConsumingServices = []saml.AttributeConsumingService{{
	ServiceNames: []saml.LocalizedName{{Lang: "en", Value: "authentik"}},
	RequestedAttributes: []saml.RequestedAttribute{
		{Attribute: saml.Attribute{
			Name:       "urn:oid:0.9.2342.19200300.100.1.3",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
		}},
		{Attribute: saml.Attribute{
			Name:       "urn:oid:2.5.4.42",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
		}},
	},
}}

// The store has to return this metadata for authentik, with the change above, each time it is asked.
idp := saml.NewIdentityProvider(store, &saml.IdentityProviderConfig{
	SigningKeys:     []saml.SigningKey{{Signer: signer, Certificate: certificate}},
	MetadataURL:     url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/metadata"},
	SSOURL:          url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/sso"},
	LogoutURL:       url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/slo"},
	SessionProvider: sessions,
	NameIDProvider:  saml.PersistentNameIDProvider{Secret: secret}, // The default of a source is persistent.
})
```

#### Before you start

- **Choose the _Verification Certificate_,** the signing certificate of the identity provider. **Without it, anyone can log in as anyone.**
  See the first point below.
- **Choose a _Signing Certificate_,** or authentik sends unsigned requests.
- **Release at least one attribute,** as in the example. See the second point below.
- **Add _User Property Mappings_.** Without them the username is the NameID, and the user has no email address or name:

  ```python
  return {
      "email": properties.get("urn:oid:0.9.2342.19200300.100.1.3"),
      "name": properties.get("urn:oid:2.5.4.42"),
  }
  ```

#### Spec violations

- **Always set the _Verification Certificate_.** It is optional, and nothing warns you. Without it authentik doesn't check any signature: in
  our test it logged a user in with a response that was signed with an unknown key.

  **Spec violation:** the service provider has to verify every signature that is present:
  [SAML Profiles §4.1.4.3](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **Don't use single logout.** The logout of a source ends the session at authentik, and then sends the browser to the _SLO URL_ without a
  `LogoutRequest`. If that is the logout URL of `IdentityProvider`, it answers with an error, and its session goes on. Set the _SLO URL_ to a
  page of your own instead, which asks the user whether to log out and then calls `StartLogout`.

  A logout that starts at the identity provider doesn't reach authentik, whose metadata has no endpoint for it. `StartLogout` reports
  authentik as skipped, and the session there goes on until it expires or the user logs out of authentik.

  **Spec violation:** a logout has to be requested with a `LogoutRequest`:
  [SAML Profiles §4.4.3.1](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf). A service provider has to support
  logout from either side: [SAML Conformance §3.2](https://docs.oasis-open.org/security/saml/v2.0/saml-conformance-2.0-os.pdf).
- **Don't encrypt the NameID or single attributes,** which `NameIDServiceProviders` and `AttributeServiceProviders` of
  `DefaultElementEncryptionPolicy` do. authentik says that there is no NameID, or fails with an internal server error. Choose an
  _Encryption Certificate_ in authentik instead, and register its metadata again, which encrypts all of them with the assertion.

  **Spec violation:** both have to be understood wherever the plain element is:
  [SAML Conformance §3.4](https://docs.oasis-open.org/security/saml/v2.0/saml-conformance-2.0-os.pdf).
- **Don't choose the Windows format** as the _NameID Policy_. authentik asks for it by a name that doesn't exist, and `IdentityProvider`
  refuses the request.

  **Spec violation:** the format starts with `urn:oasis:names:tc:SAML:1.1`, not `2.0`:
  [SAML Core §8.3.4](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).

#### Allowed, but good to know

- **An assertion without attributes is refused** with "Failed to process the SAML response". Attributes are optional
  ([SAML Profiles §4.1.4.2](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf)), and `IdentityProvider` releases only
  those that the metadata asks for, which are none unless you add them.
- **Don't use a transient NameID.** authentik makes a temporary user for it. If the user logs in again while that user exists, with the same
  NameID, authentik fails with an internal server error. `IdentityProvider` keeps a transient NameID for as long as its session lasts.
- **RSA-SHA1 is refused.** Choose another _Signature algorithm_ in authentik. The one that it uses by default works.
- **Login that the identity provider starts** needs _Allow IDP-initiated logins_.
- **An error of the identity provider is shown as a problem with the signature,** if authentik wants a signed assertion. A response with an
  error has no assertion. Look in the log of the identity provider for the reason.
