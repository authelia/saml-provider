<!--
SPDX-FileCopyrightText: 2026 Authelia

SPDX-License-Identifier: BSD-2-Clause
-->

# WSO2 Identity Server

[WSO2 Identity Server](https://wso2.com/identity-server/) is an identity server. It works in both roles: an application with SAML makes it
the identity provider of that application, and a SAML connection makes it a service provider that sends its users elsewhere to log in.

Where WSO2 Identity Server departs from the specifications, this page says **spec violation** and links to the section. Everything else is
allowed by the specifications.

## Version 7.3.0

Tested with the container image, and applications and connections that the tests make with the REST API. The settings below have the names
of that API: those of an application are at `/api/server/v1/applications/<id>/inbound-protocols/saml`, and those of a connection are the
properties of its `SAMLSSOAuthenticator`. To run the tests again, see
[testdata/interop/live/README.md](../../testdata/interop/live/README.md).

### As the identity provider

These work, with `ServiceProvider`:

- Login with the HTTP-Redirect and HTTP-POST bindings, a response by HTTP-POST, and login that WSO2 starts. HTTP-Artifact works with a
  [change to the metadata](#changing-the-metadata).
- Responses where the assertion or both the response and the assertion are signed, with RSA-SHA256 or RSA-SHA512, and assertions encrypted
  with AES-GCM or AES-CBC.
- The NameID formats email address, persistent, transient and unspecified.
- `ForceAuthn`, `IsPassive` and `RequestAcsByIndex`.
- Logout with HTTP-Redirect and HTTP-POST, and logout that WSO2 passes on through the browser, or from its server by HTTP-POST.

```go
resolver, err := saml.NewIdentityProviderMetadataResolver(saml.IdentityProviderMetadataResolverOptions{
	URL: "https://wso2.example.com/identity/metadata/saml2",
})
if err != nil {
	return err
}

if err = resolver.Start(ctx); err != nil {
	return err
}

sp := saml.NewServiceProvider(&saml.ServiceProviderStore{
	IDPMetadataProvider: resolver, // The metadata is only valid for an hour.
}, &saml.ServiceProviderConfig{
	EntityID:          "https://app.example.com/saml/metadata",
	Key:               key,
	Certificate:       certificate,
	MetadataURL:       url.URL{Scheme: "https", Host: "app.example.com", Path: "/saml/metadata"},
	AcsURL:            url.URL{Scheme: "https", Host: "app.example.com", Path: "/saml/acs"},
	SloURL:            url.URL{Scheme: "https", Host: "app.example.com", Path: "/saml/slo"},
	LogoutBindings:    []string{saml.HTTPPostBinding, saml.HTTPRedirectBinding},
	AuthnNameIDFormat: saml.EmailAddressNameIDFormat,
})
```

#### Before you start

- **Import the metadata of the service provider** in a new application. That takes over the endpoints and the certificate, and requires
  signed requests, which `ServiceProvider` sends. WSO2 only reads the first certificate in the metadata, which is why `ServiceProvider`
  lists the one for signing first.
- **Turn on `responseSigning.enabled`.** The import leaves it off, and it is also what has WSO2 sign its answer to a logout.
- **Set `singleLogoutProfile.logoutMethod` to `FRONTCHANNEL_HTTP_POST`.** The import chooses `BACKCHANNEL`, with the drawbacks below.
- **Choose the subject claim.** By default the NameID is the internal ID of the user, with the format email address. For the email address
  itself, use the claim `http://wso2.org/claims/emailaddress`.
- **Turn on `attributeProfile`,** with `enabled` and `alwaysIncludeAttributesInResponse`, and request the claims, if you need attributes.
  Their names are those of the claims, such as `http://wso2.org/claims/emailaddress`.
- **Keep the metadata fresh.** It is only valid for an hour, so reading it once at the start isn't enough.

#### Changing the metadata

Two of the problems below need metadata that is a little different from what WSO2 publishes. This changes it each time that it is asked for,
so that it stays fresh. Use it as the `IDPMetadataProvider`, and leave out what you don't need:

```go
type wso2Metadata struct {
	*saml.IdentityProviderMetadataResolver
}

func (m wso2Metadata) IdentityProviderMetadata() (*saml.EntityDescriptor, error) {
	published, err := m.IdentityProviderMetadataResolver.IdentityProviderMetadata()
	if err != nil {
		return nil, err
	}

	metadata := *published
	metadata.EntityID = "https://wso2.example.com/idp" // The idpEntityIdAlias of the application.

	metadata.IDPSSODescriptors = slices.Clone(metadata.IDPSSODescriptors)
	services := slices.Clone(metadata.IDPSSODescriptors[0].ArtifactResolutionServices)
	services[0].Index = 0 // The index that is in the artifacts.
	metadata.IDPSSODescriptors[0].ArtifactResolutionServices = services

	return &metadata, nil
}
```

#### Spec violations

- **Turn on `responseSigning.enabled`,** as above. Without it the user is logged out at WSO2, but `ServiceProvider` refuses the answer with
  `ErrSignatureRequired`. If you can't change the setting, `AllowUnsignedLogoutResponse` accepts it.

  **Spec violation:** the sender of a logout message has to authenticate itself, and with these bindings only a signature does that: [SAML
  Profiles §4.4.4.2](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **The entity ID is `localhost`,** on every server where nobody changed it. `ServiceProvider` accepts it, but it says nothing about which
  server it is. Set `idpEntityIdAlias` of the application to a URL, and [change the metadata](#changing-the-metadata), which still has
  `localhost`.

  **Spec violation:** an entity ID is a URI, and has to be absolute: [SAML Core §1.3.2 and
  §8.3.6](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **Don't use the format email address with the default subject claim,** unless you only need a value that stays the same. It is a UUID and
  not an email address.

  **Spec violation:** the value has to be an email address: [SAML Core
  §8.3.2](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **Set the NameID format in the application.** WSO2 ignores `AuthnNameIDFormat` in the request and answers with the format of the
  application, which the import takes from the metadata. If they differ, `ServiceProvider` refuses the login with `ErrNameIDPolicyNotMet`.
  `AllowOtherNameIDFormat` accepts it. Then check the `Format` before you use the NameID.

  **Spec violation:** the format has to be the one that was requested: [SAML Errata
  E15](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.pdf).
- **Don't count on persistent identifiers for privacy.** Two applications get the same value for a user, so they can find out that it is the
  same one.

  **Spec violation:** a persistent identifier is specific to one service provider: [SAML Core
  §8.3.7](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **Don't set `RequestedAuthnContext`** with the comparison `exact`, except for `Password`. WSO2 ignores it and answers with success and the
  context `Password`, so `ServiceProvider` refuses the login with `ErrAuthnContextMismatch`. That is the right answer, since nothing says
  that the user logged in the way you asked for.

  **Spec violation:** the context has to be one of those requested, or the status `NoAuthnContext`: [SAML Core
  §3.3.2.2.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
- **Leave `ARTIFACT` out of `singleSignOnProfile.bindings`.** An artifact points to the endpoint with the index 0, but the metadata only has
  one with the index 1, so `ServiceProvider` refuses it. If you need artifacts, [change the metadata](#changing-the-metadata). The
  `RelayState` then arrives with its special characters still encoded for a URL, and an artifact is what you get even if you asked for
  HTTP-POST.

  **Spec violation:** the index in an artifact is that of an endpoint, and the `RelayState` has to come back exactly as it was: [SAML
  Bindings §3.6.4 and §3.6.3.1](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf). A binding that was asked for has
  to be used if possible: [SAML Profiles §4.1.3.5](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **Use the same subject claim and format for all applications** if logout goes through the browser. A logout that starts at another
  application reaches yours with the NameID of the other one. If they differ, find the session by the `SessionIndex`, which is the same for
  both. `BACKCHANNEL` has the right NameID.

  **Spec violation:** the NameID has to match the one in the assertion that the application got: [SAML Profiles
  §4.4.4.1](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **Don't use `BACKCHANNEL` if you need an answer to each logout.** With it, a user whose session at WSO2 has already ended stays on a page
  of WSO2, and your application isn't told. With `FRONTCHANNEL_HTTP_POST` and `FRONTCHANNEL_HTTP_REDIRECT` it gets an answer.

  **Spec violation:** a `LogoutRequest` has to be answered with a `LogoutResponse`: [SAML Profiles
  §4.4.3.5](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **A request that is refused leaves the user at WSO2.** If the signature of a request is missing or wrong, for example after you changed
  the key, WSO2 shows an error page and your application isn't told.

  **Spec violation:** a request has to be answered with a `Response`, also if it fails: [SAML Core
  §3.4.1.4](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).

#### Allowed, but good to know

- **AES-CBC needs a signed response.** With a CBC algorithm and without `responseSigning.enabled`, the login is refused, since ciphertext
  that nothing protects can be used to find out what is in it ([SAML Errata
  E93](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.pdf)). Choose AES-GCM.
- **A transient NameID isn't temporary.** It is the same value as the persistent one.
- **With `BACKCHANNEL`, WSO2 sends the logout from its server.** It posts the form of the HTTP-POST binding, which is made for a browser.
  `HandleLogoutRequest` answers it, but WSO2 has to be able to reach your application. If it can't, it tries again every minute, five times,
  and the logout of other applications can wait for that.
- **Login that WSO2 starts** needs `singleSignOnProfile.enableIdpInitiatedSingleSignOn`, and `AllowIDPInitiated`. It is at
  `/samlsso?spEntityID=<entity ID>`.

### As the service provider

These work, with `IdentityProvider`:

- Login with the HTTP-Redirect and HTTP-POST bindings, and a response by HTTP-POST or HTTP-Artifact.
- Signed responses and assertions, encrypted assertions, and requests signed with RSA-SHA256 or RSA-SHA512.
- The NameID formats email address, persistent and transient.
- `ForceAuthn` and an `exact` `RequestedAuthnContext`, which WSO2 sends by default.
- Logout that starts at WSO2.

```go
idp := saml.NewIdentityProvider(store, &saml.IdentityProviderConfig{
	SigningKeys:     []saml.SigningKey{{Signer: signer, Certificate: certificate}},
	MetadataURL:     url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/metadata"},
	SSOURL:          url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/sso"},
	LogoutURL:       url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/slo"},
	SessionProvider: sessions,
})
```

WSO2 has no metadata for this role, so describe it yourself, with the certificate from its metadata as an identity provider. The entity ID
is the `SPEntityId` of the connection:

```go
wso2 := &saml.EntityDescriptor{
	EntityID: "https://wso2.example.com/sp",
	SPSSODescriptors: []saml.SPSSODescriptor{{
		SSODescriptor: saml.SSODescriptor{RoleDescriptor: saml.RoleDescriptor{
			ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
			KeyDescriptors:             metadata.IDPSSODescriptors[0].KeyDescriptors,
		}},
		AssertionConsumerServices: []saml.IndexedEndpoint{{
			Binding: saml.HTTPPostBinding, Location: "https://wso2.example.com/commonauth", Index: 1,
		}},
	}},
}
```

#### Before you start

- **Import the metadata of the identity provider** in a new connection. That takes over the endpoints and the certificate, and requires
  signed assertions.
- **Turn on `ISAuthnReqSigned` and `IsLogoutReqSigned`.** The import leaves both off.
- **Send `isDefault` with each change** of the authenticator by the REST API. Without it, every login with the connection fails with an
  internal server error.
- **To encrypt assertions,** turn on `IsAssertionEncrypted`, and add the certificate to the description a second time with the use
  `encryption`.

#### Spec violations

- **Never turn off `isAssertionSigned`,** unless `IsAuthnRespSigned` is on. Without both, WSO2 accepts a response that anybody wrote, so
  anybody can log in as any user.

  **Spec violation:** an assertion that comes by HTTP-POST has to be signed: [SAML Profiles
  §4.1.4.5](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **Turn on `IsLogoutReqSigned`,** as above. Without it `IdentityProvider` refuses the logout and its session goes on. If you can't change
  the setting, `UnsignedLogoutPolicy` accepts the request, but only ends the session of the browser that sent it. The
  `LogoutSessionProvider` then has to be a `BrowserLogoutSessionProvider`:

  ```go
  config.UnsignedLogoutPolicy = saml.UnsignedLogoutServiceProviders{"https://wso2.example.com/sp"}
  ```

  **Spec violation:** the request has to be signed with the HTTP-Redirect and HTTP-POST bindings: [SAML Profiles
  §4.4.3.1](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **Leave `SingleLogoutServices` out of the description of WSO2,** as above. A logout that starts at the identity provider then doesn't end
  the session at WSO2, and is reported as partial. With an endpoint, which is `/identity/saml/slo`, WSO2 fails with an internal server
  error. If you turn on `IsSLORequestAccepted` it ends its session, but sends the answer to the URL for login. The user is left there with
  an error, and the logout doesn't finish.

  **Spec violation:** the answer goes to the endpoint for logout: [SAML Profiles
  §4.4.3.4](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf).
- **Don't encrypt the NameID,** which `NameIDServiceProviders` of `DefaultElementEncryptionPolicy` does. The login fails. Encrypt the
  assertion instead, which hides the NameID as well.

  **Spec violation:** an `EncryptedID` has to be understood wherever a `NameID` is: [SAML Conformance
  §3.4](https://docs.oasis-open.org/security/saml/v2.0/saml-conformance-2.0-os.pdf).

#### Allowed, but good to know

- **HTTP-Artifact needs settings that the import doesn't make:** `ISArtifactBindingEnabled`, `ArtifactResolveUrl`,
  `ISArtifactResolveReqSigned`, `ISArtifactResponseSigned`, and `IncludeProtocolBinding` with the value `no`. The `AssertionConsumerService`
  that you describe then has the binding `saml.HTTPArtifactBinding`.
- **Set `IncludeNameIDPolicy` and `NameIDType`** if you want another NameID format than the default of the identity provider.
