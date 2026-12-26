// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"time"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
)

func ExampleNewIdentityProvider() {
	signer, certificate := exampleKeyPair("idp.example.com")

	store := &saml.IdentityProviderStore{
		ServiceProviderProvider: exampleServiceProviders{},
	}

	config := &saml.IdentityProviderConfig{
		SigningKeys:     []saml.SigningKey{{Signer: signer, Certificate: certificate}},
		MetadataURL:     url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/metadata"},
		SSOURL:          url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/sso"},
		SessionProvider: exampleSessionProvider{},
	}

	idp := saml.NewIdentityProvider(store, config)

	ctx := context.Background()

	if err := idp.CheckSigningKeys(ctx); err != nil {
		fmt.Println(err)
		return
	}

	metadata := idp.Metadata(ctx)

	fmt.Println(metadata.EntityID)

	for _, service := range metadata.IDPSSODescriptors[0].SingleSignOnServices {
		fmt.Println(service.Binding, service.Location)
	}

	// Output:
	// https://idp.example.com/saml/metadata
	// urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect https://idp.example.com/saml/sso
	// urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST https://idp.example.com/saml/sso
	// urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST-SimpleSign https://idp.example.com/saml/sso
}

func ExampleIdentityProvider_Handler() {
	idp := exampleIdentityProvider(exampleServiceProviders{})

	mux := http.NewServeMux()
	mux.Handle("/saml/", idp.Handler(context.Background()))

	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/metadata", nil))

	fmt.Println(recorder.Code, recorder.Header().Get("Content-Type"))

	// Output:
	// 200 application/samlmetadata+xml
}

func ExampleIdentityProvider_ServeIDPInitiated() {
	_, spCertificate := exampleKeyPair("sp.example.com")

	metadata, err := saml.NewServiceProviderMetadata(saml.ServiceProviderSettings{
		EntityID: "https://sp.example.com/saml/metadata",
		AssertionConsumerServices: []saml.IndexedEndpoint{
			{Binding: saml.HTTPPostBinding, Location: "https://sp.example.com/saml/acs", Index: 0},
		},
		SigningCertificates: []*x509.Certificate{spCertificate},
	})
	if err != nil {
		fmt.Println(err)
		return
	}

	idp := exampleIdentityProvider(exampleServiceProviders{metadata.EntityID: metadata})

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idp.ServeIDPInitiated(w, r, saml.IDPInitiatedRequest{
			ServiceProviderID: "https://sp.example.com/saml/metadata",
			RelayState:        "/dashboard",
		})
	})

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "https://idp.example.com/login/sp", nil))

	fmt.Println(recorder.Code)
	fmt.Println(strings.Contains(recorder.Body.String(), `action="https://sp.example.com/saml/acs"`))

	// Output:
	// 200
	// true
}

func ExampleNewServiceProviderMetadata() {
	_, certificate := exampleKeyPair("sp.example.com")

	metadata, err := saml.NewServiceProviderMetadata(saml.ServiceProviderSettings{
		EntityID: "https://sp.example.com/saml",
		AssertionConsumerServices: []saml.IndexedEndpoint{
			{Binding: saml.HTTPPostBinding, Location: "https://sp.example.com/saml/acs", Index: 0},
		},
		SingleLogoutServices: []saml.Endpoint{
			{Binding: saml.HTTPRedirectBinding, Location: "https://sp.example.com/saml/slo"},
		},
		SigningCertificates: []*x509.Certificate{certificate},
	})
	if err != nil {
		fmt.Println(err)
		return
	}

	idp := exampleIdentityProvider(exampleServiceProviders{})

	if err = idp.CheckServiceProviderMetadata(context.Background(), metadata, time.Now()); err != nil {
		fmt.Println(err)
		return
	}

	fmt.Println(metadata.EntityID)
	fmt.Println(metadata.SPSSODescriptors[0].AssertionConsumerServices[0].Location)

	// Output:
	// https://sp.example.com/saml
	// https://sp.example.com/saml/acs
}

func ExampleNewServiceProviderMetadataResolver() {
	ctx := context.Background()

	var anchors []*x509.Certificate

	resolver, err := saml.NewServiceProviderMetadataResolver(saml.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{
			{File: "/etc/idp/service-providers.xml", AllowMissingValidUntil: true},
			{URL: "https://md.federation.example/aggregate.xml", Verifier: &saml.MetadataVerifier{Certificates: anchors}},
		},
	})
	if err != nil {
		panic(err)
	}

	if err = resolver.Refresh(ctx); err != nil {
		slog.ErrorContext(ctx, "a source of metadata could not be loaded", "error", err)
	}

	if err = resolver.Start(ctx); err != nil {
		panic(err)
	}

	defer resolver.Close()

	store := &saml.IdentityProviderStore{ServiceProviderProvider: resolver}

	_ = store
}

func ExampleNewServiceProviderMetadataQuery() {
	var anchors []*x509.Certificate

	query, err := saml.NewServiceProviderMetadataQuery(saml.ServiceProviderMetadataQueryOptions{
		URL:      "https://mdq.federation.example/",
		Verifier: &saml.MetadataVerifier{Certificates: anchors},
	})
	if err != nil {
		panic(err)
	}

	store := &saml.IdentityProviderStore{ServiceProviderProvider: query}

	_ = store
}

func ExampleNewServiceProvider() {
	ctx := context.Background()

	signer, certificate := exampleKeyPair("sp.example.com")

	metadata := &saml.EntityDescriptor{
		EntityID: "https://idp.example.com/metadata",
		IDPSSODescriptors: []saml.IDPSSODescriptor{{
			SingleSignOnServices: []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: "https://idp.example.com/sso"}},
		}},
	}

	sp := saml.NewServiceProvider(&saml.ServiceProviderStore{
		IDPMetadata: metadata,
	}, &saml.ServiceProviderConfig{
		Key:         signer,
		Certificate: certificate,
		MetadataURL: url.URL{Scheme: "https", Host: "sp.example.com", Path: "/saml/metadata"},
		AcsURL:      url.URL{Scheme: "https", Host: "sp.example.com", Path: "/saml/acs"},
	})

	request, err := sp.MakeAuthenticationRequestForBinding(ctx, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		panic(err)
	}

	redirect, err := sp.RedirectURL(ctx, request, "")
	if err != nil {
		panic(err)
	}

	fmt.Println(redirect.Host)
	// Output: idp.example.com
}

func ExampleNewIdentityProviderMetadataResolver() {
	ctx := context.Background()

	resolver, err := saml.NewIdentityProviderMetadataResolver(saml.IdentityProviderMetadataResolverOptions{
		URL: "https://idp.example.com/metadata",
	})
	if err != nil {
		panic(err)
	}

	if err = resolver.Refresh(ctx); err != nil {
		slog.ErrorContext(ctx, "the metadata of the identity provider could not be loaded", "error", err)
	}

	if err = resolver.Start(ctx); err != nil {
		panic(err)
	}

	defer resolver.Close()

	signer, certificate := exampleKeyPair("sp.example.com")

	middleware, err := samlsp.New(samlsp.Options{
		URL:                 url.URL{Scheme: "https", Host: "sp.example.com"},
		Key:                 signer,
		Certificate:         certificate,
		IDPMetadataProvider: resolver,
	})
	if err != nil {
		panic(err)
	}

	http.Handle("/saml/", middleware)
}

func ExampleDefaultIssuancePolicy() {
	none, one := 0, 1

	config := &saml.IdentityProviderConfig{}

	config.IssuancePolicy = saml.DefaultIssuancePolicy{ServiceProviders: map[string]saml.ServiceProviderIssuance{
		"https://legacy.example.com/metadata": {
			Sign:                    saml.SignAssertion,
			SignatureMethod:         "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
			ContentEncryptionMethod: "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
			AssertionLifetime:       5 * time.Minute,
		},
		"https://app.example.com/metadata": {
			ProxyRestriction: &saml.ProxyRestriction{Count: &none},
		},
		"https://proxy.example.com/metadata": {
			ProxyRestriction: &saml.ProxyRestriction{
				Count:     &one,
				Audiences: []saml.Audience{{Value: "https://behind.example.com/metadata"}},
			},
		},
	}}

	_ = config
}

func ExampleDefaultAttributeReleasePolicy() {
	config := &saml.IdentityProviderConfig{}

	config.AttributeReleasePolicy = saml.DefaultAttributeReleasePolicy{
		EntityCategoryAttributes: map[string][]saml.Attribute{
			saml.EntityCategoryResearchAndScholarship: saml.ResearchAndScholarshipAttributes(),
			saml.EntityCategoryPseudonymous:           saml.PseudonymousAccessAttributes(),
		},
	}

	_ = config
}

func ExampleIDPList_Contains() {
	idpEntityID := "https://idp.example.com/saml/metadata"

	provider := exampleScopingSessionProvider{entityID: idpEntityID}

	_ = &saml.IdentityProviderConfig{SessionProvider: provider}
}

func ExampleStatusError_WithDebugf() {
	err := saml.ErrAuthnFailed.WithDebugf("the account of %s is locked", "alice")

	fmt.Println(errors.Is(err, saml.ErrAuthnFailed))
	fmt.Println(err.TopLevelField)
	fmt.Println(err.SecondLevelField)

	// Output:
	// true
	// urn:oasis:names:tc:SAML:2.0:status:Responder
	// urn:oasis:names:tc:SAML:2.0:status:AuthnFailed
}

func ExampleStatusErrorFromStatus() {
	var err error = saml.StatusErrorFromStatus(saml.Status{
		StatusCode: saml.StatusCode{
			Value:      saml.StatusResponder,
			StatusCode: &saml.StatusCode{Value: saml.StatusNoPassive},
		},
	})

	if statusErr, ok := errors.AsType[*saml.StatusError](err); ok && errors.Is(err, saml.ErrReceivedStatus) &&
		statusErr.SecondLevelField == saml.StatusNoPassive {
		fmt.Println("not logged in")
	}

	// Output:
	// not logged in
}

func ExampleIdpAuthnRequest_Respondable() {
	idp := exampleIdentityProvider(exampleServiceProviders{})

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := saml.NewIdpAuthnRequest(idp, r)
		if err == nil {
			err = req.Validate()
		}

		if err != nil {
			if req != nil && req.Respondable() {
				_ = req.WriteErrorResponse(w, err)
			} else {
				status := saml.ToStatusError(err).HTTPStatus()
				http.Error(w, http.StatusText(status), status)
			}

			return
		}
	})

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso", nil))

	fmt.Println(recorder.Code)

	// Output:
	// 400
}

func ExampleObserverFunc() {
	config := &saml.IdentityProviderConfig{}

	config.Observer = saml.ObserverFunc(func(ctx context.Context, event saml.Event) {
		slog.InfoContext(ctx, "saml", "event", event)
	})

	_ = config
}

func ExampleMessageObserverFunc() {
	config := &saml.IdentityProviderConfig{}

	config.MessageObserver = saml.MessageObserverFunc(func(ctx context.Context, trace saml.MessageTrace) {
		slog.DebugContext(ctx, "SAML message", "direction", trace.Direction, "name", trace.Name,
			"service_provider", trace.ServiceProvider, "id", trace.ID, "in_response_to", trace.InResponseTo,
			"xml", string(trace.XML))
	})

	_ = config
}

func exampleIdentityProvider(serviceProviders exampleServiceProviders) *saml.IdentityProvider {
	signer, certificate := exampleKeyPair("idp.example.com")

	return saml.NewIdentityProvider(
		&saml.IdentityProviderStore{ServiceProviderProvider: serviceProviders},
		&saml.IdentityProviderConfig{
			SigningKeys:     []saml.SigningKey{{Signer: signer, Certificate: certificate}},
			MetadataURL:     url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/metadata"},
			SSOURL:          url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/sso"},
			SessionProvider: exampleSessionProvider{},
		},
	)
}

func exampleKeyPair(host string) (crypto.Signer, *x509.Certificate) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}

	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}

	return key, certificate
}

type exampleServiceProviders map[string]*saml.EntityDescriptor

func (p exampleServiceProviders) GetServiceProvider(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
	metadata, ok := p[serviceProviderID]
	if !ok {
		return nil, os.ErrNotExist
	}

	return metadata, nil
}

type exampleSessionProvider struct{}

func (exampleSessionProvider) GetSession(_ context.Context, _ http.ResponseWriter, _ *http.Request, _ *saml.IdpAuthnRequest) *saml.Session {
	return &saml.Session{
		ID:         "session-1",
		CreateTime: time.Now(),
		ExpireTime: time.Now().Add(time.Hour),
		Index:      "index-1",
		UserName:   "alice",
		UserEmail:  "alice@example.com",
	}
}

type exampleScopingSessionProvider struct {
	entityID string
}

func (p exampleScopingSessionProvider) GetSession(ctx context.Context, w http.ResponseWriter, r *http.Request, req *saml.IdpAuthnRequest) *saml.Session {
	if scoping := req.Request.Scoping; scoping != nil && scoping.IDPList != nil &&
		scoping.IDPList.GetComplete == "" && !scoping.IDPList.Contains(p.entityID) {
		_ = req.WriteErrorResponse(w, saml.ErrNoSupportedIDP)

		return nil
	}

	return exampleSessionProvider{}.GetSession(ctx, w, r, req)
}
