// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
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
	"authelia.com/provider/saml/samlidp"
)

func ExampleNew() {
	signer, certificate := exampleKeyPair("idp.example.com")

	store := &samlidp.Store{
		ServiceProviderProvider: exampleServiceProviders{},
	}

	config := &samlidp.Config{
		SigningKeys:     []saml.SigningKey{{Signer: signer, Certificate: certificate}},
		MetadataURL:     url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/metadata"},
		SSOURL:          url.URL{Scheme: "https", Host: "idp.example.com", Path: "/saml/sso"},
		SessionProvider: exampleSessionProvider{},
	}

	idp := samlidp.New(store, config)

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

func ExampleProvider_Handler() {
	idp := exampleIdentityProvider(exampleServiceProviders{})

	mux := http.NewServeMux()
	mux.Handle("/saml/", idp.Handler(context.Background()))

	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/metadata", nil))

	fmt.Println(recorder.Code, recorder.Header().Get("Content-Type"))

	// Output:
	// 200 application/samlmetadata+xml
}

func ExampleProvider_ServeIDPInitiated() {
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
		idp.ServeIDPInitiated(w, r, samlidp.IDPInitiatedRequest{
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

func ExampleNewServiceProviderMetadataResolver() {
	ctx := context.Background()

	var anchors []*x509.Certificate

	resolver, err := samlidp.NewServiceProviderMetadataResolver(samlidp.ServiceProviderMetadataResolverOptions{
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

	store := &samlidp.Store{ServiceProviderProvider: resolver}

	_ = store
}

func ExampleNewServiceProviderMetadataQuery() {
	var anchors []*x509.Certificate

	query, err := samlidp.NewServiceProviderMetadataQuery(samlidp.ServiceProviderMetadataQueryOptions{
		URL:      "https://mdq.federation.example/",
		Verifier: &saml.MetadataVerifier{Certificates: anchors},
	})
	if err != nil {
		panic(err)
	}

	store := &samlidp.Store{ServiceProviderProvider: query}

	_ = store
}

func ExampleDefaultIssuancePolicy() {
	none, one := 0, 1

	config := &samlidp.Config{}

	config.IssuancePolicy = samlidp.DefaultIssuancePolicy{ServiceProviders: map[string]samlidp.ServiceProviderIssuance{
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
	config := &samlidp.Config{}

	config.AttributeReleasePolicy = samlidp.DefaultAttributeReleasePolicy{
		EntityCategoryAttributes: map[string][]saml.Attribute{
			saml.EntityCategoryResearchAndScholarship: samlidp.ResearchAndScholarshipAttributes(),
			saml.EntityCategoryPseudonymous:           samlidp.PseudonymousAccessAttributes(),
		},
	}

	_ = config
}

func ExampleAuthnRequest_Respondable() {
	idp := exampleIdentityProvider(exampleServiceProviders{})

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := samlidp.NewAuthnRequest(idp, r)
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

func exampleIdentityProvider(serviceProviders exampleServiceProviders) *samlidp.Provider {
	signer, certificate := exampleKeyPair("idp.example.com")

	return samlidp.New(
		&samlidp.Store{ServiceProviderProvider: serviceProviders},
		&samlidp.Config{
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

func (exampleSessionProvider) GetSession(_ context.Context, _ http.ResponseWriter, _ *http.Request, _ *samlidp.AuthnRequest) (*saml.Session, error) {
	return &saml.Session{
		ID:         "session-1",
		CreateTime: time.Now(),
		ExpireTime: time.Now().Add(time.Hour),
		Index:      "index-1",
		UserName:   "alice",
		UserEmail:  "alice@example.com",
	}, nil
}
