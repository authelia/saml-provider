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
	"net/url"
	"os"
	"time"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlidp"
)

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

func ExampleIDPList_Contains() {
	idpEntityID := "https://idp.example.com/saml/metadata"

	provider := exampleScopingSessionProvider{entityID: idpEntityID}

	_ = &samlidp.Config{SessionProvider: provider}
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

func ExampleObserverFunc() {
	config := &samlidp.Config{}

	config.Observer = saml.ObserverFunc(func(ctx context.Context, event saml.Event) {
		slog.InfoContext(ctx, "saml", "event", event)
	})

	_ = config
}

func ExampleMessageObserverFunc() {
	config := &samlidp.Config{}

	config.MessageObserver = saml.MessageObserverFunc(func(ctx context.Context, trace saml.MessageTrace) {
		slog.DebugContext(ctx, "SAML message", "direction", trace.Direction, "name", trace.Name,
			"service_provider", trace.ServiceProvider, "id", trace.ID, "in_response_to", trace.InResponseTo,
			"xml", string(trace.XML))
	})

	_ = config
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

type exampleScopingSessionProvider struct {
	entityID string
}

func (p exampleScopingSessionProvider) GetSession(ctx context.Context, w http.ResponseWriter, r *http.Request, req *samlidp.AuthnRequest) (*saml.Session, error) {
	if scoping := req.Request.Scoping; scoping != nil && scoping.IDPList != nil &&
		scoping.IDPList.GetComplete == "" && !scoping.IDPList.Contains(p.entityID) {
		return nil, saml.ErrNoSupportedIDP
	}

	return exampleSessionProvider{}.GetSession(ctx, w, r, req)
}
