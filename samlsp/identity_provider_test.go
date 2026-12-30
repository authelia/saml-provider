// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"testing"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/samlidp"
	"authelia.com/provider/saml/xmlenc"
)

type IdentityProviderTest struct {
	SPKey         *rsa.PrivateKey
	SPCertificate *x509.Certificate
	SP            Provider

	Key             crypto.Signer
	Signer          crypto.Signer
	Certificate     *x509.Certificate
	SessionProvider samlidp.SessionProvider
	IDP             samlidp.Provider

	Events     *saml.RecordingObserver
	Encryption saml.DecryptionKey
}

func mustParseURL(s string) url.URL {
	rv, err := url.Parse(s)
	if err != nil {
		panic(err)
	}

	return *rv
}

func mustParsePrivateKey(pemStr []byte) crypto.Signer {
	b, _ := pem.Decode(pemStr)
	if b == nil {
		panic("cannot parse PEM")
	}

	k, err := x509.ParsePKCS1PrivateKey(b.Bytes)
	if err != nil {
		panic(err)
	}

	return k
}

func mustParseCertificate(pemStr []byte) *x509.Certificate {
	b, _ := pem.Decode(pemStr)
	if b == nil {
		panic("cannot parse PEM")
	}

	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		panic(err)
	}

	return cert
}

type idpTestOpts struct {
	apply func(*testing.T, *IdentityProviderTest)
}

func NewIdentityProviderTest(t *testing.T, opts ...idpTestOpts) *IdentityProviderTest {
	test := IdentityProviderTest{}

	setTestNow(t, fixtureNow)

	saml.RandReader = &testRandomReader{}
	xmlenc.RandReader = rand.New(rand.NewSource(0)) //nolint:gosec  // deterministic random numbers for tests

	test.SPKey = mustParsePrivateKey(golden.Get(t, "keys/sp_key.pem")).(*rsa.PrivateKey)
	test.SPCertificate = mustParseCertificate(golden.Get(t, "keys/sp_cert.pem"))
	test.SP = Provider{Store: &Store{
		IDPMetadata: &saml.EntityDescriptor{},
	}, Config: &Config{
		Clock:                                  testClock{},
		Key:                                    test.SPKey,
		Certificate:                            test.SPCertificate,
		MetadataURL:                            mustParseURL("https://sp.example.com/saml2/metadata"),
		AcsURL:                                 mustParseURL("https://sp.example.com/saml2/acs"),
		SendUnsignedAuthnRequests:              true,
		IgnoreSigningCertificateValidityPeriod: true,
		MinimumSigningRSAKeySize:               1024,
	}}

	test.Certificate = mustParseCertificate(golden.Get(t, "keys/idp_cert.pem"))

	test.Encryption = encryptionTestPair(t, 3, "idp encryption")

	test.Events = &saml.RecordingObserver{}

	test.IDP = samlidp.Provider{Store: &samlidp.Store{
		ServiceProviderProvider: &mockServiceProviderProvider{
			GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
				if serviceProviderID == spConfig(&test.SP).MetadataURL.String() {
					return withoutAlgorithms(test.SP.Metadata(context.Background())), nil
				}

				return nil, os.ErrNotExist
			},
		},
	}, Config: &samlidp.Config{
		Clock:       testClock{},
		Observer:    test.Events,
		SigningKeys: []saml.SigningKey{{Certificate: test.Certificate}},
		MetadataURL: mustParseURL("https://idp.example.com/saml/metadata"),
		SSOURL:      mustParseURL("https://idp.example.com/saml/sso"),
		SessionProvider: &mockSessionProvider{
			GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, _ *samlidp.AuthnRequest) *saml.Session {
				return nil
			},
		},
		EncryptionCertificate: test.Encryption.Certificate,
		EncryptionKey:         test.Encryption.Key,
		EncryptionKeyEnforcer: legacyFixtureEncryptionKeyEnforcer,
		SigningKeyEnforcer:    legacyFixtureSigningKeyEnforcer,

		IgnoreSigningCertificateValidityPeriod: true,
	}}

	for _, opt := range opts {
		opt.apply(t, &test)
	}

	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())

	return &test
}

func withoutAlgorithms(metadata *saml.EntityDescriptor) *saml.EntityDescriptor {
	metadata.Extensions = nil

	return metadata
}

type mockSessionProvider struct {
	GetSessionFunc func(w http.ResponseWriter, r *http.Request, req *samlidp.AuthnRequest) *saml.Session
	Err            error
}

func (msp *mockSessionProvider) GetSession(_ context.Context, w http.ResponseWriter, r *http.Request, req *samlidp.AuthnRequest) (*saml.Session, error) {
	if msp.Err != nil {
		return nil, msp.Err
	}

	return msp.GetSessionFunc(w, r, req), nil
}

type mockServiceProviderProvider struct {
	GetServiceProviderFunc func(ctx context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error)
}

func (mspp *mockServiceProviderProvider) GetServiceProvider(ctx context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
	return mspp.GetServiceProviderFunc(ctx, serviceProviderID)
}

func useSessionProvider(idp *samlidp.Provider, provider samlidp.SessionProvider) {
	idpConfig(idp).SessionProvider = provider
	idpStore(idp).LogoutSessionProvider, _ = provider.(samlidp.LogoutSessionProvider)
	idpStore(idp).SessionParticipantProvider, _ = provider.(samlidp.SessionParticipantProvider)
	idpStore(idp).LogoutStateProvider, _ = provider.(samlidp.LogoutStateProvider)
	idpConfig(idp).LogoutResultHandler, _ = provider.(samlidp.LogoutResultHandler)
	idpStore(idp).QuerySessionProvider, _ = provider.(samlidp.QuerySessionProvider)
}

func idpConfig(idp *samlidp.Provider) *samlidp.Config {
	switch config := idp.Config.(type) {
	case *serviceProviderSignatureConfig:
		return config.Config
	case *logoutIdentityConfig:
		return config.Config
	default:
		return idp.Config.(*samlidp.Config)
	}
}

func (test *IdentityProviderTest) Config() *samlidp.Config {
	return idpConfig(&test.IDP)
}

func idpStore(idp *samlidp.Provider) *samlidp.Store {
	return idp.Store.(*samlidp.Store)
}

func (test *IdentityProviderTest) Store() *samlidp.Store {
	return idpStore(&test.IDP)
}
