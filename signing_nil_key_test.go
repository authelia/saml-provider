// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/golden"
)

func TestIDPSigningRefusesNilKeys(t *testing.T) {
	testCases := []struct {
		name  string
		apply func(*testing.T, *IdentityProviderTest)
		err   string
	}{
		{"typed-nil rsa key", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Signer = (*rsa.PrivateKey)(nil)
		}, "SigningKeys[0].Signer is not set"},
		{"typed-nil ecdsa key", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Signer = (*ecdsa.PrivateKey)(nil)
		}, "SigningKeys[0].Signer is not set"},
		{"typed-nil custom key", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Signer = (*wrappedSigner)(nil)
		}, "SigningKeys[0].Signer is not set"},
		{"nil func signer and no key", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Signer = funcSigner(nil)
		}, "SigningKeys[0].Signer is not set"},
		{"no key and no signer", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Signer = nil
		}, "SigningKeys[0].Signer is not set"},
		{"nil certificate", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Certificate = nil
		}, "IdentityProviderConfig.SigningKeys[0].Certificate is not set"},
		{"nil intermediate", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Intermediates = []*x509.Certificate{nil}
		}, "IdentityProviderConfig.SigningKeys[0].Intermediates[0] is nil"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			tc.apply(t, test)

			require.NotPanics(t, func() {
				_, err := test.IDP.defaultSigningContext(context.Background(), &signingExchange{})
				assert.ErrorContains(t, err, tc.err)
			})

			require.NotPanics(t, func() {
				_, err := test.IDP.SignedMetadata(context.Background())
				assert.ErrorContains(t, err, tc.err)
			})
		})
	}
}

func TestIDPMakeResponseRefusesTypedNilKey(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	req := IdpAuthnRequest{
		Now:           testNow(),
		IDP:           &test.IDP,
		RequestBuffer: golden.Get(t, "TestIDPMakeResponse_request_buffer"),
	}
	req.HTTPRequest = httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", nil)
	require.NoError(t, req.Validate())

	test.Config().SigningKeys[0].Signer = (*rsa.PrivateKey)(nil)

	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), &req, &Session{ID: "f00df00df00d", NameID: "alice"}))

	require.NotPanics(t, func() {
		assert.ErrorContains(t, req.MakeResponse(), "SigningKeys[0].Signer is not set")
	})
}

func TestIDPCustomSignerSigns(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	key := test.Config().SigningKeys[0].Signer

	for name, signer := range map[string]crypto.Signer{
		"pointer": &wrappedSigner{key},
		"struct":  wrappedSigner{key},
		"func":    funcSigner(func() crypto.Signer { return key }),
	} {
		t.Run(name, func(t *testing.T) {
			test.Config().SigningKeys[0].Signer = signer

			_, err := test.IDP.SignedMetadata(context.Background())
			assert.NoError(t, err)
		})
	}
}

func TestGetSigningContextRefusesNilKeys(t *testing.T) {
	test := NewServiceProviderTest(t)

	testCases := []struct {
		name string
		sp   ServiceProvider
		err  string
	}{
		{"typed-nil rsa key", ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{Clock: testClock{}, Key: (*rsa.PrivateKey)(nil), Certificate: test.Certificate, SignatureMethod: dsig.RSASHA256SignatureMethod}}, "ServiceProviderConfig.Key is not set"},
		{"typed-nil ecdsa key", ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{Clock: testClock{}, Key: (*ecdsa.PrivateKey)(nil), Certificate: test.Certificate, SignatureMethod: dsig.ECDSASHA256SignatureMethod}}, "ServiceProviderConfig.Key is not set"},
		{"typed-nil custom key", ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{Clock: testClock{}, Key: (*wrappedSigner)(nil), Certificate: test.Certificate, SignatureMethod: dsig.RSASHA256SignatureMethod}}, "ServiceProviderConfig.Key is not set"},
		{"nil key", ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{Clock: testClock{}, Certificate: test.Certificate, SignatureMethod: dsig.RSASHA256SignatureMethod}}, "ServiceProviderConfig.Key is not set"},
		{"nil certificate", ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{Clock: testClock{}, Key: test.Key, SignatureMethod: dsig.RSASHA256SignatureMethod}}, "ServiceProviderConfig.Certificate is not set"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				_, err := GetSigningContext(context.Background(), &tc.sp)
				assert.ErrorContains(t, err, tc.err)
			})

			sp := tc.sp
			spConfig(&sp).MetadataURL = mustParseURL("https://sp.example.com/saml2/metadata")
			spConfig(&sp).AcsURL = mustParseURL("https://sp.example.com/saml2/acs")

			require.NotPanics(t, func() {
				assert.ErrorContains(t, sp.SignAuthnRequest(context.Background(), &AuthnRequest{ID: "id-1", Version: "2.0"}), tc.err)
				assert.ErrorContains(t, sp.SignLogoutRequest(context.Background(), &LogoutRequest{ID: "id-1", Version: "2.0"}), tc.err)
			})
		})
	}
}

func TestSPTypedNilKeyDoesNotDecrypt(t *testing.T) {
	test := NewServiceProviderTest(t)

	encrypted, err := testElementEncrypter(t).encryptNameID(&testEncryptedNameID)
	require.NoError(t, err)

	for name, key := range map[string]crypto.Signer{
		"rsa":   (*rsa.PrivateKey)(nil),
		"ecdsa": (*ecdsa.PrivateKey)(nil),
	} {
		t.Run(name, func(t *testing.T) {
			sp := ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{Clock: testClock{}, Key: key, Certificate: test.Certificate, MetadataURL: mustParseURL(encryptedElementRecipient)}}

			require.NotPanics(t, func() {
				decrypter, err := sp.elementDecrypter(context.Background(), true)
				require.NoError(t, err)
				assert.Empty(t, decrypter.keys)

				_, err = decrypter.decryptNameID(encrypted)
				assert.Error(t, err)
			})
		})
	}
}

type wrappedSigner struct{ crypto.Signer }

type funcSigner func() crypto.Signer

func (f funcSigner) Public() crypto.PublicKey { return f().Public() }

func (f funcSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return f().Sign(rand, digest, opts)
}
