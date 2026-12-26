// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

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

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
)

func TestIDPSigningRefusesNilKeys(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(*testing.T, *IdentityProviderTest)
		expected string
	}{
		{"TypedNilRSAKey", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Signer = (*rsa.PrivateKey)(nil)
		}, "SigningKeys[0].Signer is not set"},
		{"TypedNilECDSAKey", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Signer = (*ecdsa.PrivateKey)(nil)
		}, "SigningKeys[0].Signer is not set"},
		{"TypedNilCustomKey", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Signer = (*wrappedSigner)(nil)
		}, "SigningKeys[0].Signer is not set"},
		{"NilFuncSignerAndNoKey", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Signer = funcSigner(nil)
		}, "SigningKeys[0].Signer is not set"},
		{"NoKeyAndNoSigner", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Signer = nil
		}, "SigningKeys[0].Signer is not set"},
		{"NilCertificate", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Certificate = nil
		}, "samlidp.Config.SigningKeys[0].Certificate is not set"},
		{"NilIntermediate", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Intermediates = []*x509.Certificate{nil}
		}, "samlidp.Config.SigningKeys[0].Intermediates[0] is nil"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			tc.have(t, test)

			require.NotPanics(t, func() {
				_, err := test.IDP.defaultSigningContext(context.Background(), &signingExchange{})
				assert.ErrorContains(t, err, tc.expected)
			})

			require.NotPanics(t, func() {
				_, err := test.IDP.SignedMetadata(context.Background())
				assert.ErrorContains(t, err, tc.expected)
			})
		})
	}
}

func TestIDPMakeResponseRefusesTypedNilKey(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	req := AuthnRequest{
		Now:           testNow(),
		IDP:           &test.IDP,
		RequestBuffer: golden.Get(t, "idp/make_response_request.xml"),
	}
	req.HTTPRequest = httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", nil)
	require.NoError(t, req.Validate())

	test.Config().SigningKeys[0].Signer = (*rsa.PrivateKey)(nil)

	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), &req, &saml.Session{ID: "f00df00df00d", NameID: "alice"}))

	require.NotPanics(t, func() {
		assert.ErrorContains(t, req.MakeResponse(), "SigningKeys[0].Signer is not set")
	})
}

func TestIDPCustomSignerSigns(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	key := test.Config().SigningKeys[0].Signer

	testCases := []struct {
		name string
		have crypto.Signer
	}{
		{name: "Pointer", have: &wrappedSigner{key}},
		{name: "Struct", have: wrappedSigner{key}},
		{name: "Func", have: funcSigner(func() crypto.Signer { return key })},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test.Config().SigningKeys[0].Signer = tc.have

			_, err := test.IDP.SignedMetadata(context.Background())
			assert.NoError(t, err)
		})
	}
}

type wrappedSigner struct{ crypto.Signer }

type funcSigner func() crypto.Signer

func (f funcSigner) Public() crypto.PublicKey { return f().Public() }

func (f funcSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return f().Sign(rand, digest, opts)
}
