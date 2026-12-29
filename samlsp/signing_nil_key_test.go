// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/testcert"
)

func TestGetSigningContextRefusesNilKeys(t *testing.T) {
	test := NewServiceProviderTest(t)

	testCases := []struct {
		name     string
		have     Provider
		expected string
	}{
		{"TypedNilRSAKey", Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: (*rsa.PrivateKey)(nil), Certificate: test.Certificate, SignatureMethod: dsig.RSASHA256SignatureMethod}}, "samlsp.Config.Key is not set"},
		{"TypedNilECDSAKey", Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: (*ecdsa.PrivateKey)(nil), Certificate: test.Certificate, SignatureMethod: dsig.ECDSASHA256SignatureMethod}}, "samlsp.Config.Key is not set"},
		{"TypedNilCustomKey", Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: (*wrappedSigner)(nil), Certificate: test.Certificate, SignatureMethod: dsig.RSASHA256SignatureMethod}}, "samlsp.Config.Key is not set"},
		{"NilKey", Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Certificate: test.Certificate, SignatureMethod: dsig.RSASHA256SignatureMethod}}, "samlsp.Config.Key is not set"},
		{"NilCertificate", Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: test.Key, SignatureMethod: dsig.RSASHA256SignatureMethod}}, "samlsp.Config.Certificate is not set"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				_, err := GetSigningContext(context.Background(), &tc.have)
				assert.ErrorContains(t, err, tc.expected)
			})

			sp := tc.have
			spConfig(&sp).MetadataURL = mustParseURL("https://sp.example.com/saml2/metadata")
			spConfig(&sp).AcsURL = mustParseURL("https://sp.example.com/saml2/acs")

			require.NotPanics(t, func() {
				assert.ErrorContains(t, sp.SignAuthnRequest(context.Background(), &saml.AuthnRequest{ID: "id-1", Version: "2.0"}), tc.expected)
				assert.ErrorContains(t, sp.SignLogoutRequest(context.Background(), &saml.LogoutRequest{ID: "id-1", Version: "2.0"}), tc.expected)
			})
		})
	}
}

func TestCheckSigningKey(t *testing.T) {
	test := NewServiceProviderTest(t)
	otherKey := testcert.RSA(t)
	longKey := testcert.RSAPublicKeyOfSize(saml.MaximumRSAKeySize + 1)
	ecdsaKey, _ := newECDSATestKey(t, elliptic.P256())

	testCases := []struct {
		name     string
		have     Config
		expected string
	}{
		{name: "None"},
		{name: "Pair", have: Config{Key: test.Key, Certificate: test.Certificate}},
		{name: "WithoutAKey", have: Config{Certificate: test.Certificate}, expected: "samlsp.Config.Key is not set"},
		{name: "TypedNilKey", have: Config{Key: (*rsa.PrivateKey)(nil), Certificate: test.Certificate}, expected: "samlsp.Config.Key is not set"},
		{name: "OnlyASignatureMethod", have: Config{SignatureMethod: dsig.RSASHA256SignatureMethod}, expected: "samlsp.Config.Key is not set"},
		{name: "WithoutACertificate", have: Config{Key: test.Key}, expected: "samlsp.Config.Certificate is not set"},
		{name: "KeyOfAnotherCertificate", have: Config{Key: otherKey, Certificate: test.Certificate}, expected: "samlsp.Config.Key is not the private key of samlsp.Config.Certificate"},
		{name: "RSAKeyThatIsTooLong", have: Config{Key: &rsa.PrivateKey{PublicKey: *longKey}, Certificate: testcert.NewFor(t, longKey, otherKey)}, expected: "the RSA key is 16385-bit, longer than the maximum of 16384 bits"},
		{name: "KeyOfAnotherType", have: Config{Key: ecdsaKey, Certificate: test.Certificate}, expected: "samlsp.Config.Key is not the private key of samlsp.Config.Certificate"},
		{name: "NilIntermediate", have: Config{Key: test.Key, Certificate: test.Certificate, Intermediates: []*x509.Certificate{nil}}, expected: "samlsp.Config.Intermediates[0] is nil"},
		{name: "AdditionalSigningCertificate", have: Config{Key: test.Key, Certificate: test.Certificate, AdditionalSigningCertificates: []*x509.Certificate{test.Certificate}}},
		{name: "NilAdditionalSigningCertificate", have: Config{Key: test.Key, Certificate: test.Certificate, AdditionalSigningCertificates: []*x509.Certificate{test.Certificate, nil}}, expected: "one of samlsp.Config.AdditionalSigningCertificates is nil"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := (&Provider{Store: &Store{}, Config: &tc.have}).CheckSigningKey(t.Context())
			if tc.expected != "" {
				require.ErrorContains(t, err, tc.expected)
				return
			}

			require.NoError(t, err)
		})
	}
}

func TestSPTypedNilKeyDoesNotDecrypt(t *testing.T) {
	test := NewServiceProviderTest(t)

	encrypted, err := testElementEncrypter(t).EncryptNameID(&testEncryptedNameID)
	require.NoError(t, err)

	testCases := []struct {
		name string
		have crypto.Signer
	}{
		{name: "RSA", have: (*rsa.PrivateKey)(nil)},
		{name: "ECDSA", have: (*ecdsa.PrivateKey)(nil)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp := Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: tc.have, Certificate: test.Certificate, MetadataURL: mustParseURL(encryptedElementRecipient)}}

			require.NotPanics(t, func() {
				decrypter, err := sp.elementDecrypter(context.Background(), true)
				require.NoError(t, err)
				assert.Empty(t, decrypter.Keys)

				_, err = decrypter.DecryptNameID(encrypted)
				assert.Error(t, err)
			})
		})
	}
}

type wrappedSigner struct{ crypto.Signer }
