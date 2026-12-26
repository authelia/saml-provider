// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

func TestGetSigningContextRefusesNilKeys(t *testing.T) {
	test := NewServiceProviderTest(t)

	testCases := []struct {
		name string
		sp   Provider
		err  string
	}{
		{"typed-nil rsa key", Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: (*rsa.PrivateKey)(nil), Certificate: test.Certificate, SignatureMethod: dsig.RSASHA256SignatureMethod}}, "samlsp.Config.Key is not set"},
		{"typed-nil ecdsa key", Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: (*ecdsa.PrivateKey)(nil), Certificate: test.Certificate, SignatureMethod: dsig.ECDSASHA256SignatureMethod}}, "samlsp.Config.Key is not set"},
		{"typed-nil custom key", Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: (*wrappedSigner)(nil), Certificate: test.Certificate, SignatureMethod: dsig.RSASHA256SignatureMethod}}, "samlsp.Config.Key is not set"},
		{"nil key", Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Certificate: test.Certificate, SignatureMethod: dsig.RSASHA256SignatureMethod}}, "samlsp.Config.Key is not set"},
		{"nil certificate", Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: test.Key, SignatureMethod: dsig.RSASHA256SignatureMethod}}, "samlsp.Config.Certificate is not set"},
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
				assert.ErrorContains(t, sp.SignAuthnRequest(context.Background(), &saml.AuthnRequest{ID: "id-1", Version: "2.0"}), tc.err)
				assert.ErrorContains(t, sp.SignLogoutRequest(context.Background(), &saml.LogoutRequest{ID: "id-1", Version: "2.0"}), tc.err)
			})
		})
	}
}

func TestSPTypedNilKeyDoesNotDecrypt(t *testing.T) {
	test := NewServiceProviderTest(t)

	encrypted, err := testElementEncrypter(t).EncryptNameID(&testEncryptedNameID)
	require.NoError(t, err)

	for name, key := range map[string]crypto.Signer{
		"rsa":   (*rsa.PrivateKey)(nil),
		"ecdsa": (*ecdsa.PrivateKey)(nil),
	} {
		t.Run(name, func(t *testing.T) {
			sp := Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: key, Certificate: test.Certificate, MetadataURL: mustParseURL(encryptedElementRecipient)}}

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
