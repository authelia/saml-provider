// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/xml"
	"math/big"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

func TestSPSignsRedirectRequestWithECDSA(t *testing.T) {
	for _, tc := range ecdsaTestCurves {
		testCases := []struct {
			name string
			have func(*ecdsa.PrivateKey) Provider
		}{
			{name: "Key", have: func(key *ecdsa.PrivateKey) Provider {
				return Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: key}}
			}},
			{name: "OpaqueSigner", have: func(key *ecdsa.PrivateKey) Provider {
				return Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: opaqueSigner{key}}}
			}},
		}

		for _, sub := range testCases {
			t.Run(tc.name+"/"+sub.name, func(t *testing.T) {
				test := NewServiceProviderTest(t)
				key, cert := newECDSATestKey(t, tc.curve)
				s := sub.have(key)
				spConfig(&s).Certificate = cert
				spConfig(&s).MetadataURL = mustParseURL("https://15661444.ngrok.io/saml2/metadata")
				spConfig(&s).AcsURL = mustParseURL("https://15661444.ngrok.io/saml2/acs")
				spStore(&s).IDPMetadata = &saml.EntityDescriptor{}
				spConfig(&s).SignatureMethod = tc.method
				require.NoError(t, xml.Unmarshal(test.IDPMetadata, spStore(&s).IDPMetadata))

				redirectURL, err := spRedirectAuthenticationRequest(context.Background(), &s, "relayState")
				require.NoError(t, err)
				assert.Equal(t, tc.method, redirectURL.Query().Get("SigAlg"))

				signed, signature := signedRedirectQuery(t, redirectURL.RawQuery)
				size := (tc.curve.Params().N.BitLen() + 7) / 8
				require.Len(t, signature, 2*size)

				hash := tc.newHash.New()
				hash.Write([]byte(signed))

				r := new(big.Int).SetBytes(signature[:size])
				sValue := new(big.Int).SetBytes(signature[size:])
				assert.True(t, ecdsa.Verify(&key.PublicKey, hash.Sum(nil), r, sValue))
			})
		}
	}
}

func TestGetSigningContextChecksKeyType(t *testing.T) {
	ecdsaKey, ecdsaCert := newECDSATestKey(t, elliptic.P256())
	test := NewServiceProviderTest(t)

	testCases := []struct {
		name     string
		have     Provider
		expected string
	}{
		{"ECDSAKeyWithRSAMethod", Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: ecdsaKey, Certificate: ecdsaCert, SignatureMethod: dsig.RSASHA256SignatureMethod}}, "requires an RSA key"},
		{"RSAKeyWithECDSAMethod", Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: test.Key, Certificate: test.Certificate, SignatureMethod: dsig.ECDSASHA256SignatureMethod}}, "requires an ECDSA key"},
		{"OpaqueRSASignerWithECDSAMethod", Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: opaqueSigner{test.Key}, Certificate: test.Certificate, SignatureMethod: dsig.ECDSASHA256SignatureMethod}}, "requires an ECDSA key"},
		{"NoKey", Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Certificate: test.Certificate, SignatureMethod: dsig.RSASHA256SignatureMethod}}, "samlsp.Config.Key is not set"},
		{"OpaqueRSASigner", Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: opaqueSigner{test.Key}, Certificate: test.Certificate, SignatureMethod: dsig.RSASHA256SignatureMethod}}, ""},
		{"OpaqueECDSASigner", Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: opaqueSigner{ecdsaKey}, Certificate: ecdsaCert, SignatureMethod: dsig.ECDSASHA256SignatureMethod}}, ""},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := GetSigningContext(context.Background(), &tc.have)
			if tc.expected == "" {
				assert.NoError(t, err)
				return
			}

			assert.ErrorContains(t, err, tc.expected)
		})
	}
}

func TestSPMetadataAdvertisesEncryptionOnlyForRSACertificate(t *testing.T) {
	test := NewServiceProviderTest(t)
	_, ecdsaCert := newECDSATestKey(t, elliptic.P256())
	_, isRSA := test.Certificate.PublicKey.(*rsa.PublicKey)
	require.True(t, isRSA)

	s := Provider{Store: &Store{}, Config: &Config{
		Clock:           testClock{},
		Certificate:     ecdsaCert,
		MetadataURL:     mustParseURL("https://sp.example.com/saml2/metadata"),
		AcsURL:          mustParseURL("https://sp.example.com/saml2/acs"),
		SignatureMethod: dsig.ECDSASHA256SignatureMethod,
	}}
	descriptors := s.Metadata(context.Background()).SPSSODescriptors[0].KeyDescriptors
	assert.Equal(t, []string{"signing"}, keyDescriptorUses(descriptors))

	spConfig(&s).SignatureMethod = ""
	spConfig(&s).SendUnsignedAuthnRequests = true
	descriptors = s.Metadata(context.Background()).SPSSODescriptors[0].KeyDescriptors
	assert.Equal(t, []string{}, keyDescriptorUses(descriptors))

	spConfig(&s).Key, spConfig(&s).Certificate = test.Key, test.Certificate
	descriptors = s.Metadata(context.Background()).SPSSODescriptors[0].KeyDescriptors
	assert.Equal(t, []string{"signing", "encryption"}, keyDescriptorUses(descriptors))
}

func signedRedirectQuery(t *testing.T, rawQuery string) (signed string, signature []byte) {
	t.Helper()

	signed, encoded, found := strings.Cut(rawQuery, "&Signature=")
	require.True(t, found)

	unescaped, err := url.QueryUnescape(encoded)
	require.NoError(t, err)
	signature, err = base64.StdEncoding.DecodeString(unescaped)
	require.NoError(t, err)

	return signed, signature
}
