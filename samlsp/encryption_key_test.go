// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

func TestSPMetadataPublishesSeparateEncryptionKey(t *testing.T) {
	pair := encryptionTestPair(t, 0, "encryption")
	_, issuer := newECDSATestKey(t, elliptic.P256())

	testCases := []struct {
		name string
		have func(*testing.T) (crypto.Signer, *x509.Certificate, string)
	}{
		{name: "RSASigningKey", have: func(t *testing.T) (crypto.Signer, *x509.Certificate, string) {
			test := NewIdentityProviderTest(t, applyKey)
			return test.SPKey, test.SPCertificate, dsig.RSASHA256SignatureMethod
		}},
		{name: "ECDSASigningKey", have: func(t *testing.T) (crypto.Signer, *x509.Certificate, string) {
			key, cert := newECDSATestKey(t, elliptic.P256())
			return key, cert, dsig.ECDSASHA256SignatureMethod
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			spConfig(&test.SP).Key, spConfig(&test.SP).Certificate, spConfig(&test.SP).SignatureMethod = tc.have(t)
			spConfig(&test.SP).EncryptionCertificate, spConfig(&test.SP).EncryptionKey = pair.Certificate, pair.Key

			descriptors := test.SP.Metadata(context.Background()).SPSSODescriptors[0].KeyDescriptors
			require.Equal(t, []string{"signing", "encryption"}, keyDescriptorUses(descriptors))
			assert.Equal(t, []saml.X509Certificate{{Data: certificateData(pair.Certificate)}}, descriptors[1].KeyInfo.X509Data.X509Certificates)
			assert.Equal(t, []saml.X509Certificate{{Data: certificateData(spConfig(&test.SP).Certificate)}}, descriptors[0].KeyInfo.X509Data.X509Certificates)
			assert.NotEmpty(t, descriptors[1].EncryptionMethods)

			spConfig(&test.SP).Intermediates = []*x509.Certificate{issuer}
			descriptors = test.SP.Metadata(context.Background()).SPSSODescriptors[0].KeyDescriptors
			assert.Equal(t, []saml.X509Certificate{{Data: certificateData(pair.Certificate)}}, descriptors[1].KeyInfo.X509Data.X509Certificates)
		})
	}

	t.Run("NoSigningCertificate", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		spConfig(&test.SP).Key, spConfig(&test.SP).Certificate = nil, nil
		spConfig(&test.SP).EncryptionCertificate, spConfig(&test.SP).EncryptionKey = pair.Certificate, pair.Key

		assert.Equal(t, []string{"encryption"}, keyDescriptorUses(test.SP.Metadata(context.Background()).SPSSODescriptors[0].KeyDescriptors))
	})
}

func TestSPEncryptionKeyFallsBackToSigningKey(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	descriptor := encryptionKeyDescriptor(test.SP.Metadata(context.Background()))
	require.NotNil(t, descriptor)
	assert.Equal(t, certificateData(test.SPCertificate), descriptor.KeyInfo.X509Data.X509Certificates[0].Data)
	require.NoError(t, test.SP.CheckEncryptionKeys(context.Background()))

	spConfig(&test.SP).Key = opaqueSigner{test.SPKey}
	assert.Nil(t, encryptionKeyDescriptor(test.SP.Metadata(context.Background())))
	require.NoError(t, test.SP.CheckEncryptionKeys(context.Background()))
}

func TestSPTriesEveryDecryptionKey(t *testing.T) {
	_, _, certificates := countedKeys(t, "a", "b", "c")

	for i, cert := range certificates {
		test := NewIdentityProviderTest(t, applyKey)
		keys := encryptionTestKeys()
		published, further := &countingDecrypter{key: keys[0]}, &countingDecrypter{key: keys[1]}
		spConfig(&test.SP).EncryptionCertificate, spConfig(&test.SP).EncryptionKey = certificates[0], published
		spConfig(&test.SP).DecryptionKeys = []saml.DecryptionKey{{Certificate: certificates[1], Key: further}}

		_, err := test.SP.DecryptNameID(context.Background(), encryptWithKeyInfo(t, cert, nil))
		assert.Equal(t, i == 2, err != nil, "key %d: %v", i, err)
		assert.Equal(t, []int{1, 1}, calls([]*countingDecrypter{published, further}), "key %d", i)
	}
}

func certificateData(cert *x509.Certificate) string {
	return base64.StdEncoding.EncodeToString(cert.Raw)
}
