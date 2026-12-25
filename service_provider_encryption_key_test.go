// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
)

func TestSPMetadataPublishesSeparateEncryptionKey(t *testing.T) {
	pair := encryptionTestPair(t, 0, "encryption")
	_, issuer := newECDSATestKey(t, elliptic.P256())

	for name, signer := range map[string]func(*testing.T) (crypto.Signer, *x509.Certificate, string){
		"rsa signing key": func(t *testing.T) (crypto.Signer, *x509.Certificate, string) {
			test := NewIdentityProviderTest(t, applyKey)
			return test.SPKey, test.SPCertificate, dsig.RSASHA256SignatureMethod
		},
		"ecdsa signing key": func(t *testing.T) (crypto.Signer, *x509.Certificate, string) {
			key, cert := newECDSATestKey(t, elliptic.P256())
			return key, cert, dsig.ECDSASHA256SignatureMethod
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.SP.Key, test.SP.Certificate, test.SP.SignatureMethod = signer(t)
			test.SP.EncryptionCertificate, test.SP.EncryptionKey = pair.Certificate, pair.Key

			descriptors := test.SP.Metadata().SPSSODescriptors[0].KeyDescriptors
			require.Equal(t, []string{"encryption", "signing"}, keyDescriptorUses(descriptors))
			assert.Equal(t, []X509Certificate{{Data: certificateData(pair.Certificate)}}, descriptors[0].KeyInfo.X509Data.X509Certificates)
			assert.Equal(t, []X509Certificate{{Data: certificateData(test.SP.Certificate)}}, descriptors[1].KeyInfo.X509Data.X509Certificates)
			assert.NotEmpty(t, descriptors[0].EncryptionMethods)

			test.SP.Intermediates = []*x509.Certificate{issuer}
			descriptors = test.SP.Metadata().SPSSODescriptors[0].KeyDescriptors
			assert.Equal(t, []X509Certificate{{Data: certificateData(pair.Certificate)}}, descriptors[0].KeyInfo.X509Data.X509Certificates)
		})
	}

	t.Run("no signing certificate", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.SP.Key, test.SP.Certificate = nil, nil
		test.SP.EncryptionCertificate, test.SP.EncryptionKey = pair.Certificate, pair.Key

		assert.Equal(t, []string{"encryption"}, keyDescriptorUses(test.SP.Metadata().SPSSODescriptors[0].KeyDescriptors))
	})
}

func TestSPWithECDSASigningKeyDecrypts(t *testing.T) {
	test, req := encryptedPartsRequest(t)
	key, cert := newECDSATestKey(t, elliptic.P256())
	pair := encryptionTestPair(t, 0, "encryption")
	test.SP.Key, test.SP.Certificate, test.SP.SignatureMethod = key, cert, dsig.ECDSASHA256SignatureMethod
	test.SP.SendUnsignedAuthnRequests = false
	test.SP.EncryptionCertificate, test.SP.EncryptionKey = pair.Certificate, pair.Key

	requestEncryptedID(req)

	body := spEncryptedResponse(t, test, req)

	assertion, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
	require.NoError(t, privateError(err))
	assert.NotEmpty(t, assertion.Subject.NameID.Value)

	request, err := test.SP.MakeAuthenticationRequest("https://idp.example.com/sso", HTTPPostBinding, HTTPPostBinding)
	require.NoError(t, err)
	require.NotNil(t, request.Signature)
	assert.Contains(t, request.Signature.FindElement(".//X509Certificate").Text(), certificateData(cert))
}

func TestSPWithEncryptionKeyDoesNotDecryptWithSigningKey(t *testing.T) {
	test, req := encryptedPartsRequest(t)
	signing, pair := encryptionTestPair(t, 1, "signing"), encryptionTestPair(t, 0, "encryption")
	test.SP.Certificate, test.SP.Key = signing.Certificate, encryptionTestKeys()[1]
	body := spEncryptedResponse(t, test, req)
	test.SP.EncryptionCertificate, test.SP.EncryptionKey = pair.Certificate, pair.Key

	_, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
	require.ErrorContains(t, privateError(err), "failed to decrypt EncryptedAssertion")

	test.SP.DecryptionKeys = []DecryptionKey{signing}
	_, err = test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
	require.NoError(t, privateError(err))
}

func TestSPEncryptionKeyRollover(t *testing.T) {
	previous, next := encryptionTestPair(t, 0, "sp"), encryptionTestPair(t, 1, "sp")

	test, req := encryptedPartsRequest(t)
	test.SP.EncryptionCertificate, test.SP.EncryptionKey = previous.Certificate, previous.Key
	toPrevious := spEncryptedResponse(t, test, req)

	test, req = encryptedPartsRequest(t)
	test.SP.EncryptionCertificate, test.SP.EncryptionKey = next.Certificate, next.Key
	toNext := spEncryptedResponse(t, test, req)

	for _, tc := range []struct {
		name               string
		published, further DecryptionKey
	}{
		{"before the switch", previous, next},
		{"after the switch", next, previous},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test, _ := encryptedPartsRequest(t)
			test.SP.EncryptionCertificate, test.SP.EncryptionKey = tc.published.Certificate, tc.published.Key
			test.SP.DecryptionKeys = []DecryptionKey{tc.further}

			for name, body := range map[string]string{"previous": toPrevious, "next": toNext} {
				sp := test.SP
				_, err := sp.ParseXMLResponse([]byte(body), []string{"id-request"}, sp.AcsURL)
				assert.NoError(t, privateError(err), name)
			}

			descriptors := encryptionKeyDescriptors(test.SP.Metadata().SPSSODescriptors[0].KeyDescriptors)
			require.Len(t, descriptors, 1)
			assert.Equal(t, certificateData(tc.published.Certificate), descriptors[0].KeyInfo.X509Data.X509Certificates[0].Data)
		})
	}
}

func TestSPEncryptionKeyFallsBackToSigningKey(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	descriptor := encryptionKeyDescriptor(test.SP.Metadata())
	require.NotNil(t, descriptor)
	assert.Equal(t, certificateData(test.SPCertificate), descriptor.KeyInfo.X509Data.X509Certificates[0].Data)
	require.NoError(t, test.SP.CheckEncryptionKeys())

	test.SP.Key = opaqueSigner{test.SPKey}
	assert.Nil(t, encryptionKeyDescriptor(test.SP.Metadata()))
	require.NoError(t, test.SP.CheckEncryptionKeys())
}

func TestSPCheckEncryptionKeys(t *testing.T) {
	pair, other := encryptionTestPair(t, 0, "encryption"), encryptionTestPair(t, 1, "other")
	ecKey, ecCert := newECDSATestKey(t, elliptic.P256())

	smallKey, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // The key is refused for its size.
	require.NoError(t, err)

	signOnly := encryptionTestCertificate(t, encryptionTestKeys()[0], "sign", func(c *x509.Certificate) {
		c.KeyUsage = x509.KeyUsageDigitalSignature
	})

	for _, tc := range []struct {
		name string
		set  func(sp *ServiceProvider)
		err  string
	}{
		{"certificate without key", func(sp *ServiceProvider) { sp.EncryptionCertificate = pair.Certificate }, "ServiceProvider.EncryptionCertificate and EncryptionKey must be set together"},
		{"key without certificate", func(sp *ServiceProvider) { sp.EncryptionKey = pair.Key }, "ServiceProvider.EncryptionCertificate and EncryptionKey must be set together"},
		{"typed nil key", func(sp *ServiceProvider) {
			sp.EncryptionCertificate, sp.EncryptionKey = pair.Certificate, (*rsa.PrivateKey)(nil)
		}, "must be set together"},
		{"key of another certificate", func(sp *ServiceProvider) {
			sp.EncryptionCertificate, sp.EncryptionKey = pair.Certificate, other.Key
		}, "ServiceProvider.EncryptionKey: the private key is not that of the certificate"},
		{"small key", func(sp *ServiceProvider) {
			sp.EncryptionCertificate, sp.EncryptionKey = encryptionTestCertificate(t, smallKey, "small", nil), smallKey
		}, "fewer than 2048"},
		{"key usage", func(sp *ServiceProvider) { sp.EncryptionCertificate, sp.EncryptionKey = signOnly, pair.Key }, "key encipherment"},
		{"signer that can't decrypt", func(sp *ServiceProvider) {
			sp.EncryptionCertificate, sp.EncryptionKey = pair.Certificate, opaqueSigner{encryptionTestKeys()[0]}
		}, "must be a crypto.Decrypter"},
		{"elliptic curve key", func(sp *ServiceProvider) { sp.EncryptionCertificate, sp.EncryptionKey = ecCert, ecKey }, "ServiceProvider.EncryptionCertificate: the certificate must have an RSA key"},
		{"elliptic curve decryption key", func(sp *ServiceProvider) { sp.DecryptionKeys = []DecryptionKey{{Certificate: ecCert, Key: ecKey}} }, "ServiceProvider.DecryptionKeys[0]: the certificate must have an RSA key"},
		{"decryption key without certificate", func(sp *ServiceProvider) { sp.DecryptionKeys = []DecryptionKey{pair, {Key: other.Key}} }, "ServiceProvider.DecryptionKeys[1]"},
		{"too many decryption keys", func(sp *ServiceProvider) { sp.DecryptionKeys = []DecryptionKey{pair, pair, pair, pair, pair} }, "more than 4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test, req := encryptedPartsRequest(t)
			body := spEncryptedResponse(t, test, req)
			tc.set(&test.SP)

			require.ErrorContains(t, test.SP.CheckEncryptionKeys(), tc.err)
			assert.Nil(t, encryptionKeyDescriptor(test.SP.Metadata()))

			_, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
			require.ErrorContains(t, privateError(err), tc.err)
		})
	}
}

func TestSPTriesEveryDecryptionKey(t *testing.T) {
	_, _, certificates := countedKeys(t, "a", "b", "c")

	for i, cert := range certificates {
		test := NewIdentityProviderTest(t, applyKey)
		keys := encryptionTestKeys()
		published, further := &countingDecrypter{key: keys[0]}, &countingDecrypter{key: keys[1]}
		test.SP.EncryptionCertificate, test.SP.EncryptionKey = certificates[0], published
		test.SP.DecryptionKeys = []DecryptionKey{{Certificate: certificates[1], Key: further}}

		_, err := test.SP.DecryptNameID(encryptWithKeyInfo(t, cert, nil))
		assert.Equal(t, i == 2, err != nil, "key %d: %v", i, err)
		assert.Equal(t, []int{1, 1}, calls([]*countingDecrypter{published, further}), "key %d", i)
	}
}

func spEncryptedResponse(t *testing.T, test *IdentityProviderTest, req *IdpAuthnRequest) string {
	t.Helper()

	metadata := test.SP.Metadata()
	req.ServiceProviderMetadata, req.SPSSODescriptor = metadata, &metadata.SPSSODescriptors[0]
	req.ACSEndpoint = &metadata.SPSSODescriptors[0].AssertionConsumerServices[0]

	body := respond(t, req)
	algorithm, _ := encryptionAlgorithms(t, body)
	require.NotEmpty(t, algorithm, "the assertion is not encrypted")

	return body
}

func certificateData(cert *x509.Certificate) string {
	return base64.StdEncoding.EncodeToString(cert.Raw)
}
