// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/samlsp"
)

func TestSPWithECDSASigningKeyDecrypts(t *testing.T) {
	test, req := encryptedPartsRequest(t)
	key, cert := newECDSATestKey(t, elliptic.P256())
	pair := encryptionTestPair(t, 0, "encryption")
	spConfig(&test.SP).Key, spConfig(&test.SP).Certificate, spConfig(&test.SP).SignatureMethod = key, cert, dsig.ECDSASHA256SignatureMethod
	spConfig(&test.SP).SendUnsignedAuthnRequests = false
	spConfig(&test.SP).EncryptionCertificate, spConfig(&test.SP).EncryptionKey = pair.Certificate, pair.Key

	requestEncryptedID(req)

	body := spEncryptedResponse(t, test, req)

	assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, privateError(err))
	assert.NotEmpty(t, assertion.Assertion().Subject.NameID.Value)

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/sso", saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)
	require.NotNil(t, request.Signature)
	assert.Contains(t, request.Signature.FindElement(".//X509Certificate").Text(), certificateData(cert))
}

func TestSPWithEncryptionKeyDoesNotDecryptWithSigningKey(t *testing.T) {
	test, req := encryptedPartsRequest(t)
	signing, pair := encryptionTestPair(t, 1, "signing"), encryptionTestPair(t, 0, "encryption")
	spConfig(&test.SP).Certificate, spConfig(&test.SP).Key = signing.Certificate, encryptionTestKeys()[1]
	body := spEncryptedResponse(t, test, req)
	spConfig(&test.SP).EncryptionCertificate, spConfig(&test.SP).EncryptionKey = pair.Certificate, pair.Key

	_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.ErrorContains(t, privateError(err), "failed to decrypt EncryptedAssertion")

	spConfig(&test.SP).DecryptionKeys = []saml.DecryptionKey{signing}
	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, privateError(err))
}

func TestSPEncryptionKeyRollover(t *testing.T) {
	previous, next := encryptionTestPair(t, 0, "sp"), encryptionTestPair(t, 1, "sp")

	test, req := encryptedPartsRequest(t)
	spConfig(&test.SP).EncryptionCertificate, spConfig(&test.SP).EncryptionKey = previous.Certificate, previous.Key
	toPrevious := spEncryptedResponse(t, test, req)

	test, req = encryptedPartsRequest(t)
	spConfig(&test.SP).EncryptionCertificate, spConfig(&test.SP).EncryptionKey = next.Certificate, next.Key
	toNext := spEncryptedResponse(t, test, req)

	testCases := []struct {
		name                       string
		havePublished, haveFurther saml.DecryptionKey
	}{
		{"BeforeTheSwitch", previous, next},
		{"AfterTheSwitch", next, previous},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, _ := encryptedPartsRequest(t)
			spConfig(&test.SP).EncryptionCertificate, spConfig(&test.SP).EncryptionKey = tc.havePublished.Certificate, tc.havePublished.Key
			spConfig(&test.SP).DecryptionKeys = []saml.DecryptionKey{tc.haveFurther}

			for name, body := range map[string]string{"previous": toPrevious, "next": toNext} {
				sp := *cloneSP(&test.SP)
				_, err := sp.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&sp).AcsURL)
				assert.NoError(t, privateError(err), name)
			}

			descriptors := encryptionKeyDescriptors(test.SP.Metadata(context.Background()).SPSSODescriptors[0].KeyDescriptors)
			require.Len(t, descriptors, 1)
			assert.Equal(t, certificateData(tc.havePublished.Certificate), descriptors[0].KeyInfo.X509Data.X509Certificates[0].Data)
		})
	}
}

func TestSPCheckEncryptionKeys(t *testing.T) {
	pair, other := encryptionTestPair(t, 0, "encryption"), encryptionTestPair(t, 1, "other")
	ecKey, ecCert := newECDSATestKey(t, elliptic.P256())

	smallKey, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // The key is refused for its size.
	require.NoError(t, err)

	signOnly := encryptionTestCertificate(t, encryptionTestKeys()[0], "sign", func(c *x509.Certificate) {
		c.KeyUsage = x509.KeyUsageDigitalSignature
	})

	testCases := []struct {
		name     string
		have     func(sp *samlsp.Provider)
		expected string
	}{
		{"CertificateWithoutKey", func(sp *samlsp.Provider) { spConfig(sp).EncryptionCertificate = pair.Certificate }, "samlsp.Config.EncryptionCertificate and EncryptionKey must be set together"},
		{"KeyWithoutCertificate", func(sp *samlsp.Provider) { spConfig(sp).EncryptionKey = pair.Key }, "samlsp.Config.EncryptionCertificate and EncryptionKey must be set together"},
		{"TypedNilKey", func(sp *samlsp.Provider) {
			spConfig(sp).EncryptionCertificate, spConfig(sp).EncryptionKey = pair.Certificate, (*rsa.PrivateKey)(nil)
		}, "must be set together"},
		{"KeyOfAnotherCertificate", func(sp *samlsp.Provider) {
			spConfig(sp).EncryptionCertificate, spConfig(sp).EncryptionKey = pair.Certificate, other.Key
		}, "samlsp.Config.EncryptionKey: the private key is not that of the certificate"},
		{"SmallKey", func(sp *samlsp.Provider) {
			spConfig(sp).EncryptionCertificate, spConfig(sp).EncryptionKey = encryptionTestCertificate(t, smallKey, "small", nil), smallKey
		}, "fewer than 2048"},
		{"KeyUsage", func(sp *samlsp.Provider) {
			spConfig(sp).EncryptionCertificate, spConfig(sp).EncryptionKey = signOnly, pair.Key
		}, "key encipherment"},
		{"SignerThatCantDecrypt", func(sp *samlsp.Provider) {
			spConfig(sp).EncryptionCertificate, spConfig(sp).EncryptionKey = pair.Certificate, opaqueSigner{encryptionTestKeys()[0]}
		}, "must be a crypto.Decrypter"},
		{"EllipticCurveKey", func(sp *samlsp.Provider) {
			spConfig(sp).EncryptionCertificate, spConfig(sp).EncryptionKey = ecCert, ecKey
		}, "samlsp.Config.EncryptionCertificate: the certificate must have an RSA key"},
		{"EllipticCurveDecryptionKey", func(sp *samlsp.Provider) {
			spConfig(sp).DecryptionKeys = []saml.DecryptionKey{{Certificate: ecCert, Key: ecKey}}
		}, "samlsp.Config.DecryptionKeys[0]: the certificate must have an RSA key"},
		{"DecryptionKeyWithoutCertificate", func(sp *samlsp.Provider) {
			spConfig(sp).DecryptionKeys = []saml.DecryptionKey{pair, {Key: other.Key}}
		}, "samlsp.Config.DecryptionKeys[1]"},
		{"TooManyDecryptionKeys", func(sp *samlsp.Provider) {
			spConfig(sp).DecryptionKeys = []saml.DecryptionKey{pair, pair, pair, pair, pair}
		}, "more than 4"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, req := encryptedPartsRequest(t)
			body := spEncryptedResponse(t, test, req)
			tc.have(&test.SP)

			require.ErrorContains(t, test.SP.CheckEncryptionKeys(context.Background()), tc.expected)
			assert.Nil(t, encryptionKeyDescriptor(test.SP.Metadata(context.Background())))

			_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			require.ErrorContains(t, privateError(err), tc.expected)
		})
	}
}

func spEncryptedResponse(t *testing.T, test *IdentityProviderTest, req *AuthnRequest) string {
	t.Helper()

	metadata := test.SP.Metadata(context.Background())
	req.serviceProviderMetadata, req.spSSODescriptor = metadata, &metadata.SPSSODescriptors[0]
	req.acsEndpoint = &metadata.SPSSODescriptors[0].AssertionConsumerServices[0]

	body := respond(t, req)
	algorithm, _ := encryptionAlgorithms(t, body)
	require.NotEmpty(t, algorithm, "the assertion is not encrypted")

	return body
}

func certificateData(cert *x509.Certificate) string {
	return base64.StdEncoding.EncodeToString(cert.Raw)
}
