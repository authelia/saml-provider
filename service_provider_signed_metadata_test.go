// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"os/exec"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
)

func TestSPSignedMetadataIsVerified(t *testing.T) {
	test, verifier := spMetadataSigningTest(t)

	signed, err := test.SP.SignedMetadata()
	require.NoError(t, err)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(signed))

	id := doc.Root().SelectAttrValue("ID", "")
	assert.True(t, strings.HasPrefix(id, "id-"))
	assert.Equal(t, dsig.SignatureTag, doc.Root().ChildElements()[0].Tag)

	references := doc.Root().FindElements("./Signature/SignedInfo/Reference")
	require.Len(t, references, 1)
	assert.Equal(t, "#"+id, references[0].SelectAttrValue("URI", ""))

	verified, err := verifier.Verify(signed)
	require.NoError(t, err)

	var metadata EntityDescriptor
	require.NoError(t, xml.Unmarshal(verified, &metadata))

	expected := test.SP.Metadata()

	assert.Equal(t, id, metadata.ID)
	assert.Equal(t, expected.EntityID, metadata.EntityID)
	assert.Equal(t, expected.ValidUntil, metadata.ValidUntil)
	assert.Equal(t, expected.SPSSODescriptors[0].AssertionConsumerServices, metadata.SPSSODescriptors[0].AssertionConsumerServices)
	assert.Equal(t, keyDescriptorUses(expected.SPSSODescriptors[0].KeyDescriptors), keyDescriptorUses(metadata.SPSSODescriptors[0].KeyDescriptors))

	_, err = verifier.Verify([]byte(strings.ReplaceAll(string(signed), test.SP.AcsURL.String(), "https://evil.example.com/acs")))
	assert.ErrorContains(t, err, "cannot verify the signature of the metadata")
}

func TestSPSignedMetadataIDIsFreshForEachCall(t *testing.T) {
	test, _ := spMetadataSigningTest(t)

	ids := map[string]bool{}

	for range 2 {
		signed, err := test.SP.SignedMetadata()
		require.NoError(t, err)

		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromBytes(signed))

		ids[doc.Root().SelectAttrValue("ID", "")] = true
	}

	assert.Len(t, ids, 2)
}

func TestSPSignedMetadataSignatureMethod(t *testing.T) {
	rsaKey, rsaCert := negotiationKey()
	p256Key, p256Cert := newECDSATestKey(t, elliptic.P256())
	p384Key, p384Cert := newECDSATestKey(t, elliptic.P384())

	testCases := []struct {
		name     string
		sp       ServiceProvider
		expected string
	}{
		{"rsa default", ServiceProvider{Key: rsaKey, Certificate: rsaCert}, dsig.RSASHA256SignatureMethod},
		{"p-256 default", ServiceProvider{Key: p256Key, Certificate: p256Cert}, dsig.ECDSASHA256SignatureMethod},
		{"p-384 default", ServiceProvider{Key: p384Key, Certificate: p384Cert}, dsig.ECDSASHA384SignatureMethod},
		{"rsa default, unsigned requests", ServiceProvider{Key: rsaKey, Certificate: rsaCert, SendUnsignedAuthnRequests: true}, dsig.RSASHA256SignatureMethod},
		{"configured", ServiceProvider{Key: rsaKey, Certificate: rsaCert, SignatureMethod: dsig.RSASHA512SignatureMethod}, dsig.RSASHA512SignatureMethod},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			signed, err := tc.sp.SignedMetadata()
			require.NoError(t, err)

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromBytes(signed))
			assert.Equal(t, tc.expected, doc.Root().FindElement("./Signature/SignedInfo/SignatureMethod").SelectAttrValue("Algorithm", ""))

			signsRequests := doc.Root().FindElement("./SPSSODescriptor").SelectAttrValue("AuthnRequestsSigned", "")
			assert.Equal(t, !tc.sp.SendUnsignedAuthnRequests, signsRequests == "true")
		})
	}
}

func TestSPSignedMetadataRefusesInvalidConfiguration(t *testing.T) {
	key, cert := negotiationKey()
	pair := encryptionTestPair(t, 0, "encryption")

	testCases := []struct {
		name string
		sp   ServiceProvider
		err  string
	}{
		{"no key", ServiceProvider{Certificate: cert}, "ServiceProvider.Key is not set"},
		{"typed-nil key", ServiceProvider{Key: (*rsa.PrivateKey)(nil), Certificate: cert}, "ServiceProvider.Key is not set"},
		{"no certificate", ServiceProvider{Key: key}, "ServiceProvider.Certificate is not set"},
		{"nil intermediate", ServiceProvider{Key: key, Certificate: cert, Intermediates: []*x509.Certificate{nil}}, "ServiceProvider.Intermediates[0] is nil"},
		{"encryption certificate without a key", ServiceProvider{Key: key, Certificate: cert, EncryptionCertificate: pair.Certificate}, "must be set together"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				signed, err := tc.sp.SignedMetadata()
				assert.ErrorContains(t, err, tc.err)
				assert.Nil(t, signed)
			})
		})
	}
}

func TestXMLSec1VerifiesSPSignedMetadata(t *testing.T) {
	test, _ := spMetadataSigningTest(t)

	signed, err := test.SP.SignedMetadata()
	require.NoError(t, err)

	xmlsec1, path, _, certPath := xmlsec1Metadata(t, signed)

	out, err := exec.Command(xmlsec1, "--verify", "--id-attr:ID", "urn:oasis:names:tc:SAML:2.0:metadata:EntityDescriptor",
		"--trusted-pem", certPath, path).CombinedOutput()
	require.NoError(t, err, "xmlsec1: %s", out)
}

func TestSPMetadataPublishesOneCertificateForEachKey(t *testing.T) {
	test, _ := spMetadataSigningTest(t)
	test.SP.SignatureMethod = dsig.RSASHA256SignatureMethod
	test.SP.SendUnsignedAuthnRequests = false
	_, issuer := newECDSATestKey(t, elliptic.P256())
	test.SP.Intermediates = []*x509.Certificate{issuer}

	descriptors := test.SP.Metadata().SPSSODescriptors[0].KeyDescriptors
	require.Equal(t, []string{"encryption", "signing"}, keyDescriptorUses(descriptors))

	for _, descriptor := range descriptors {
		require.Len(t, descriptor.KeyInfo.X509Data.X509Certificates, 1)

		der, err := base64.StdEncoding.DecodeString(descriptor.KeyInfo.X509Data.X509Certificates[0].Data)
		require.NoError(t, err)

		published, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		assert.True(t, published.Equal(test.SP.Certificate))
	}
}

func TestSPSignaturesCarryTheIntermediates(t *testing.T) {
	test, verifier := spMetadataSigningTest(t)
	test.SP.SignatureMethod = dsig.RSASHA256SignatureMethod
	test.SP.SendUnsignedAuthnRequests = false
	_, issuer := newECDSATestKey(t, elliptic.P256())
	_, root := newECDSATestKey(t, elliptic.P384())
	test.SP.Intermediates = []*x509.Certificate{issuer, root}

	expected := []string{certificateData(test.SP.Certificate), certificateData(issuer), certificateData(root)}

	request, err := test.SP.MakeAuthenticationRequest("https://idp.example.com/sso", HTTPPostBinding, HTTPPostBinding)
	require.NoError(t, err)
	assert.Equal(t, expected, signatureCertificates(request.Signature))

	signed, err := test.SP.SignedMetadata()
	require.NoError(t, err)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(signed))
	assert.Equal(t, expected, signatureCertificates(doc.Root().FindElement("./Signature")))

	_, err = verifier.Verify(signed)
	assert.NoError(t, err)
}

func TestIDPAcceptsSignedRequestWithIntermediates(t *testing.T) {
	test := signatureTestIDP(t)
	_, issuer := newECDSATestKey(t, elliptic.P256())
	test.SP.Intermediates = []*x509.Certificate{issuer}

	request, err := test.SP.MakeAuthenticationRequest(signatureTestSSOURL, HTTPPostBinding, HTTPPostBinding)
	require.NoError(t, err)

	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	assert.NoError(t, validatePost(t, test, body))
}

func spMetadataSigningTest(t *testing.T) (*IdentityProviderTest, *MetadataVerifier) {
	t.Helper()

	test, verifier := metadataSigningTest(t)
	test.SP.Key, test.SP.Certificate = negotiationKey()

	return test, verifier
}

func signatureCertificates(signature *etree.Element) []string {
	elements := signature.FindElements("./KeyInfo/X509Data/X509Certificate")

	certificates := make([]string, len(elements))
	for i, el := range elements {
		certificates[i] = el.Text()
	}

	return certificates
}
