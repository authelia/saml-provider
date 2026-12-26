// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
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

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

func TestSPSignedMetadataIsVerified(t *testing.T) {
	test, verifier := spMetadataSigningTest(t)

	signed, err := test.SP.SignedMetadata(context.Background())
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

	var metadata saml.EntityDescriptor
	require.NoError(t, xml.Unmarshal(verified, &metadata))

	expected := test.SP.Metadata(context.Background())

	assert.Equal(t, id, metadata.ID)
	assert.Equal(t, expected.EntityID, metadata.EntityID)
	assert.Equal(t, expected.ValidUntil, metadata.ValidUntil)
	assert.Equal(t, expected.SPSSODescriptors[0].AssertionConsumerServices, metadata.SPSSODescriptors[0].AssertionConsumerServices)
	assert.Equal(t, keyDescriptorUses(expected.SPSSODescriptors[0].KeyDescriptors), keyDescriptorUses(metadata.SPSSODescriptors[0].KeyDescriptors))

	_, err = verifier.Verify([]byte(strings.ReplaceAll(string(signed), spConfig(&test.SP).AcsURL.String(), "https://evil.example.com/acs")))
	assert.ErrorContains(t, err, "cannot verify the signature of the metadata")
}

func TestSPSignedMetadataIDIsFreshForEachCall(t *testing.T) {
	test, _ := spMetadataSigningTest(t)

	ids := map[string]bool{}

	for range 2 {
		signed, err := test.SP.SignedMetadata(context.Background())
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
		sp       Provider
		expected string
	}{
		{"RSADefault", Provider{Store: &Store{}, Config: &Config{Key: rsaKey, Certificate: rsaCert}}, dsig.RSASHA256SignatureMethod},
		{"P256Default", Provider{Store: &Store{}, Config: &Config{Key: p256Key, Certificate: p256Cert}}, dsig.ECDSASHA256SignatureMethod},
		{"P384Default", Provider{Store: &Store{}, Config: &Config{Key: p384Key, Certificate: p384Cert}}, dsig.ECDSASHA384SignatureMethod},
		{"RSADefaultUnsignedRequests", Provider{Store: &Store{}, Config: &Config{Key: rsaKey, Certificate: rsaCert, SendUnsignedAuthnRequests: true}}, dsig.RSASHA256SignatureMethod},
		{"Configured", Provider{Store: &Store{}, Config: &Config{Key: rsaKey, Certificate: rsaCert, SignatureMethod: dsig.RSASHA512SignatureMethod}}, dsig.RSASHA512SignatureMethod},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			signed, err := tc.sp.SignedMetadata(context.Background())
			require.NoError(t, err)

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromBytes(signed))
			assert.Equal(t, tc.expected, doc.Root().FindElement("./Signature/SignedInfo/SignatureMethod").SelectAttrValue("Algorithm", ""))

			signsRequests := doc.Root().FindElement("./SPSSODescriptor").SelectAttrValue("AuthnRequestsSigned", "")
			assert.Equal(t, !spConfig(&tc.sp).SendUnsignedAuthnRequests, signsRequests == "true")
		})
	}
}

func TestSPSignedMetadataRefusesInvalidConfiguration(t *testing.T) {
	key, cert := negotiationKey()
	pair := encryptionTestPair(t, 0, "encryption")

	testCases := []struct {
		name     string
		have     Provider
		expected string
	}{
		{"NoKey", Provider{Store: &Store{}, Config: &Config{Certificate: cert}}, "samlsp.Config.Key is not set"},
		{"TypedNilKey", Provider{Store: &Store{}, Config: &Config{Key: (*rsa.PrivateKey)(nil), Certificate: cert}}, "samlsp.Config.Key is not set"},
		{"NoCertificate", Provider{Store: &Store{}, Config: &Config{Key: key}}, "samlsp.Config.Certificate is not set"},
		{"NilIntermediate", Provider{Store: &Store{}, Config: &Config{Key: key, Certificate: cert, Intermediates: []*x509.Certificate{nil}}}, "samlsp.Config.Intermediates[0] is nil"},
		{"EncryptionCertificateWithoutAKey", Provider{Store: &Store{}, Config: &Config{Key: key, Certificate: cert, EncryptionCertificate: pair.Certificate}}, "must be set together"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				signed, err := tc.have.SignedMetadata(context.Background())
				assert.ErrorContains(t, err, tc.expected)
				assert.Nil(t, signed)
			})
		})
	}
}

func TestXMLSec1VerifiesSPSignedMetadata(t *testing.T) {
	test, _ := spMetadataSigningTest(t)

	signed, err := test.SP.SignedMetadata(context.Background())
	require.NoError(t, err)

	xmlsec1, path, _, certPath := xmlsec1Metadata(t, signed)

	out, err := exec.Command(xmlsec1, "--verify", "--id-attr:ID", "urn:oasis:names:tc:SAML:2.0:metadata:EntityDescriptor",
		"--trusted-pem", certPath, path).CombinedOutput()
	require.NoError(t, err, "xmlsec1: %s", out)
}

func TestSPMetadataPublishesOneCertificateForEachKey(t *testing.T) {
	test, _ := spMetadataSigningTest(t)
	spConfig(&test.SP).SignatureMethod = dsig.RSASHA256SignatureMethod
	spConfig(&test.SP).SendUnsignedAuthnRequests = false
	_, issuer := newECDSATestKey(t, elliptic.P256())
	spConfig(&test.SP).Intermediates = []*x509.Certificate{issuer}

	descriptors := test.SP.Metadata(context.Background()).SPSSODescriptors[0].KeyDescriptors
	require.Equal(t, []string{"signing", "encryption"}, keyDescriptorUses(descriptors))

	for _, descriptor := range descriptors {
		require.Len(t, descriptor.KeyInfo.X509Data.X509Certificates, 1)

		der, err := base64.StdEncoding.DecodeString(descriptor.KeyInfo.X509Data.X509Certificates[0].Data)
		require.NoError(t, err)

		published, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		assert.True(t, published.Equal(spConfig(&test.SP).Certificate))
	}
}

func TestSPSignaturesCarryTheIntermediates(t *testing.T) {
	test, verifier := spMetadataSigningTest(t)
	spConfig(&test.SP).SignatureMethod = dsig.RSASHA256SignatureMethod
	spConfig(&test.SP).SendUnsignedAuthnRequests = false
	_, issuer := newECDSATestKey(t, elliptic.P256())
	_, root := newECDSATestKey(t, elliptic.P384())
	spConfig(&test.SP).Intermediates = []*x509.Certificate{issuer, root}

	expected := []string{certificateData(spConfig(&test.SP).Certificate), certificateData(issuer), certificateData(root)}

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/sso", saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)
	assert.Equal(t, expected, signatureCertificates(request.Signature))

	signed, err := test.SP.SignedMetadata(context.Background())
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
	spConfig(&test.SP).Intermediates = []*x509.Certificate{issuer}

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	assert.NoError(t, validatePost(t, test, body))
}

func spMetadataSigningTest(t *testing.T) (*IdentityProviderTest, *saml.MetadataVerifier) {
	t.Helper()

	test, verifier := metadataSigningTest(t)
	spConfig(&test.SP).Key, spConfig(&test.SP).Certificate = negotiationKey()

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
