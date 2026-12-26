// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/testcert"
	"authelia.com/provider/saml/samlsp"
)

func TestIDPMetadataPublishesRolloverCertificates(t *testing.T) {
	_, current := newRolloverTestRSAKey(t)
	_, next := newRolloverTestRSAKey(t)
	_, ecdsaNext := newECDSATestKey(t, elliptic.P256())

	test := NewIdentityProviderTest(t, applyKey)
	test.Config().SigningKeys[0].Certificate = current
	test.Config().SigningKeys = append(test.Config().SigningKeys, publishOnlyKeys(next, ecdsaNext)...)

	descriptors := test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors
	assert.Equal(t, "signing", descriptors[0].Use, "the signing certificate stays first")
	assert.Equal(t,
		[]string{encodeCertificate(current), encodeCertificate(next), encodeCertificate(ecdsaNext)},
		signingCertificates(t, descriptors))
}

func TestIDPMetadataPublishesRolloverCertificatesForQueryAuthorities(t *testing.T) {
	_, next := newRolloverTestRSAKey(t)

	f := newQueryFixture(t)
	f.test.Config().SigningKeys = append(f.test.Config().SigningKeys, publishOnlyKeys(next)...)

	metadata := f.test.IDP.Metadata(context.Background())
	expected := []string{encodeCertificate(f.test.Config().SigningKeys[0].Certificate), encodeCertificate(next)}

	require.Len(t, metadata.AttributeAuthorityDescriptors, 1)
	require.Len(t, metadata.AuthnAuthorityDescriptors, 1)

	for _, descriptors := range [][]saml.KeyDescriptor{
		metadata.AttributeAuthorityDescriptors[0].KeyDescriptors,
		metadata.AuthnAuthorityDescriptors[0].KeyDescriptors,
	} {
		assert.Equal(t, []string{"signing", "signing", "encryption"}, keyDescriptorUses(descriptors))
		assert.Equal(t, expected, signingCertificates(t, descriptors))
	}
}

func TestIDPMetadataRolloverCertificatesAreNotAdvertisedForEncryption(t *testing.T) {
	_, current := newRolloverTestRSAKey(t)
	_, next := newRolloverTestRSAKey(t)

	test := NewIdentityProviderTest(t, applyKey)
	test.Config().SigningKeys[0].Certificate = current
	test.Config().SigningKeys = append(test.Config().SigningKeys, publishOnlyKeys(next)...)

	for _, descriptor := range test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors {
		if descriptor.Use == "signing" {
			continue
		}

		for _, cert := range descriptor.KeyInfo.X509Data.X509Certificates {
			assert.True(t, cert.Data != encodeCertificate(next), "a rollover certificate is only published for signing")
		}
	}
}

func TestIDPMetadataRolloverCertificatesAreDeduplicated(t *testing.T) {
	_, current := newRolloverTestRSAKey(t)
	_, next := newRolloverTestRSAKey(t)

	test := NewIdentityProviderTest(t, applyKey)
	test.Config().SigningKeys[0].Certificate = current
	test.Config().SigningKeys = append(test.Config().SigningKeys, publishOnlyKeys(nil, current, next, next)...)

	assert.Equal(t,
		[]string{encodeCertificate(current), encodeCertificate(next)},
		signingCertificates(t, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors))
}

func TestIDPMetadataWithoutRolloverCertificatesPublishesOneSigningKey(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	assert.Equal(t,
		[]string{encodeCertificate(test.Certificate)},
		signingCertificates(t, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors))
}

func TestSPVerifiesResponseSignedWithAnyPublishedCertificate(t *testing.T) {
	oldKey, oldCert := newRolloverTestRSAKey(t)
	newKey, newCert := newECDSATestKey(t, elliptic.P256())
	otherKey, otherCert := newRolloverTestRSAKey(t)

	test := NewIdentityProviderTest(t)
	test.Config().SigningKeys[0].Signer = oldKey
	test.Config().SigningKeys[0].Certificate = oldCert
	test.Config().SigningKeys = append(test.Config().SigningKeys, publishOnlyKeys(newCert)...)

	signedByOld := rolloverSignedResponse(t, oldKey, oldCert)
	signedByNew := rolloverSignedResponse(t, newKey, newCert)
	signedByOther := rolloverSignedResponse(t, otherKey, otherCert)

	setTestClock(t, time.Now)

	metadata := test.IDP.Metadata(context.Background())

	sp := samlsp.Provider{Store: &samlsp.Store{IDPMetadata: metadata}, Config: &samlsp.Config{Clock: testClock{}}}
	assert.NoError(t, spValidateSignature(context.Background(), &sp, signedByOld))
	assert.NoError(t, spValidateSignature(context.Background(), &sp, signedByNew))
	assert.True(t, spValidateSignature(context.Background(), &sp, signedByOther) != nil, "a certificate the metadata doesn't publish must not verify")
}

func newRolloverTestRSAKey(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	return key, newRolloverTestCertificate(t, key)
}

func newRolloverTestCertificate(t *testing.T, key crypto.Signer) *x509.Certificate {
	t.Helper()

	return testcert.New(t, key, testcert.CommonName("idp"))
}

func signingCertificates(t *testing.T, descriptors []saml.KeyDescriptor) []string {
	t.Helper()

	var certs []string

	for _, descriptor := range descriptors {
		if descriptor.Use != "signing" {
			continue
		}

		assert.Len(t, descriptor.KeyInfo.X509Data.X509Certificates, 1, "each key must be in its own KeyDescriptor")

		for _, cert := range descriptor.KeyInfo.X509Data.X509Certificates {
			certs = append(certs, cert.Data)
		}
	}

	return certs
}

func encodeCertificate(cert *x509.Certificate) string {
	return base64.StdEncoding.EncodeToString(cert.Raw)
}

func rolloverSignedResponse(t *testing.T, key crypto.Signer, cert *x509.Certificate) *etree.Element {
	t.Helper()
	test := NewIdentityProviderTest(t)
	test.Config().SigningKeys[0].Signer = key
	test.Config().SigningKeys[0].Certificate = cert

	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: "alice"}))
	require.NoError(t, req.MakeResponse())

	doc := etree.NewDocument()
	doc.SetRoot(req.responseEl)
	serialized, err := doc.WriteToBytes()
	require.NoError(t, err)

	parsed := etree.NewDocument()
	require.NoError(t, parsed.ReadFromBytes(serialized))

	return parsed.Root()
}

func publishOnlyKeys(certificates ...*x509.Certificate) []saml.SigningKey {
	keys := make([]saml.SigningKey, 0, len(certificates))

	for _, certificate := range certificates {
		keys = append(keys, saml.SigningKey{Certificate: certificate, PublishOnly: true})
	}

	return keys
}
