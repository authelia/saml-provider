package saml

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

	for _, descriptors := range [][]KeyDescriptor{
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

	sp := ServiceProvider{Clock: testClock{}, IDPMetadata: metadata}
	assert.NoError(t, sp.validateSignature(signedByOld))
	assert.NoError(t, sp.validateSignature(signedByNew))
	assert.True(t, sp.validateSignature(signedByOther) != nil, "a certificate the metadata doesn't publish must not verify")
}

func newRolloverTestRSAKey(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	return key, newRolloverTestCertificate(t, key)
}

func newRolloverTestCertificate(t *testing.T, key crypto.Signer) *x509.Certificate {
	t.Helper()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "idp"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return cert
}

func signingCertificates(t *testing.T, descriptors []KeyDescriptor) []string {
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
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &Session{ID: "f00d", NameID: "alice"}))
	require.NoError(t, req.MakeResponse())

	doc := etree.NewDocument()
	doc.SetRoot(req.ResponseEl)
	serialized, err := doc.WriteToBytes()
	require.NoError(t, err)

	parsed := etree.NewDocument()
	require.NoError(t, parsed.ReadFromBytes(serialized))

	return parsed.Root()
}

func publishOnlyKeys(certificates ...*x509.Certificate) []SigningKey {
	keys := make([]SigningKey, 0, len(certificates))

	for _, certificate := range certificates {
		keys = append(keys, SigningKey{Certificate: certificate, PublishOnly: true})
	}

	return keys
}
