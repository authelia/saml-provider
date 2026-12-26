// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/testcert"
)

func TestServiceProviderIgnoringCertificateValidityStillRefusesExpiredMetadata(t *testing.T) {
	test := newExpiringIDPTest(t)
	spConfig(&test.sp).IgnoreSigningCertificateValidityPeriod = true

	test.metadata.ValidUntil = saml.RelaxedTime{Time: test.now.Add(time.Hour)}
	require.NoError(t, test.validate())

	test.metadata.ValidUntil = saml.RelaxedTime{Time: test.now.Add(-time.Hour)}
	assert.ErrorIs(t, test.validate(), saml.ErrIDPMetadataExpired)
}

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	return key
}

func certificateOfKey(t *testing.T, key crypto.Signer, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()

	return testcert.New(t, key, testcert.SerialNumber(2), testcert.CommonName("renewed"), testcert.Validity(notBefore, notAfter))
}

func signingKeyDescriptors(certs ...*x509.Certificate) []saml.KeyDescriptor {
	descriptors := make([]saml.KeyDescriptor, 0, len(certs))

	for _, cert := range certs {
		descriptors = append(descriptors, saml.KeyDescriptor{
			Use: "signing",
			KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{
				{Data: base64.StdEncoding.EncodeToString(cert.Raw)},
			}}},
		})
	}

	return descriptors
}

func useIdentityProviderKeys(sp *Provider, certs ...*x509.Certificate) {
	spStore(sp).IDPMetadata.IDPSSODescriptors[0].KeyDescriptors = signingKeyDescriptors(certs...)
}
