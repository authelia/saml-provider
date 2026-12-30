// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"crypto/x509"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml/internal/testcert"
)

// SAML2Int SDP-SP37.
func TestServiceProviderPublishesAdditionalSigningCertificates(t *testing.T) {
	key, cert := negotiationKey()
	next, previous := testcert.New(t, testcert.RSA(t), testcert.SerialNumber(2)), testcert.New(t, testcert.RSA(t), testcert.SerialNumber(3))

	testCases := []struct {
		name     string
		have     Config
		expected []*x509.Certificate
	}{
		{name: "None", have: Config{Key: key, Certificate: cert}, expected: []*x509.Certificate{cert}},
		{name: "AfterTheOneThatSigns", have: Config{Key: key, Certificate: cert, AdditionalSigningCertificates: []*x509.Certificate{next, previous}}, expected: []*x509.Certificate{cert, next, previous}},
		{name: "EachOnce", have: Config{Key: key, Certificate: cert, AdditionalSigningCertificates: []*x509.Certificate{next, cert, next}}, expected: []*x509.Certificate{cert, next}},
		{name: "NilIsSkipped", have: Config{Key: key, Certificate: cert, AdditionalSigningCertificates: []*x509.Certificate{nil, next}}, expected: []*x509.Certificate{cert, next}},
		{name: "WithoutAKey", have: Config{AdditionalSigningCertificates: []*x509.Certificate{next}}, expected: []*x509.Certificate{next}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tc.have.Clock = testClock{}
			tc.have.MetadataURL = mustParseURL("https://sp.example.com/metadata")

			var actual, encryption []string

			for _, descriptor := range (&Provider{Store: &Store{}, Config: &tc.have}).Metadata(t.Context()).SPSSODescriptors[0].KeyDescriptors {
				if descriptor.Use != "signing" {
					encryption = append(encryption, descriptor.KeyInfo.X509Data.X509Certificates[0].Data)
					continue
				}

				assert.Empty(t, encryption)
				assert.Len(t, descriptor.KeyInfo.X509Data.X509Certificates, 1)
				actual = append(actual, descriptor.KeyInfo.X509Data.X509Certificates[0].Data)
			}

			expected := make([]string, len(tc.expected))
			for i, certificate := range tc.expected {
				expected[i] = base64.StdEncoding.EncodeToString(certificate.Raw)
			}

			assert.Equal(t, expected, actual)

			if tc.have.Certificate != nil {
				assert.Equal(t, []string{base64.StdEncoding.EncodeToString(cert.Raw)}, encryption)
			}
		})
	}
}
