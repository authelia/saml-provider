// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/testcert"
)

// SAML2Int SDP-SP37.
func TestIDPAcceptsTheNextKeyOfAServiceProviderItHasThePublishedCertificateOf(t *testing.T) {
	testCases := []struct {
		name      string
		published bool
		expected  string
	}{
		{name: "Published", published: true},
		{name: "NotPublished", expected: "signature"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := signatureTestIDP(t)
			config := spConfig(&test.SP)

			key := testcert.RSA(t)
			next := testcert.New(t, key, testcert.Validity(testNow().AddDate(-1, 0, 0), testNow().AddDate(1, 0, 0)))

			if tc.published {
				config.AdditionalSigningCertificates = []*x509.Certificate{next}
			}

			metadata := test.SP.Metadata(t.Context())
			test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
				GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) { return metadata, nil },
			}

			validate := func() error {
				form := simpleSignedForm(t, &test.SP, "SAMLRequest", simpleSignAuthnRequest(t, test, nil), "")

				req, err := NewAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, form))
				require.NoError(t, err)

				return req.Validate()
			}

			require.NoError(t, validate())

			config.Key, config.Certificate, config.AdditionalSigningCertificates = key, next, []*x509.Certificate{config.Certificate}

			err := validate()
			if tc.expected != "" {
				assert.ErrorContains(t, err, tc.expected)

				return
			}

			assert.NoError(t, err)
		})
	}
}
