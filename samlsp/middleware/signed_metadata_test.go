// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"crypto"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
)

func TestServeMetadataIsSigned(t *testing.T) {
	testCases := []struct {
		name string
		have bool
	}{{name: "SignedRequests", have: false}, {name: "UnsignedRequests", have: true}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pair := newEncryptionPair(t)

			m, err := New(Options{
				URL:         mustParseURL("https://sp.example.com/"),
				Key:         pair.Key.(crypto.Signer),
				Certificate: pair.Certificate,

				SendUnsignedAuthnRequests: tc.have,
			})
			require.NoError(t, err)

			w := httptest.NewRecorder()
			m.ServeMetadata(w, httptest.NewRequest(http.MethodGet, "/saml/metadata", nil))
			require.Equal(t, http.StatusOK, w.Code)
			assert.Equal(t, "application/samlmetadata+xml", w.Header().Get("Content-Type"))

			_, err = (&saml.MetadataVerifier{Certificates: []*x509.Certificate{pair.Certificate}}).Verify(w.Body.Bytes())
			assert.NoError(t, err)
		})
	}
}

func TestServeMetadataFailsWithoutAKeyToSignWith(t *testing.T) {
	test := NewMiddlewareTest(t)
	test.Middleware.ServiceProvider.Config.(*samlsp.Config).Key = nil

	w := httptest.NewRecorder()
	test.Middleware.ServeMetadata(w, httptest.NewRequest(http.MethodGet, "/saml2/metadata", nil))
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.NotContains(t, w.Body.String(), "EntityDescriptor")
	assert.NotContains(t, w.Body.String(), "samlsp.Config.Key")
}
