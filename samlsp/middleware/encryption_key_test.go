// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/testcert"
	"authelia.com/provider/saml/samlsp"
)

func TestNewWithEncryptionKeys(t *testing.T) {
	test := NewMiddlewareTest(t)
	published, further := newEncryptionPair(t), newEncryptionPair(t)

	m, err := New(Options{
		URL:                   mustParseURL("https://sp.example.com/"),
		Key:                   test.Key,
		Certificate:           test.Certificate,
		EncryptionCertificate: published.Certificate,
		EncryptionKey:         published.Key,
		DecryptionKeys:        []saml.DecryptionKey{further},
	})
	require.NoError(t, err)
	assert.Equal(t, []saml.DecryptionKey{further}, m.ServiceProvider.Config.(*samlsp.Config).DecryptionKeys)

	w := httptest.NewRecorder()
	m.ServeMetadata(w, httptest.NewRequest(http.MethodGet, "/saml/metadata", nil))
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), base64.StdEncoding.EncodeToString(published.Certificate.Raw))
	assert.NotContains(t, w.Body.String(), base64.StdEncoding.EncodeToString(further.Certificate.Raw))
}

func TestInvalidEncryptionKeysAreAnError(t *testing.T) {
	test := NewMiddlewareTest(t)
	pair := newEncryptionPair(t)

	_, err := New(Options{Key: test.Key, Certificate: test.Certificate, EncryptionCertificate: pair.Certificate})
	require.ErrorContains(t, err, "must be set together")

	test.Middleware.ServiceProvider.Config.(*samlsp.Config).EncryptionCertificate = pair.Certificate
	w := httptest.NewRecorder()
	test.Middleware.ServeMetadata(w, httptest.NewRequest(http.MethodGet, "/saml2/metadata", nil))
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.NotContains(t, w.Body.String(), "EntityDescriptor")
	assert.NotContains(t, w.Body.String(), "EncryptionKey")
}

func newEncryptionPair(t *testing.T) saml.DecryptionKey {
	t.Helper()

	key := testcert.RSA(t)

	return saml.DecryptionKey{Certificate: testcert.New(t, key, testcert.CommonName("encryption")), Key: key}
}
