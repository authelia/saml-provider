package samlsp

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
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
	assert.Equal(t, []saml.DecryptionKey{further}, m.ServiceProvider.DecryptionKeys)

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

	test.Middleware.ServiceProvider.EncryptionCertificate = pair.Certificate
	w := httptest.NewRecorder()
	test.Middleware.ServeMetadata(w, httptest.NewRequest(http.MethodGet, "/saml2/metadata", nil))
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.NotContains(t, w.Body.String(), "EntityDescriptor")
	assert.NotContains(t, w.Body.String(), "EncryptionKey")
}

func newEncryptionPair(t *testing.T) saml.DecryptionKey {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "encryption"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return saml.DecryptionKey{Certificate: cert, Key: key}
}
