package samlsp

import (
	"crypto"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestServeMetadataIsSigned(t *testing.T) {
	useSystemClock(t)

	for name, signRequest := range map[string]bool{"signed requests": true, "unsigned requests": false} {
		t.Run(name, func(t *testing.T) {
			pair := newEncryptionPair(t)

			m, err := New(Options{
				URL:         mustParseURL("https://sp.example.com/"),
				Key:         pair.Key.(crypto.Signer),
				Certificate: pair.Certificate,
				SignRequest: signRequest,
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
	test.Middleware.ServiceProvider.Key = nil

	w := httptest.NewRecorder()
	test.Middleware.ServeMetadata(w, httptest.NewRequest(http.MethodGet, "/saml2/metadata", nil))
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.NotContains(t, w.Body.String(), "EntityDescriptor")
	assert.NotContains(t, w.Body.String(), "ServiceProvider.Key")
}

func useSystemClock(t *testing.T) {
	t.Helper()

	timeNow, clock := saml.TimeNow, saml.Clock
	saml.TimeNow, saml.Clock = time.Now, nil

	t.Cleanup(func() { saml.TimeNow, saml.Clock = timeNow, clock })
}
