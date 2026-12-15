package samlsp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestFetchMetadata(t *testing.T) {
	test := NewMiddlewareTest(t)

	testServer := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/metadata", r.URL.String())

		_, err := w.Write(test.IDPMetadata)
		assert.NoError(t, err)
	}))
	testServer.StartTLS()

	u, _ := url.Parse(testServer.URL + "/metadata")
	md, err := FetchMetadata(context.Background(), testServer.Client(), *u, MetadataOptions{})
	assert.NoError(t, err)
	assert.Equal(t, "https://idp.testshib.org/idp/shibboleth", md.EntityID)
}

func TestFetchMetadataRejectsInvalid(t *testing.T) {
	test := NewMiddlewareTest(t)
	test.IDPMetadata = bytes.ReplaceAll(test.IDPMetadata,
		[]byte("<EntityDescriptor "), []byte("<EntityDescriptor ::foo=\"bar\">]]"))

	testServer := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/metadata", r.URL.String())

		_, err := w.Write(test.IDPMetadata)
		assert.NoError(t, err)
	}))
	testServer.StartTLS()

	u, _ := url.Parse(testServer.URL + "/metadata")
	md, err := FetchMetadata(context.Background(), testServer.Client(), *u, MetadataOptions{})
	assert.NotNil(t, err)
	assert.Nil(t, md)
}

func TestParseMetadataOfSeveralIdentityProviders(t *testing.T) {
	data := []byte(testMetadataGroup("", testIDPEntity(idp1, ""), testMetadataGroup("", testIDPEntity(idp2, ""))))

	_, err := ParseMetadata(data, MetadataOptions{})
	assert.ErrorContains(t, err, "entity ID")

	for _, entityID := range []string{idp1, idp2} {
		metadata, err := ParseMetadata(data, MetadataOptions{EntityID: entityID})
		require.NoError(t, err)
		assert.Equal(t, entityID, metadata.EntityID)
	}
}

func TestParseMetadataRefusesExpired(t *testing.T) {
	past := ` validUntil="2001-01-01T00:00:00Z"`

	for name, data := range map[string]string{
		"entity": testIDPEntity(idp1, past),
		"group":  testMetadataGroup(past, testIDPEntity(idp1, "")),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseMetadata([]byte(data), MetadataOptions{})
			assert.ErrorContains(t, err, "expired")
		})
	}
}

func TestFetchMetadataAuthenticatesTheSource(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "idp"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	idp := saml.NewIdentityProvider(&saml.IdentityProviderStore{}, &saml.IdentityProviderConfig{
		SigningKeys: []saml.SigningKey{{Signer: key, Certificate: cert}},
		EntityID:    "https://idp.example.org",
		SSOURL:      mustParseURL("https://idp.example.org/sso"),
	})

	signed, err := idp.SignedMetadata(t.Context())
	require.NoError(t, err)

	unsigned := testIDPEntity("https://idp.example.org", "")
	options := MetadataOptions{Verifier: &saml.MetadataVerifier{Certificates: []*x509.Certificate{cert}}}

	handler := func(body string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) })
	}

	plainSigned := httptest.NewTestServer(t, handler(string(signed)))
	plainSigned.Start()

	plainUnsigned := httptest.NewTestServer(t, handler(unsigned))
	plainUnsigned.Start()

	tlsUnsigned := httptest.NewTestServer(t, handler(unsigned))
	tlsUnsigned.StartTLS()

	downgrade := httptest.NewTestServer(t, http.RedirectHandler(plainUnsigned.URL, http.StatusFound))
	downgrade.StartTLS()

	for name, tc := range map[string]struct {
		url     string
		client  *http.Client
		options MetadataOptions
		err     string
	}{
		"signed over http":                  {url: plainSigned.URL, options: options},
		"unsigned over https":               {url: tlsUnsigned.URL, client: tlsUnsigned.Client()},
		"not verified over http":            {url: plainSigned.URL, err: "https"},
		"unsigned over http, to be signed":  {url: plainUnsigned.URL, options: options, err: "not signed"},
		"unsigned over https, to be signed": {url: tlsUnsigned.URL, client: tlsUnsigned.Client(), options: options, err: "not signed"},
		"unsigned, redirected to http":      {url: downgrade.URL, client: downgrade.Client(), err: "not https"},
	} {
		t.Run(name, func(t *testing.T) {
			metadata, err := FetchMetadata(context.Background(), tc.client, mustParseURL(tc.url), tc.options)
			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)
				assert.Nil(t, metadata)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, "https://idp.example.org", metadata.EntityID)
		})
	}
}

func TestNewPassesOnTheIDPMetadataSettings(t *testing.T) {
	test := NewMiddlewareTest(t)
	metadata := &saml.EntityDescriptor{EntityID: "https://idp.example.org"}

	middleware, err := New(Options{
		URL:                     mustParseURL("https://sp.example.org/"),
		Key:                     test.Key,
		Certificate:             test.Certificate,
		IDPMetadataProvider:     staticIDPMetadata{metadata},
		Clock:                   testClock{},
		AllowExpiredIDPMetadata: true,
	})
	require.NoError(t, err)

	current, err := middleware.ServiceProvider.CurrentIDPMetadata()
	require.NoError(t, err)
	assert.Same(t, metadata, current)
	assert.True(t, middleware.ServiceProvider.AllowExpiredIDPMetadata)
}

func TestMiddlewareSaysThatTheIDPMetadataHasExpired(t *testing.T) {
	test := NewMiddlewareTest(t)
	test.Middleware.ServiceProvider.IDPMetadata.ValidUntil = testNow().Add(-time.Hour)

	resp := httptest.NewRecorder()
	output := captureLog(t, func() {
		test.Middleware.HandleStartAuthFlow(resp, httptest.NewRequest(http.MethodGet, "/frob", nil))
	})

	assert.Equal(t, http.StatusInternalServerError, resp.Code)
	assert.Contains(t, output, "expired")
	assert.Empty(t, resp.Header().Get("Location"))
}

func testIDPEntity(entityID, attrs string) string {
	return `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + entityID + `"` + attrs + `>` +
		`<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<SingleSignOnService Binding="` + saml.HTTPRedirectBinding + `" Location="` + entityID + `/sso"/></IDPSSODescriptor></EntityDescriptor>`
}

func testMetadataGroup(attrs string, children ...string) string {
	return `<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"` + attrs + `>` + strings.Join(children, "") + `</EntitiesDescriptor>`
}

type staticIDPMetadata struct{ metadata *saml.EntityDescriptor }

func (s staticIDPMetadata) IdentityProviderMetadata() (*saml.EntityDescriptor, error) {
	return s.metadata, nil
}
