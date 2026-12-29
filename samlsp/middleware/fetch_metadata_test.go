// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"bytes"
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/testcert"
	"authelia.com/provider/saml/samlidp"
	"authelia.com/provider/saml/samlsp"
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

	testCases := []struct {
		name string
		have string
	}{
		{name: "Entity", have: testIDPEntity(idp1, past)},
		{name: "Group", have: testMetadataGroup(past, testIDPEntity(idp1, ""))},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseMetadata([]byte(tc.have), MetadataOptions{})
			assert.ErrorContains(t, err, "expired")
		})
	}
}

func TestFetchMetadataAuthenticatesTheSource(t *testing.T) {
	key := testcert.RSA(t)
	cert := testcert.New(t, key, testcert.CommonName("idp"))

	idp := samlidp.New(&samlidp.Store{}, &samlidp.Config{
		SigningKeys: []saml.SigningKey{{Signer: key, Certificate: cert}},
		EntityID:    "https://idp.example.org",
		SSOURL:      mustParseURL("https://idp.example.org/sso"),
	})

	signed, err := idp.SignedMetadata(t.Context())
	require.NoError(t, err)

	unsigned := testIDPEntity("https://idp.example.org", "")
	options := MetadataOptions{EntityID: "https://idp.example.org", Verifier: &saml.MetadataVerifier{Certificates: []*x509.Certificate{cert}}}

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

	testCases := []struct {
		name        string
		haveURL     string
		haveClient  *http.Client
		haveOptions MetadataOptions
		expected    string
	}{
		{name: "SignedOverHTTP", haveURL: plainSigned.URL, haveClient: plainSigned.Client(), haveOptions: options},
		{name: "UnsignedOverHTTPS", haveURL: tlsUnsigned.URL, haveClient: tlsUnsigned.Client()},
		{name: "NotVerifiedOverHTTP", haveURL: plainSigned.URL, expected: "https"},
		{name: "UnsignedOverHTTPToBeSigned", haveURL: plainUnsigned.URL, haveClient: plainUnsigned.Client(), haveOptions: options, expected: "not signed"},
		{name: "UnsignedOverHTTPSToBeSigned", haveURL: tlsUnsigned.URL, haveClient: tlsUnsigned.Client(), haveOptions: options, expected: "not signed"},
		{name: "UnsignedRedirectedToHTTP", haveURL: downgrade.URL, haveClient: downgrade.Client(), expected: "not https"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			metadata, err := FetchMetadata(context.Background(), tc.haveClient, mustParseURL(tc.haveURL), tc.haveOptions)
			if tc.expected != "" {
				assert.ErrorContains(t, err, tc.expected)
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

	current, err := middleware.ServiceProvider.CurrentIDPMetadata(context.Background())
	require.NoError(t, err)
	assert.Same(t, metadata, current)
	assert.True(t, middleware.ServiceProvider.Config.(*samlsp.Config).AllowExpiredIDPMetadata)
}

func TestMiddlewareSaysThatTheIDPMetadataHasExpired(t *testing.T) {
	test := NewMiddlewareTest(t)
	test.Middleware.ServiceProvider.Store.(*samlsp.Store).IDPMetadata.ValidUntil = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}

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
