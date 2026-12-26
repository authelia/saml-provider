// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestOptionsPaths(t *testing.T) {
	key := NewMiddlewareTest(t)

	for name, tc := range map[string]struct {
		metadata, acs, slo string
		expected           [3]string
	}{
		"defaults": {expected: [3]string{"/app/saml/metadata", "/app/saml/acs", "/app/saml/slo"}},
		"relative": {metadata: "sso/md", acs: "sso/consume", slo: "sso/logout", expected: [3]string{"/app/sso/md", "/app/sso/consume", "/app/sso/logout"}},
		"absolute": {metadata: "/md", acs: "/consume", slo: "/logout", expected: [3]string{"/md", "/consume", "/logout"}},
		"one":      {acs: "/consume", expected: [3]string{"/app/saml/metadata", "/consume", "/app/saml/slo"}},
	} {
		t.Run(name, func(t *testing.T) {
			m, err := New(Options{
				URL: mustParseURL("https://sp.example.com/app/"), Key: key.Key, Certificate: key.Certificate, Clock: testClock{},
				MetadataPath: tc.metadata, AcsPath: tc.acs, SloPath: tc.slo,
			})
			require.NoError(t, err)

			const host = "https://sp.example.com"

			metadata := m.ServiceProvider.Metadata(context.Background())
			descriptor := metadata.SPSSODescriptors[0]
			assert.Equal(t, host+tc.expected[0], metadata.EntityID)
			assert.Equal(t, host+tc.expected[1], descriptor.AssertionConsumerServices[0].Location)
			assert.Equal(t, host+tc.expected[2], descriptor.SingleLogoutServices[0].Location)

			w := httptest.NewRecorder()
			m.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.expected[0], nil))
			assert.Equal(t, http.StatusOK, w.Code)

			for _, path := range tc.expected[1:] {
				w = httptest.NewRecorder()
				m.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, nil))
				assert.Equal(t, http.StatusForbidden, w.Code, path)
			}

			tracker, ok := m.LogoutRequestTracker.(CookieRequestTracker)
			require.True(t, ok)
			assert.Equal(t, tc.expected[2], tracker.path(t.Context()))
		})
	}
}

func TestNewRefusesPathsThatAreTheSame(t *testing.T) {
	for name, opts := range map[string]Options{
		"metadata and acs":      {MetadataPath: "/saml", AcsPath: "/saml"},
		"acs and slo":           {AcsPath: "/saml", SloPath: "/saml"},
		"metadata and slo":      {MetadataPath: "/saml", SloPath: "/saml"},
		"another's default":     {MetadataPath: "saml/acs"},
		"relative and absolute": {AcsPath: "x", SloPath: "/x"},
	} {
		t.Run(name, func(t *testing.T) {
			opts.URL = mustParseURL("https://sp.example.com/")

			_, err := New(opts)
			assert.ErrorContains(t, err, "must differ")
		})
	}
}

func TestTrackedRequestCookiesHaveThePathThatABrowserRequests(t *testing.T) {
	test := NewMiddlewareTest(t)
	key, certificate := newLogoutTestKey(t)

	m, err := New(Options{
		URL: mustParseURL("https://sp.example.com/"), Key: key, Certificate: certificate, Clock: testClock{},
		IDPMetadata: test.Middleware.ServiceProvider.Store.(*saml.ServiceProviderStore).IDPMetadata, AcsPath: "/single sign-on/é", SloPath: "/log out",
	})
	require.NoError(t, err)

	for expected, tracker := range map[string]RequestTracker{
		"/single%20sign-on/%C3%A9": m.RequestTracker,
		"/log%20out":               m.LogoutRequestTracker,
	} {
		w := httptest.NewRecorder()
		index, err := tracker.TrackRequest(w, httptest.NewRequest(http.MethodGet, "/frob", nil), "id-1")
		require.NoError(t, err)
		require.Len(t, w.Result().Cookies(), 1)

		cookie := w.Result().Cookies()[0]
		assert.Equal(t, expected, cookie.Path)

		r := httptest.NewRequest(http.MethodPost, expected, nil)
		r.AddCookie(cookie)

		w = httptest.NewRecorder()
		require.NoError(t, tracker.StopTrackingRequest(w, r, index))
		require.Len(t, w.Result().Cookies(), 1)
		assert.Equal(t, expected, w.Result().Cookies()[0].Path)
	}
}

func TestNewRefusesAPathThatACookieCannotHave(t *testing.T) {
	for name, opts := range map[string]Options{
		"acs": {URL: mustParseURL("https://sp.example.com/"), AcsPath: "/sso;v=1/acs"},
		"slo": {URL: mustParseURL("https://sp.example.com/"), SloPath: "/sso;v=1/slo"},
		"url": {URL: mustParseURL("https://sp.example.com/app;v=1/")},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := New(opts)
			assert.ErrorContains(t, err, "semicolon")
		})
	}

	_, err := New(Options{URL: mustParseURL("https://sp.example.com/"), MetadataPath: "/sso;v=1/metadata"})
	assert.NoError(t, err)
}

func TestSessionKeySignsTheCookiesAndNothingElse(t *testing.T) {
	samlKey, samlCertificate := newLogoutTestKey(t)

	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	for name, key := range map[string]crypto.Signer{"RSA": rsaKey, "ECDSA": ecKey, "Ed25519": edKey} {
		t.Run(name, func(t *testing.T) {
			opts := Options{URL: mustParseURL("https://sp.example.com/"), Key: samlKey, Certificate: samlCertificate, Clock: testClock{}}
			withSAMLKey := opts
			opts.SessionKey = key

			claims, err := DefaultSessionCodec(opts).New(&saml.Assertion{})
			require.NoError(t, err)
			session, err := DefaultSessionCodec(opts).Encode(claims)
			require.NoError(t, err)
			assert.NoError(t, decodeSession(opts, session))
			assert.Error(t, decodeSession(withSAMLKey, session))

			tracked, err := DefaultTrackedRequestCodec(opts).Encode(TrackedRequest{Index: "index"})
			require.NoError(t, err)
			_, err = DefaultTrackedRequestCodec(opts).Decode(tracked)
			assert.NoError(t, err)
			_, err = DefaultTrackedRequestCodec(withSAMLKey).Decode(tracked)
			assert.Error(t, err)

			forged, err := DefaultSessionCodec(withSAMLKey).Encode(claims)
			require.NoError(t, err)
			assert.NoError(t, decodeSession(withSAMLKey, forged))
			assert.Error(t, decodeSession(opts, forged))

			m, err := New(opts)
			require.NoError(t, err)
			assert.Same(t, samlKey, m.ServiceProvider.Config.(*saml.ServiceProviderConfig).Key)
		})
	}
}

func TestScriptNonceIsOnTheScriptOfEachPage(t *testing.T) {
	nonce := func(r *http.Request) string { return "n0nce-of-" + r.URL.Path[1:] }

	t.Run("option", func(t *testing.T) {
		require.NotNil(t, DefaultServiceProvider(Options{ScriptNonce: nonce}).Config.(*saml.ServiceProviderConfig).ScriptNonce)
		assert.Nil(t, DefaultServiceProvider(Options{}).Config.(*saml.ServiceProviderConfig).ScriptNonce)
	})

	t.Run("login", func(t *testing.T) {
		test := NewMiddlewareTest(t)
		test.Middleware.Binding = saml.HTTPPostBinding
		test.Middleware.ServiceProvider.Config.(*saml.ServiceProviderConfig).ScriptNonce = nonce

		w := httptest.NewRecorder()
		test.Middleware.HandleStartAuthFlow(w, httptest.NewRequest(http.MethodGet, "/frob", nil))
		assert.Contains(t, w.Body.String(), `<script type="text/javascript" nonce="n0nce-of-frob">`)
		assert.Equal(t, requestFormPolicy, w.Header().Get("Content-Security-Policy"))
	})

	t.Run("logout", func(t *testing.T) {
		f := newLogoutFixture(t)
		f.setIDPLogoutServices(saml.HTTPPostBinding)
		f.Middleware.ServiceProvider.Config.(*saml.ServiceProviderConfig).ScriptNonce = func(*http.Request) string { return "n0nce" }

		w := f.startLogout(f.login(t, "alice", "one"))
		assert.Contains(t, w.Body.String(), `<script type="text/javascript" nonce="n0nce">`)
	})
}

func TestOptionsRequestAcsByIndex(t *testing.T) {
	test := NewMiddlewareTest(t)
	m, err := New(Options{
		URL: mustParseURL("https://sp.example.com/"), Key: test.Key, Certificate: test.Certificate, Clock: testClock{},
		IDPMetadata: test.Middleware.ServiceProvider.Store.(*saml.ServiceProviderStore).IDPMetadata, RequestAcsByIndex: true, UseArtifactResponse: true,
	})
	require.NoError(t, err)

	request, err := m.ServiceProvider.MakeAuthenticationRequest(context.Background(), "", saml.HTTPRedirectBinding, m.ResponseBinding)
	require.NoError(t, err)
	assert.Equal(t, "2", request.AssertionConsumerServiceIndex)
}

func decodeSession(opts Options, signed string) error {
	_, err := DefaultSessionCodec(opts).Decode(signed)

	return err
}
