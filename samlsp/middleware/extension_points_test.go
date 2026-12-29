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
	"authelia.com/provider/saml/internal/testcert"
	"authelia.com/provider/saml/samlsp"
)

func TestOptionsPaths(t *testing.T) {
	key := NewMiddlewareTest(t)

	testCases := []struct {
		name               string
		metadata, acs, slo string
		expected           [3]string
	}{
		{name: "Defaults", expected: [3]string{"/app/saml/metadata", "/app/saml/acs", "/app/saml/slo"}},
		{name: "Relative", metadata: "sso/md", acs: "sso/consume", slo: "sso/logout", expected: [3]string{"/app/sso/md", "/app/sso/consume", "/app/sso/logout"}},
		{name: "Absolute", metadata: "/md", acs: "/consume", slo: "/logout", expected: [3]string{"/md", "/consume", "/logout"}},
		{name: "One", acs: "/consume", expected: [3]string{"/app/saml/metadata", "/consume", "/app/saml/slo"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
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
	sessionKey := testcert.ECDSA(t, elliptic.P256())

	testCases := []struct {
		name string
		have Options
	}{
		{name: "MetadataAndACS", have: Options{MetadataPath: "/saml", AcsPath: "/saml"}},
		{name: "ACSAndSLO", have: Options{AcsPath: "/saml", SloPath: "/saml"}},
		{name: "MetadataAndSLO", have: Options{MetadataPath: "/saml", SloPath: "/saml"}},
		{name: "AnothersDefault", have: Options{MetadataPath: "saml/acs"}},
		{name: "RelativeAndAbsolute", have: Options{AcsPath: "x", SloPath: "/x"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tc.have.URL, tc.have.SessionKey = mustParseURL("https://sp.example.com/"), sessionKey

			_, err := New(tc.have)
			assert.ErrorContains(t, err, "must differ")
		})
	}
}

func TestTrackedRequestCookiesHaveThePathThatABrowserRequests(t *testing.T) {
	test := NewMiddlewareTest(t)
	key, certificate := newLogoutTestKey(t)

	m, err := New(Options{
		URL: mustParseURL("https://sp.example.com/"), Key: key, Certificate: certificate, Clock: testClock{},
		IDPMetadata: test.Middleware.ServiceProvider.Store.(*samlsp.Store).IDPMetadata, AcsPath: "/single sign-on/é", SloPath: "/log out",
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
	pair := newEncryptionPair(t)

	testCases := []struct {
		name string
		have Options
	}{
		{name: "ACS", have: Options{URL: mustParseURL("https://sp.example.com/"), AcsPath: "/sso;v=1/acs"}},
		{name: "SLO", have: Options{URL: mustParseURL("https://sp.example.com/"), SloPath: "/sso;v=1/slo"}},
		{name: "URL", have: Options{URL: mustParseURL("https://sp.example.com/app;v=1/")}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tc.have.Key, tc.have.Certificate = pair.Key.(crypto.Signer), pair.Certificate

			_, err := New(tc.have)
			assert.ErrorContains(t, err, "semicolon")
		})
	}

	_, err := New(Options{URL: mustParseURL("https://sp.example.com/"), Key: pair.Key.(crypto.Signer), Certificate: pair.Certificate, MetadataPath: "/sso;v=1/metadata"})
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

	testCases := []struct {
		name string
		have crypto.Signer
	}{{name: "RSA", have: rsaKey}, {name: "ECDSA", have: ecKey}, {name: "Ed25519", have: edKey}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{URL: mustParseURL("https://sp.example.com/"), Key: samlKey, Certificate: samlCertificate, Clock: testClock{}}
			withSAMLKey := opts
			opts.SessionKey = tc.have

			claims, err := DefaultSessionCodec(opts, nil).New(t.Context(), &saml.Assertion{})
			require.NoError(t, err)
			session, err := DefaultSessionCodec(opts, nil).Encode(claims)
			require.NoError(t, err)
			assert.NoError(t, decodeSession(t, opts, session))
			assert.Error(t, decodeSession(t, withSAMLKey, session))

			tracked, err := DefaultTrackedRequestCodec(opts).Encode(TrackedRequest{Index: "index"})
			require.NoError(t, err)
			_, err = DefaultTrackedRequestCodec(opts).Decode(tracked)
			assert.NoError(t, err)
			_, err = DefaultTrackedRequestCodec(withSAMLKey).Decode(tracked)
			assert.Error(t, err)

			forged, err := DefaultSessionCodec(withSAMLKey, nil).Encode(claims)
			require.NoError(t, err)
			assert.NoError(t, decodeSession(t, withSAMLKey, forged))
			assert.Error(t, decodeSession(t, opts, forged))

			m, err := New(opts)
			require.NoError(t, err)
			assert.Same(t, samlKey, m.ServiceProvider.Config.(*samlsp.Config).Key)
		})
	}
}

func TestScriptNonceIsOnTheScriptOfEachPage(t *testing.T) {
	nonce := func(r *http.Request) string { return "n0nce-of-" + r.URL.Path[1:] }

	t.Run("Option", func(t *testing.T) {
		require.NotNil(t, DefaultServiceProvider(Options{ScriptNonce: nonce}).Config.(*samlsp.Config).ScriptNonce)
		assert.Nil(t, DefaultServiceProvider(Options{}).Config.(*samlsp.Config).ScriptNonce)
	})

	t.Run("Login", func(t *testing.T) {
		test := NewMiddlewareTest(t)
		test.Middleware.Binding = saml.HTTPPostBinding
		test.Middleware.ServiceProvider.Config.(*samlsp.Config).ScriptNonce = nonce

		w := httptest.NewRecorder()
		test.Middleware.HandleStartAuthFlow(w, httptest.NewRequest(http.MethodGet, "/frob", nil))
		assert.Contains(t, w.Body.String(), `<script type="text/javascript" nonce="n0nce-of-frob">`)
		assert.Equal(t, requestFormPolicy, w.Header().Get("Content-Security-Policy"))
	})

	t.Run("Logout", func(t *testing.T) {
		f := newLogoutFixture(t)
		f.setIDPLogoutServices(saml.HTTPPostBinding)
		f.Middleware.ServiceProvider.Config.(*samlsp.Config).ScriptNonce = func(*http.Request) string { return "n0nce" }

		w := f.startLogout(f.login(t, "alice", "one"))
		assert.Contains(t, w.Body.String(), `<script type="text/javascript" nonce="n0nce">`)
	})
}

func TestOptionsRequestAcsByIndex(t *testing.T) {
	test := NewMiddlewareTest(t)
	m, err := New(Options{
		URL: mustParseURL("https://sp.example.com/"), Key: test.Key, Certificate: test.Certificate, Clock: testClock{},
		IDPMetadata: test.Middleware.ServiceProvider.Store.(*samlsp.Store).IDPMetadata, RequestAcsByIndex: true, UseArtifactResponse: true,
	})
	require.NoError(t, err)

	request, err := m.ServiceProvider.MakeAuthenticationRequest(context.Background(), "", saml.HTTPRedirectBinding, m.ResponseBinding)
	require.NoError(t, err)
	assert.Equal(t, "2", request.AssertionConsumerServiceIndex)
}

func TestOptionsAssertionConsumerBindings(t *testing.T) {
	testCases := []struct {
		name         string
		have         []string
		haveArtifact bool
		expected     string
		expectedErr  string
	}{
		{name: "Default", expected: saml.HTTPPostBinding},
		{name: "DefaultWithUseArtifactResponse", haveArtifact: true, expected: saml.HTTPArtifactBinding},
		{name: "PostIsPreferred", have: []string{saml.HTTPPostSimpleSignBinding, saml.HTTPPostBinding}, expected: saml.HTTPPostBinding},
		{name: "FirstWithoutPost", have: []string{saml.HTTPPostSimpleSignBinding, saml.HTTPArtifactBinding}, expected: saml.HTTPPostSimpleSignBinding},
		{name: "UseArtifactResponse", have: []string{saml.HTTPPostBinding, saml.HTTPArtifactBinding}, haveArtifact: true, expected: saml.HTTPArtifactBinding},
		{name: "UseArtifactResponseWithoutArtifact", have: []string{saml.HTTPPostBinding}, haveArtifact: true, expectedErr: "UseArtifactResponse"},
		{name: "Unsupported", have: []string{saml.PAOSBinding}, expectedErr: saml.PAOSBinding},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewMiddlewareTest(t)

			m, err := New(Options{
				URL: mustParseURL("https://sp.example.com/"), Key: test.Key, Certificate: test.Certificate, Clock: testClock{},
				IDPMetadata: test.Middleware.ServiceProvider.Store.(*samlsp.Store).IDPMetadata, AssertionConsumerBindings: tc.have, UseArtifactResponse: tc.haveArtifact,
			})
			if tc.expectedErr != "" {
				require.ErrorContains(t, err, tc.expectedErr)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, m.ResponseBinding)
			assert.Equal(t, tc.have, m.ServiceProvider.Config.(*samlsp.Config).AssertionConsumerBindings)
		})
	}
}

func decodeSession(t *testing.T, opts Options, signed string) error {
	_, err := DefaultSessionCodec(opts, nil).Decode(t.Context(), signed)

	return err
}
