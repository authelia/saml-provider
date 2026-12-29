// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/testsaml/verified"
)

func TestCookieSameSite(t *testing.T) {
	t.Parallel()

	csp := CookieSessionProvider{
		Name:   "token",
		Domain: "localhost",
		Codec: DefaultSessionCodec(Options{
			Clock: testClock{},
			Key:   NewMiddlewareTest(t).JWTKey,
		}, nil),
	}

	getSessionCookie := func(tb testing.TB) *http.Cookie {
		resp := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		err := csp.CreateSession(resp, req, verified.NewAssertion(&saml.Assertion{}))
		assert.NoError(tb, err)

		result := resp.Result()
		cookies := result.Cookies()
		assert.Len(tb, cookies, 1, "Expected to have a cookie set")
		assert.NoError(tb, result.Body.Close())

		return cookies[0]
	}

	t.Run("NoSameSite", func(t *testing.T) {
		cookie := getSessionCookie(t)
		assert.Equal(t, http.SameSite(0), cookie.SameSite)
	})

	t.Run("WithSameSite", func(t *testing.T) {
		csp.SameSite = http.SameSiteStrictMode
		cookie := getSessionCookie(t)
		assert.Equal(t, http.SameSiteStrictMode, cookie.SameSite)
	})
}

func TestCookieSessionProviderSecure(t *testing.T) {
	testCases := []struct {
		name     string
		have     bool
		haveURL  string
		haveTLS  *tls.ConnectionState
		expected bool
	}{
		{name: "PlainHTTP", haveURL: "/"},
		{name: "Configured", have: true, haveURL: "/", expected: true},
		{name: "ReceivedOverTLS", haveURL: "/", haveTLS: &tls.ConnectionState{}, expected: true},
		{name: "AbsoluteURL", haveURL: "https://sp.example.com/", expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := CookieSessionProvider{Name: "token", Secure: tc.have, Codec: newTestSessionCodec(t)}
			r := httptest.NewRequest(http.MethodGet, tc.haveURL, nil)
			r.TLS = tc.haveTLS

			w := httptest.NewRecorder()
			require.NoError(t, provider.CreateSession(w, r, verified.NewAssertion(&saml.Assertion{})))
			require.Len(t, w.Result().Cookies(), 1)
			assert.Equal(t, tc.expected, w.Result().Cookies()[0].Secure)

			r.AddCookie(w.Result().Cookies()[0])

			w = httptest.NewRecorder()
			require.NoError(t, provider.DeleteSession(w, r))
			require.Len(t, w.Result().Cookies(), 1)
			assert.Equal(t, tc.expected, w.Result().Cookies()[0].Secure)
		})
	}
}

func TestCookieSessionProviderSeveralCookies(t *testing.T) {
	provider := CookieSessionProvider{Name: "token", Codec: newTestSessionCodec(t)}

	w := httptest.NewRecorder()
	require.NoError(t, provider.CreateSession(w, httptest.NewRequest(http.MethodGet, "/", nil), verified.NewAssertion(&saml.Assertion{})))

	session := w.Result().Cookies()[0].Value

	testCases := []struct {
		name     string
		have     []string
		expected bool
	}{
		{name: "None"},
		{name: "One", have: []string{session}, expected: true},
		{name: "AfterOneThatIsNotAccepted", have: []string{"old", session}, expected: true},
		{name: "BeforeOneThatIsNotAccepted", have: []string{session, "old"}, expected: true},
		{name: "NoneAccepted", have: []string{"old", "older"}},
		{name: "AfterTooMany", have: append(slices.Repeat([]string{"old"}, maxSessionCookies), session)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			for _, value := range tc.have {
				r.AddCookie(&http.Cookie{Name: "token", Value: value}) //nolint:gosec // A request only has the name and the value.
			}

			actual, err := provider.GetSession(r)
			if !tc.expected {
				require.ErrorIs(t, err, ErrNoSession)
				assert.Nil(t, actual)

				return
			}

			require.NoError(t, err)
			assert.NotNil(t, actual)
		})
	}
}

func TestCookieSessionProviderDeleteSession(t *testing.T) {
	csp := CookieSessionProvider{
		Name:   "token",
		Domain: "localhost:8080",
		Codec: DefaultSessionCodec(Options{
			Clock: testClock{},
			Key:   NewMiddlewareTest(t).JWTKey,
		}, nil),
	}

	t.Run("ExpiresTheCookie", func(t *testing.T) {
		resp := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Cookie", "token=session")

		require.NoError(t, csp.DeleteSession(resp, req))

		result := resp.Result()
		assert.NoError(t, result.Body.Close())
		cookies := result.Cookies()
		require.Len(t, cookies, 1)
		assert.Equal(t, "token", cookies[0].Name)
		assert.Equal(t, "", cookies[0].Value)
		assert.Equal(t, "localhost", cookies[0].Domain)
		assert.Equal(t, "/", cookies[0].Path)
		assert.True(t, cookies[0].Expires.Before(testNow()))
	})

	t.Run("NoCookie", func(t *testing.T) {
		resp := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)

		require.NoError(t, csp.DeleteSession(resp, req))
		assert.Len(t, resp.Result().Cookies(), 0)
	})
}
