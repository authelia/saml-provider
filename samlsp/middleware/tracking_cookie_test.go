// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/samlsp"
)

func TestStopTrackingRequestRemovesTheCookieThatTrackRequestSets(t *testing.T) {
	testCases := []struct {
		name string
		have func(opts Options, sp *samlsp.Provider) CookieRequestTracker
	}{
		{name: "Login", have: DefaultRequestTracker},
		{name: "Logout", have: DefaultLogoutRequestTracker},
		{
			name: "Configured",
			have: func(opts Options, sp *samlsp.Provider) CookieRequestTracker {
				opts.CookieSameSite = http.SameSiteLaxMode
				tracker := DefaultRequestTracker(opts, sp)
				tracker.Path = "/set"

				return tracker
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewMiddlewareTest(t)
			tracker := tc.have(Options{URL: mustParseURL("https://15661444.ngrok.io/"), Key: test.JWTKey, Clock: testClock{}}, &test.Middleware.ServiceProvider)

			set, removed := trackingCookies(t, tracker)
			assert.Equal(t, []any{set.Name, "", set.Path, set.Secure, set.HttpOnly, set.SameSite},
				[]any{removed.Name, removed.Domain, removed.Path, removed.Secure, removed.HttpOnly, removed.SameSite})
			assert.Empty(t, set.Domain)
			assert.Empty(t, removed.Value)
			assert.True(t, removed.Expires.Before(testNow()))
			assert.Zero(t, removed.MaxAge)
		})
	}
}

func TestTrackingCookieSameSite(t *testing.T) {
	testCases := []struct {
		name       string
		haveScheme string
		have       http.SameSite
		expected   http.SameSite
	}{
		{name: "Default", haveScheme: "https", expected: http.SameSiteNoneMode},
		{name: "DefaultOverHTTP", haveScheme: "http"},
		{name: "Lax", haveScheme: "https", have: http.SameSiteLaxMode, expected: http.SameSiteLaxMode},
		{name: "Strict", haveScheme: "https", have: http.SameSiteStrictMode, expected: http.SameSiteStrictMode},
		{name: "WithoutTheAttribute", haveScheme: "https", have: http.SameSiteDefaultMode},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewMiddlewareTest(t)
			opts := Options{URL: mustParseURL("https://15661444.ngrok.io/"), Key: test.JWTKey, Clock: testClock{}, CookieSameSite: tc.have}
			sp := &test.Middleware.ServiceProvider
			config := sp.Config.(*samlsp.Config)
			config.AcsURL.Scheme, config.SloURL.Scheme = tc.haveScheme, tc.haveScheme

			for _, tracker := range []CookieRequestTracker{DefaultRequestTracker(opts, sp), DefaultLogoutRequestTracker(opts, sp)} {
				set, removed := trackingCookies(t, tracker)
				assert.Equal(t, tc.expected, set.SameSite)
				assert.Equal(t, tc.expected, removed.SameSite)
				assert.Equal(t, tc.haveScheme == "https", set.Secure)
			}

			assert.Equal(t, tc.have, DefaultSessionProvider(opts, sp).SameSite)
		})
	}
}

func TestTrackedRequestMaxAge(t *testing.T) {
	testCases := []struct {
		name     string
		have     Options
		expected time.Duration
	}{
		{name: "Default", expected: 10 * time.Minute},
		{name: "ShorterMaxIssueDelay", have: Options{MaxIssueDelay: time.Minute}, expected: 10 * time.Minute},
		{name: "LongerMaxIssueDelay", have: Options{MaxIssueDelay: time.Hour}, expected: time.Hour},
		{name: "Configured", have: Options{TrackedRequestMaxAge: 5 * time.Minute, MaxIssueDelay: time.Hour}, expected: 5 * time.Minute},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewMiddlewareTest(t)
			opts, sp, start := tc.have, &test.Middleware.ServiceProvider, testNow()
			opts.URL, opts.Key, opts.Clock = mustParseURL("https://15661444.ngrok.io/"), test.JWTKey, testClock{}

			for _, tracker := range []CookieRequestTracker{DefaultRequestTracker(opts, sp), DefaultLogoutRequestTracker(opts, sp)} {
				setTestNow(t, start)

				set, _ := trackingCookies(t, tracker)
				assert.Equal(t, int(tc.expected.Seconds()), set.MaxAge)

				r := httptest.NewRequest(http.MethodPost, "/", nil)
				r.AddCookie(set)

				setTestNow(t, start.Add(tc.expected-time.Second))
				assert.Len(t, tracker.GetTrackedRequests(r), 1)

				setTestNow(t, start.Add(tc.expected+time.Second))
				assert.Empty(t, tracker.GetTrackedRequests(r))
			}
		})
	}
}

func trackingCookies(t *testing.T, tracker CookieRequestTracker) (set, removed *http.Cookie) {
	t.Helper()

	r := httptest.NewRequest(http.MethodGet, "/frob", nil)
	w := httptest.NewRecorder()
	index, err := tracker.TrackRequest(w, r, "id-1")
	require.NoError(t, err)
	require.Len(t, w.Result().Cookies(), 1)

	set = w.Result().Cookies()[0]
	r.AddCookie(set)

	w = httptest.NewRecorder()
	require.NoError(t, tracker.StopTrackingRequest(w, r, index))
	require.Len(t, w.Result().Cookies(), 1)

	return set, w.Result().Cookies()[0]
}
