// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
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

func TestTrackingCookieOfAnyRelayState(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{name: "Token", have: "relay-state_1.~", expected: "saml_relay-state_1.~"},
		{name: "Path", have: "/dashboard?x=1", expected: "saml_%2Fdashboard%3Fx%3D1"},
		{name: "URL", have: "https://sp.example.com/a;b,c", expected: "saml_https%3A%2F%2Fsp.example.com%2Fa%3Bb%2Cc"},
		{name: "Space", have: "a b", expected: "saml_a+b"},
		{name: "Escaped", have: "a%20b", expected: "saml_a%2520b"},
		{name: "Quote", have: `"a"`, expected: "saml_%22a%22"},
		{name: "Unicode", have: "é", expected: "saml_%C3%A9"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewMiddlewareTest(t)
			tracker := DefaultRequestTracker(Options{
				URL: mustParseURL("https://15661444.ngrok.io/"), Key: test.JWTKey, Clock: testClock{},
				RelayStateFunc: func(http.ResponseWriter, *http.Request) string { return tc.have },
			}, &test.Middleware.ServiceProvider)

			w := httptest.NewRecorder()
			index, err := tracker.TrackRequest(w, httptest.NewRequest(http.MethodGet, "/frob", nil), "id-1")
			require.NoError(t, err)
			assert.Equal(t, tc.have, index)
			require.Len(t, w.Result().Cookies(), 1)
			assert.Equal(t, tc.expected, w.Result().Cookies()[0].Name)

			r := httptest.NewRequest(http.MethodPost, "/", nil)
			r.AddCookie(w.Result().Cookies()[0])

			tracked, err := tracker.GetTrackedRequest(r, index)
			require.NoError(t, err)
			assert.Equal(t, "id-1", tracked.SAMLRequestID)
			assert.Equal(t, []TrackedRequest{*tracked}, tracker.GetTrackedRequests(r))

			w = httptest.NewRecorder()
			require.NoError(t, tracker.StopTrackingRequest(w, r, index))
			require.Len(t, w.Result().Cookies(), 1)
			assert.Equal(t, tc.expected, w.Result().Cookies()[0].Name)
		})
	}
}

func TestTrackingCookieSize(t *testing.T) {
	testCases := []struct {
		name       string
		have       string
		relayState string
		expected   string
		err        error
	}{
		{name: "Short", have: "/frob?a=1", expected: "/frob?a=1"},
		{name: "Long", have: "/frob?a=" + strings.Repeat("a", 1500), expected: "/frob?a=" + strings.Repeat("a", 1500)},
		{name: "TooLong", have: "/frob?a=" + strings.Repeat("a", 4096)},
		{name: "TooLongAnyway", have: "/frob", relayState: strings.Repeat("a", 4096), err: errTrackingCookieTooLarge},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewMiddlewareTest(t)
			test.Middleware.ServiceProvider.Config.(*samlsp.Config).AllowLongRelayState = true
			tracker := DefaultRequestTracker(Options{
				URL: mustParseURL("https://15661444.ngrok.io/"), Key: test.JWTKey, Clock: testClock{},
				RelayStateFunc: func(http.ResponseWriter, *http.Request) string { return tc.relayState },
			}, &test.Middleware.ServiceProvider)

			w := httptest.NewRecorder()

			index, err := tracker.TrackRequest(w, httptest.NewRequest(http.MethodGet, tc.have, nil), "id-1")
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.Empty(t, w.Result().Cookies())

				return
			}

			require.NoError(t, err)
			require.Len(t, w.Result().Cookies(), 1)

			set := w.Result().Cookies()[0]
			assert.LessOrEqual(t, len(set.Name)+len(set.Value), 4096)

			r := httptest.NewRequest(http.MethodPost, "/", nil)
			r.AddCookie(set)

			tracked, err := tracker.GetTrackedRequest(r, index)
			require.NoError(t, err)
			assert.Equal(t, "id-1", tracked.SAMLRequestID)
			assert.Equal(t, tc.expected, tracked.URI)
		})
	}
}

func TestTrackingCookieCount(t *testing.T) {
	testCases := []struct {
		name            string
		have            int
		finished        int
		expectedDecoded int
		expectedRemoved []int
	}{
		{name: "One", have: 1, expectedDecoded: 1, expectedRemoved: []int{0}},
		{name: "AtTheLimit", have: 32, finished: 5, expectedDecoded: 32, expectedRemoved: []int{5}},
		{name: "OverTheLimit", have: 35, finished: 34, expectedDecoded: 32, expectedRemoved: []int{34, 0, 1, 2}},
		{name: "OverTheLimitOfTheOldest", have: 35, finished: 0, expectedDecoded: 33, expectedRemoved: []int{0, 1, 2}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewMiddlewareTest(t)
			opts := Options{URL: mustParseURL("https://15661444.ngrok.io/"), Key: test.JWTKey, Clock: testClock{}}

			for _, tracker := range []CookieRequestTracker{
				DefaultRequestTracker(opts, &test.Middleware.ServiceProvider), DefaultLogoutRequestTracker(opts, &test.Middleware.ServiceProvider),
			} {
				codec := &countingCodec{TrackedRequestCodec: tracker.Codec}
				tracker.Codec = codec

				indexes := make([]string, tc.have)
				cookies := []*http.Cookie{{Name: "token", Value: "session"}} //nolint:gosec // It is only sent.

				for i := range indexes {
					w := httptest.NewRecorder()

					index, err := tracker.TrackRequest(w, httptest.NewRequest(http.MethodGet, "/frob", nil), "id-"+strconv.Itoa(i))
					require.NoError(t, err)

					indexes[i] = index

					cookies = append(cookies, w.Result().Cookies()...)
				}

				r := postFields("/", map[string]string{"SAMLResponse": "unused", "RelayState": indexes[tc.finished]})
				for _, cookie := range cookies {
					r.AddCookie(cookie)
				}

				require.NoError(t, r.ParseForm())

				ids := trackedRequestIDs(tracker, r)
				assert.Contains(t, ids, "id-"+strconv.Itoa(tc.finished))
				assert.Len(t, ids, tc.expectedDecoded)
				assert.Equal(t, tc.expectedDecoded, codec.decoded)

				w := httptest.NewRecorder()
				require.NoError(t, tracker.StopTrackingRequest(w, r, indexes[tc.finished]))

				expected := make([]string, 0, len(tc.expectedRemoved))
				for _, i := range tc.expectedRemoved {
					expected = append(expected, tracker.NamePrefix+indexes[i])
				}

				removed := make([]string, 0, len(expected))

				for _, cookie := range w.Result().Cookies() {
					assert.Empty(t, cookie.Value)
					assert.True(t, cookie.Expires.Before(testNow()))
					assert.Equal(t, tracker.path(t.Context()), cookie.Path)

					removed = append(removed, cookie.Name)
				}

				assert.Equal(t, expected, removed)
			}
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

type countingCodec struct {
	TrackedRequestCodec
	decoded int
}

func (c *countingCodec) Decode(signed string) (*TrackedRequest, error) {
	c.decoded++

	return c.TrackedRequestCodec.Decode(signed)
}
