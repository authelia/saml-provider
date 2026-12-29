// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/samlsp"
)

func TestCookieRequestTrackerGetTrackedRequestRejectsIndexMismatch(t *testing.T) {
	tracker, req := newIndexMismatchRequest(t)

	_, err := tracker.GetTrackedRequest(req, "mine")
	assert.EqualError(t, err, `expected index "mine", got "theirs"`)
}

func TestCookieRequestTrackerGetTrackedRequestsSkipsIndexMismatch(t *testing.T) {
	tracker, req := newIndexMismatchRequest(t)

	assert.Len(t, tracker.GetTrackedRequests(req), 0)
}

func TestCookieRequestTrackerUsesPathOfRequest(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(opts Options, sp *samlsp.Provider) CookieRequestTracker
		expected string
	}{
		{
			name:     "ShouldUseAcsURLForLogin",
			have:     DefaultRequestTracker,
			expected: "/tenant/acs",
		},
		{
			name:     "ShouldUseSloURLForLogout",
			have:     DefaultLogoutRequestTracker,
			expected: "/tenant/slo",
		},
		{
			name: "ShouldPreferPath",
			have: func(opts Options, sp *samlsp.Provider) CookieRequestTracker {
				tracker := DefaultLogoutRequestTracker(opts, sp)
				tracker.Path = "/set"

				return tracker
			},
			expected: "/set",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewMiddlewareTest(t)
			sp := &test.Middleware.ServiceProvider
			sp.Config = &tenantPathConfig{Config: sp.Config.(*samlsp.Config)}
			tracker := tc.have(Options{URL: mustParseURL("https://15661444.ngrok.io/"), Key: test.JWTKey, Clock: testClock{}}, sp)

			r := httptest.NewRequest(http.MethodGet, "https://15661444.ngrok.io/", nil)
			r = r.WithContext(context.WithValue(r.Context(), tenantPathKey{}, "/tenant"))

			w := httptest.NewRecorder()
			index, err := tracker.TrackRequest(w, r, "id-1")
			require.NoError(t, err)
			require.Len(t, w.Result().Cookies(), 1)
			assert.Equal(t, tc.expected, w.Result().Cookies()[0].Path)

			r.AddCookie(w.Result().Cookies()[0])

			w = httptest.NewRecorder()
			require.NoError(t, tracker.StopTrackingRequest(w, r, index))
			require.Len(t, w.Result().Cookies(), 1)
			assert.Equal(t, tc.expected, w.Result().Cookies()[0].Path)
		})
	}
}

// tenantPathKey is the key of the path of the tenant in a context.
type tenantPathKey struct{}

// tenantPathConfig is a samlsp.Config whose endpoints are under the path of the tenant in the context.
type tenantPathConfig struct {
	*samlsp.Config
}

// GetAcsURL implements samlsp.EndpointConfigProvider.
func (c *tenantPathConfig) GetAcsURL(ctx context.Context) url.URL {
	return c.endpoint(ctx, "/acs")
}

// GetSloURL implements samlsp.EndpointConfigProvider.
func (c *tenantPathConfig) GetSloURL(ctx context.Context) url.URL {
	return c.endpoint(ctx, "/slo")
}

func (c *tenantPathConfig) endpoint(ctx context.Context, path string) url.URL {
	tenant, _ := ctx.Value(tenantPathKey{}).(string)

	return url.URL{Scheme: "https", Host: "15661444.ngrok.io", Path: tenant + path}
}

func newIndexMismatchRequest(t *testing.T) (CookieRequestTracker, *http.Request) {
	test := NewMiddlewareTest(t)
	tracker := test.Middleware.RequestTracker.(CookieRequestTracker)

	tracked, err := tracker.bound(t.Context(), TrackedRequest{Index: "theirs", SAMLRequestID: "id-1", URI: "/"})
	require.NoError(t, err)

	token, err := tracker.Codec.Encode(tracked)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "https://15661444.ngrok.io/saml2/acs", nil)
	req.Header.Set("Cookie", tracker.NamePrefix+"mine="+token)

	return tracker, req
}
