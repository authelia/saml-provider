// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"crypto"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/xhtml/xhtmltest"
)

func TestStartAuthFlowIsNotCached(t *testing.T) {
	for _, binding := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding} {
		t.Run(binding, func(t *testing.T) {
			test := NewMiddlewareTest(t)
			test.Middleware.Binding = binding

			w := httptest.NewRecorder()
			test.Middleware.HandleStartAuthFlow(w, httptest.NewRequest(http.MethodGet, "/frob", nil))
			assert.Equal(t, "no-cache, no-store", w.Header().Get("Cache-Control"))
			assert.Equal(t, "no-cache", w.Header().Get("Pragma"))

			if binding == saml.HTTPPostBinding {
				assert.NoError(t, xhtmltest.Check(w.Body.Bytes()))
			}
		})
	}
}

func TestStartAuthFlowRelayStateLimit(t *testing.T) {
	for name, tc := range map[string]struct {
		length int
		allow  bool
		sent   bool
	}{
		"at the limit":       {length: 80, sent: true},
		"over the limit":     {length: 81},
		"over, when allowed": {length: 81, allow: true, sent: true},
	} {
		for _, binding := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding} {
			relayState := strings.Repeat("r", tc.length)

			t.Run(name+" "+binding, func(t *testing.T) {
				test := NewMiddlewareTest(t)
				test.Middleware.Binding = binding
				test.Middleware.ServiceProvider.Config.(*saml.ServiceProviderConfig).AllowLongRelayState = tc.allow

				tracker, ok := test.Middleware.RequestTracker.(CookieRequestTracker)
				require.True(t, ok)

				tracker.RelayStateFunc = func(http.ResponseWriter, *http.Request) string { return relayState }
				test.Middleware.RequestTracker = tracker

				w := httptest.NewRecorder()
				test.Middleware.HandleStartAuthFlow(w, httptest.NewRequest(http.MethodGet, "/frob", nil))
				assert.Equal(t, tc.sent, w.Code != http.StatusInternalServerError)
				assert.Equal(t, tc.sent, w.Header().Get("Set-Cookie") != "")
				assert.Equal(t, tc.sent, strings.Contains(w.Body.String()+w.Header().Get("Location"), relayState))
			})

			t.Run(name+" of another tracker "+binding, func(t *testing.T) {
				test := NewMiddlewareTest(t)
				test.Middleware.Binding = binding
				test.Middleware.ServiceProvider.Config.(*saml.ServiceProviderConfig).AllowLongRelayState = tc.allow
				test.Middleware.RequestTracker = fixedRequestTracker{RequestTracker: test.Middleware.RequestTracker, index: relayState}

				w := httptest.NewRecorder()
				test.Middleware.HandleStartAuthFlow(w, httptest.NewRequest(http.MethodGet, "/frob", nil))
				assert.Equal(t, tc.sent, w.Code != http.StatusInternalServerError)
				assert.Equal(t, tc.sent, strings.Contains(w.Body.String()+w.Header().Get("Location"), relayState))
			})
		}
	}
}

func TestOptionsAllowLongRelayState(t *testing.T) {
	assert.False(t, DefaultServiceProvider(Options{}).Config.(*saml.ServiceProviderConfig).AllowLongRelayState)
	assert.True(t, DefaultServiceProvider(Options{AllowLongRelayState: true}).Config.(*saml.ServiceProviderConfig).AllowLongRelayState)
}

func TestOptionsIgnoreSessionNotOnOrAfter(t *testing.T) {
	key := newEncryptionPair(t).Key.(crypto.Signer)

	assert.False(t, DefaultSessionCodec(Options{Key: key}).IgnoreSessionNotOnOrAfter)
	assert.True(t, DefaultSessionCodec(Options{Key: key, IgnoreSessionNotOnOrAfter: true}).IgnoreSessionNotOnOrAfter)
}

func TestOptionsCompatibility(t *testing.T) {
	testCases := []struct {
		name         string
		have         Options
		unsigned     bool
		acceptedDER  bool
		sentUnsigned bool
	}{
		{name: "ShouldBeStrictByDefault"},
		{name: "ShouldAllowUnsignedLogoutResponse", have: Options{AllowUnsignedLogoutResponse: true}, unsigned: true},
		{name: "ShouldAcceptDERSignatures", have: Options{AcceptDERSignatures: true}, acceptedDER: true},
		{name: "ShouldSendUnsignedAuthnRequests", have: Options{SendUnsignedAuthnRequests: true}, sentUnsigned: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual := DefaultServiceProvider(tc.have)

			assert.Equal(t, tc.unsigned, actual.Config.(*saml.ServiceProviderConfig).AllowUnsignedLogoutResponse)
			assert.Equal(t, tc.acceptedDER, actual.Config.(*saml.ServiceProviderConfig).AcceptDERSignatures)
			assert.Equal(t, tc.sentUnsigned, actual.Config.(*saml.ServiceProviderConfig).SendUnsignedAuthnRequests)
		})
	}
}

type fixedRequestTracker struct {
	RequestTracker
	index string
}

func (f fixedRequestTracker) TrackRequest(http.ResponseWriter, *http.Request, string) (string, error) {
	return f.index, nil
}
