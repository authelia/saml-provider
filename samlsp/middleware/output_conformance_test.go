// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"crypto"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/xhtml/xhtmltest"
	"authelia.com/provider/saml/samlsp"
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
	testCases := []struct {
		name       string
		haveLength int
		haveAllow  bool
		expected   bool
	}{
		{name: "AtTheLimit", haveLength: 80, expected: true},
		{name: "OverTheLimit", haveLength: 81},
		{name: "OverWhenAllowed", haveLength: 81, haveAllow: true, expected: true},
	}

	for _, tc := range testCases {
		for _, binding := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding} {
			relayState := strings.Repeat("r", tc.haveLength)

			t.Run(tc.name+"/"+binding, func(t *testing.T) {
				test := NewMiddlewareTest(t)
				test.Middleware.Binding = binding
				test.Middleware.ServiceProvider.Config.(*samlsp.Config).AllowLongRelayState = tc.haveAllow

				tracker, ok := test.Middleware.RequestTracker.(CookieRequestTracker)
				require.True(t, ok)

				tracker.RelayStateFunc = func(http.ResponseWriter, *http.Request) string { return relayState }
				test.Middleware.RequestTracker = tracker

				w := httptest.NewRecorder()
				test.Middleware.HandleStartAuthFlow(w, httptest.NewRequest(http.MethodGet, "/frob", nil))
				assert.Equal(t, tc.expected, w.Code != http.StatusInternalServerError)
				assert.Equal(t, tc.expected, w.Header().Get("Set-Cookie") != "")
				assert.Equal(t, tc.expected, strings.Contains(w.Body.String()+w.Header().Get("Location"), relayState))
			})

			t.Run(tc.name+"/OfAnotherTracker/"+binding, func(t *testing.T) {
				test := NewMiddlewareTest(t)
				test.Middleware.Binding = binding
				test.Middleware.ServiceProvider.Config.(*samlsp.Config).AllowLongRelayState = tc.haveAllow
				test.Middleware.RequestTracker = fixedRequestTracker{RequestTracker: test.Middleware.RequestTracker, index: relayState}

				w := httptest.NewRecorder()
				test.Middleware.HandleStartAuthFlow(w, httptest.NewRequest(http.MethodGet, "/frob", nil))
				assert.Equal(t, tc.expected, w.Code != http.StatusInternalServerError)
				assert.Equal(t, tc.expected, strings.Contains(w.Body.String()+w.Header().Get("Location"), relayState))
			})
		}
	}
}

func TestOptionsAllowLongRelayState(t *testing.T) {
	assert.False(t, DefaultServiceProvider(Options{}).Config.(*samlsp.Config).AllowLongRelayState)
	assert.True(t, DefaultServiceProvider(Options{AllowLongRelayState: true}).Config.(*samlsp.Config).AllowLongRelayState)
}

func TestOptionsIgnoreSessionNotOnOrAfter(t *testing.T) {
	key := newEncryptionPair(t).Key.(crypto.Signer)

	assert.False(t, DefaultSessionCodec(Options{Key: key}, nil).IgnoreSessionNotOnOrAfter)
	assert.True(t, DefaultSessionCodec(Options{Key: key, IgnoreSessionNotOnOrAfter: true}, nil).IgnoreSessionNotOnOrAfter)
	assert.False(t, DefaultServiceProvider(Options{}).Config.(*samlsp.Config).IgnoreSessionNotOnOrAfter)
	assert.True(t, DefaultServiceProvider(Options{IgnoreSessionNotOnOrAfter: true}).Config.(*samlsp.Config).IgnoreSessionNotOnOrAfter)
}

func TestOptionsCompatibility(t *testing.T) {
	testCases := []struct {
		name         string
		have         Options
		unsigned     bool
		acceptedDER  bool
		sentUnsigned bool
		noIssuer     bool
		rsaKeySize   int
		certificates int
	}{
		{name: "ShouldBeStrictByDefault"},
		{name: "ShouldAllowUnsignedLogoutResponse", have: Options{AllowUnsignedLogoutResponse: true}, unsigned: true},
		{name: "ShouldAcceptDERSignatures", have: Options{AcceptDERSignatures: true}, acceptedDER: true},
		{name: "ShouldSendUnsignedAuthnRequests", have: Options{SendUnsignedAuthnRequests: true}, sentUnsigned: true},
		{name: "ShouldAllowMissingResponseIssuer", have: Options{AllowMissingResponseIssuer: true}, noIssuer: true},
		{name: "ShouldAcceptASmallerRSAKey", have: Options{MinimumSigningRSAKeySize: 1024}, rsaKeySize: 1024},
		{name: "ShouldPublishAdditionalSigningCertificates", have: Options{AdditionalSigningCertificates: []*x509.Certificate{{}}}, certificates: 1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual := DefaultServiceProvider(tc.have)

			assert.Equal(t, tc.unsigned, actual.Config.(*samlsp.Config).AllowUnsignedLogoutResponse)
			assert.Equal(t, tc.acceptedDER, actual.Config.(*samlsp.Config).AcceptDERSignatures)
			assert.Equal(t, tc.sentUnsigned, actual.Config.(*samlsp.Config).SendUnsignedAuthnRequests)
			assert.Equal(t, tc.noIssuer, actual.Config.(*samlsp.Config).AllowMissingResponseIssuer)
			assert.Equal(t, tc.rsaKeySize, actual.Config.(*samlsp.Config).MinimumSigningRSAKeySize)
			assert.Len(t, actual.Config.(*samlsp.Config).AdditionalSigningCertificates, tc.certificates)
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
