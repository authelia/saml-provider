// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
)

func TestStartAuthFlowErrorsAreLoggedAndNotSent(t *testing.T) {
	testCases := []struct {
		name        string
		haveBinding string
		haveBreaks  func(m *Middleware)
		expected    string
	}{
		{
			name: "ExpiredMetadata",
			haveBreaks: func(m *Middleware) {
				m.ServiceProvider.Store.(*samlsp.Store).IDPMetadata.ValidUntil = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
			},
			expected: "expired",
		},
		{
			name: "NoEndpoint",
			haveBreaks: func(m *Middleware) {
				m.ServiceProvider.Store.(*samlsp.Store).IDPMetadata.IDPSSODescriptors = nil
			},
			expected: "no single sign-on service",
		},
		{
			name:        "SignatureMethodRedirect",
			haveBinding: saml.HTTPRedirectBinding,
			haveBreaks: func(m *Middleware) {
				m.ServiceProvider.Config.(*samlsp.Config).SignatureMethod = "urn:secret-method"
			},
			expected: "urn:secret-method",
		},
		{
			name:        "SignatureMethodPost",
			haveBinding: saml.HTTPPostBinding,
			haveBreaks: func(m *Middleware) {
				m.ServiceProvider.Config.(*samlsp.Config).SignatureMethod = "urn:secret-method"
			},
			expected: "urn:secret-method",
		},
		{
			name: "Tracker",
			haveBreaks: func(m *Middleware) {
				m.RequestTracker = failingRequestTracker{RequestTracker: m.RequestTracker, err: errors.New("secret\nERROR: forged log line")}
			},
			expected: `secret\nERROR: forged log line`,
		},
		{
			name: "RelayState",
			haveBreaks: func(m *Middleware) {
				m.RequestTracker = fixedRequestTracker{RequestTracker: m.RequestTracker, index: strings.Repeat("r", 81)}
			},
			expected: "80",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewMiddlewareTest(t)
			test.Middleware.Binding = tc.haveBinding
			tc.haveBreaks(test.Middleware)

			w := httptest.NewRecorder()
			output := captureLog(t, func() {
				test.Middleware.HandleStartAuthFlow(w, httptest.NewRequest(http.MethodGet, "/frob", nil))
			})

			assert.Equal(t, http.StatusInternalServerError, w.Code)
			assert.Equal(t, "Internal Server Error\n", w.Body.String())
			assert.Empty(t, w.Header().Get("Location"))
			assert.Contains(t, output, tc.expected)
			assert.Equal(t, 1, strings.Count(output, "\n"), output)
		})
	}
}

func TestFailedWritesAreLogged(t *testing.T) {
	test := NewMiddlewareTest(t)
	test.Middleware.Binding = saml.HTTPPostBinding

	w := failingResponseWriter{ResponseWriter: httptest.NewRecorder()}
	output := captureLog(t, func() { test.Middleware.ServeMetadata(w, httptest.NewRequest(http.MethodGet, "/frob", nil)) })
	assert.Contains(t, output, "connection lost")

	output = captureLog(t, func() { test.Middleware.HandleStartAuthFlow(w, httptest.NewRequest(http.MethodGet, "/frob", nil)) })
	assert.Contains(t, output, "connection lost")
}

type failingRequestTracker struct {
	RequestTracker
	err error
}

func (f failingRequestTracker) TrackRequest(http.ResponseWriter, *http.Request, string) (string, error) {
	return "", f.err
}

type failingResponseWriter struct {
	http.ResponseWriter
}

func (f failingResponseWriter) Write([]byte) (int, error) {
	return 0, errors.New("connection lost")
}
