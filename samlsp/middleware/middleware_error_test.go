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
)

func TestStartAuthFlowErrorsAreLoggedAndNotSent(t *testing.T) {
	for name, tc := range map[string]struct {
		binding string
		breaks  func(m *Middleware)
		logged  string
	}{
		"expired metadata": {
			breaks: func(m *Middleware) {
				m.ServiceProvider.Store.(*saml.ServiceProviderStore).IDPMetadata.ValidUntil = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
			},
			logged: "expired",
		},
		"no endpoint": {
			breaks: func(m *Middleware) {
				m.ServiceProvider.Store.(*saml.ServiceProviderStore).IDPMetadata.IDPSSODescriptors = nil
			},
			logged: "no single sign-on service",
		},
		"signature method, redirect": {
			binding: saml.HTTPRedirectBinding,
			breaks: func(m *Middleware) {
				m.ServiceProvider.Config.(*saml.ServiceProviderConfig).SignatureMethod = "urn:secret-method"
			},
			logged: "urn:secret-method",
		},
		"signature method, post": {
			binding: saml.HTTPPostBinding,
			breaks: func(m *Middleware) {
				m.ServiceProvider.Config.(*saml.ServiceProviderConfig).SignatureMethod = "urn:secret-method"
			},
			logged: "urn:secret-method",
		},
		"tracker": {
			breaks: func(m *Middleware) {
				m.RequestTracker = failingRequestTracker{RequestTracker: m.RequestTracker, err: errors.New("secret\nERROR: forged log line")}
			},
			logged: `secret\nERROR: forged log line`,
		},
		"relay state": {
			breaks: func(m *Middleware) {
				m.RequestTracker = fixedRequestTracker{RequestTracker: m.RequestTracker, index: strings.Repeat("r", 81)}
			},
			logged: "80",
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewMiddlewareTest(t)
			test.Middleware.Binding = tc.binding
			tc.breaks(test.Middleware)

			w := httptest.NewRecorder()
			output := captureLog(t, func() {
				test.Middleware.HandleStartAuthFlow(w, httptest.NewRequest(http.MethodGet, "/frob", nil))
			})

			assert.Equal(t, http.StatusInternalServerError, w.Code)
			assert.Equal(t, "Internal Server Error\n", w.Body.String())
			assert.Empty(t, w.Header().Get("Location"))
			assert.Contains(t, output, tc.logged)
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
