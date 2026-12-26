// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
)

func TestMiddlewareDoesNotStartAuthFlowWithoutAnEndpoint(t *testing.T) {
	testCases := []struct {
		name string
		have *saml.EntityDescriptor
	}{
		{name: "NoMetadata", have: nil},
		{name: "MetadataWithNoSingleSignOnService", have: &saml.EntityDescriptor{EntityID: "https://idp.example.com/saml/metadata"}},
	}

	for _, tc := range testCases {
		for _, binding := range []string{"", saml.HTTPRedirectBinding, saml.HTTPPostBinding} {
			t.Run(tc.name+"/"+binding, func(t *testing.T) {
				test := NewMiddlewareTest(t)
				test.Middleware.ServiceProvider.Store.(*samlsp.Store).IDPMetadata = tc.have
				test.Middleware.Binding = binding

				handler := test.Middleware.RequireAccount(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					assert.Fail(t, "the handler was called without a session")
				}))
				resp := httptest.NewRecorder()

				require.NotPanics(t, func() {
					handler.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/frob", nil))
				})

				assert.Equal(t, http.StatusInternalServerError, resp.Code)
				assert.Empty(t, resp.Header().Get("Location"))
				assert.Empty(t, resp.Header().Get("Set-Cookie"))
			})
		}
	}
}
