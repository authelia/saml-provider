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
	for name, metadata := range map[string]*saml.EntityDescriptor{
		"no metadata": nil,
		"metadata with no single sign-on service": {EntityID: "https://idp.example.com/saml/metadata"},
	} {
		for _, binding := range []string{"", saml.HTTPRedirectBinding, saml.HTTPPostBinding} {
			t.Run(name+"/"+binding, func(t *testing.T) {
				test := NewMiddlewareTest(t)
				test.Middleware.ServiceProvider.Store.(*samlsp.Store).IDPMetadata = metadata
				test.Middleware.Binding = binding

				handler := test.Middleware.RequireAccount(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					t.Error("the handler was called without a session")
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
