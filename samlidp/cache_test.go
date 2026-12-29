// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestWriteResponseIsNotCached(t *testing.T) {
	testCases := []struct {
		name string
		have func(*AuthnRequest, http.ResponseWriter) error
	}{
		{name: "Assertion", have: func(req *AuthnRequest, w http.ResponseWriter) error {
			if err := (DefaultAssertionMaker{}).MakeAssertion(samlcore.RequestContext(req.HTTPRequest), req, &saml.Session{ID: "f00d", NameID: "alice"}); err != nil {
				return err
			}

			return req.WriteResponse(w)
		}},
		{name: "ErrorStatus", have: func(req *AuthnRequest, w http.ResponseWriter) error {
			return req.WriteErrorResponse(w, saml.ErrNoAuthnContext)
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
			require.NoError(t, err)

			w := httptest.NewRecorder()
			require.NoError(t, tc.have(req, w))
			assert.Equal(t, w.Header().Get("Cache-Control"), "no-cache, no-store")
			assert.Equal(t, w.Header().Get("Pragma"), "no-cache")
			assert.Equal(t, "strict-origin", w.Header().Get("Referrer-Policy"))
		})
	}
}
