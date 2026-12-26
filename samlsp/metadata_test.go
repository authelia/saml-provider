// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/samlidp"
)

func TestIDPRefusesExpiredServiceProviderMetadata(t *testing.T) {
	expire := func(test *IdentityProviderTest) {
		metadata := test.SP.Metadata(context.Background())
		expired := testNow().Add(-timeutil.DefaultMaxClockSkew)
		metadata.ValidUntil = saml.RelaxedTime{Time: expired}
		test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
			GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) { return metadata, nil },
		}
	}

	t.Run("sso", func(t *testing.T) {
		test := signatureTestIDP(t)
		expire(test)
		u := signedRedirectURL(t, test)
		assert.Contains(t, errorText(validateURL(t, test, u.String())), "cannot handle request from unknown service provider "+spConfig(&test.SP).MetadataURL.String())
	})

	t.Run("idp-initiated", func(t *testing.T) {
		test := NewIdentityProviderTest(t)
		expire(test)
		test.Config().SessionProvider = &mockSessionProvider{
			GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, _ *samlidp.AuthnRequest) *saml.Session {
				return &saml.Session{ID: "session-id", NameID: "alice"}
			},
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/idp-initiated", nil)
		test.IDP.ServeIDPInitiated(w, r, samlidp.IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String()})
		assert.Equal(t, w.Code, http.StatusNotFound)
	})

	t.Run("logout", func(t *testing.T) {
		test, provider := logoutTestIDP(t)
		expire(test)
		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		assert.Equal(t, serveSLO(test, r).Code, http.StatusBadRequest)
		assert.Len(t, provider.terminated, 0)
	})
}
