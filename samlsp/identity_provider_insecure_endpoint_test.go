// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml"
)

func TestServeSLORefusesInsecureEndpoint(t *testing.T) {
	t.Run("location", func(t *testing.T) {
		test, provider := insecureLogoutTestIDP(t, saml.Endpoint{Binding: saml.HTTPRedirectBinding, Location: "http://sp.example.com/saml2/slo"})
		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		w := serveSLO(test, r)
		assert.Equal(t, w.Code, http.StatusBadRequest)
		assert.Equal(t, w.Header().Get("Location"), "")
		assert.Len(t, provider.terminated, 0)
	})

	t.Run("response location", func(t *testing.T) {
		test, provider := insecureLogoutTestIDP(t, saml.Endpoint{
			Binding:          saml.HTTPPostBinding,
			Location:         "https://sp.example.com/saml2/slo",
			ResponseLocation: "http://sp.example.com/saml2/slo-response",
		})
		r, _ := postLogoutRequest(t, &test.SP, nil)
		w := serveSLO(test, r)
		assert.Equal(t, w.Code, http.StatusBadRequest)
		assert.False(t, strings.Contains(w.Body.String(), "SAMLResponse"))
		assert.Len(t, provider.terminated, 0)
	})

	t.Run("secure response location", func(t *testing.T) {
		test, _ := insecureLogoutTestIDP(t, saml.Endpoint{
			Binding:          saml.HTTPRedirectBinding,
			Location:         "http://sp.example.com/saml2/slo",
			ResponseLocation: "https://sp.example.com/saml2/slo-response",
		})
		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		location, _ := redirectedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, location.Scheme, "https")
	})

	t.Run("secure endpoint chosen", func(t *testing.T) {
		test, _ := insecureLogoutTestIDP(t,
			saml.Endpoint{Binding: saml.HTTPRedirectBinding, Location: "http://sp.example.com/saml2/slo"},
			saml.Endpoint{Binding: saml.HTTPPostBinding, Location: "https://sp.example.com/saml2/slo"},
		)
		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		_, _, response := postedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, response.Destination, "https://sp.example.com/saml2/slo")
	})

	t.Run("enabled", func(t *testing.T) {
		test, provider := insecureLogoutTestIDP(t, saml.Endpoint{Binding: saml.HTTPRedirectBinding, Location: "http://sp.example.com/saml2/slo"})
		test.Config().AllowInsecureServiceProviderEndpoints = true
		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		location, _ := redirectedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, location.Scheme, "http")
		assert.Len(t, provider.terminated, 1)
	})

	t.Run("loopback", func(t *testing.T) {
		test, _ := insecureLogoutTestIDP(t, saml.Endpoint{Binding: saml.HTTPRedirectBinding, Location: "http://127.0.0.1:8080/saml2/slo"})
		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		location, _ := redirectedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, location.Host, "127.0.0.1:8080")
	})
}

func insecureLogoutTestIDP(t *testing.T, slo ...saml.Endpoint) (*IdentityProviderTest, *logoutSessionProvider) {
	t.Helper()
	test, provider := logoutTestIDP(t)
	metadata := test.SP.Metadata(context.Background())
	metadata.SPSSODescriptors[0].SingleLogoutServices = slo
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) { return metadata, nil },
	}

	return test, provider
}
