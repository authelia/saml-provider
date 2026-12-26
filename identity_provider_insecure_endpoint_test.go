// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsSecureEndpointLocation(t *testing.T) {
	for _, tc := range []struct {
		location string
		secure   bool
	}{
		{"https://sp.example.com/saml2/acs", true},
		{"HTTPS://sp.example.com/saml2/acs", true},
		{"https://sp.example.com:8443/saml2/acs", true},
		{"http://sp.example.com/saml2/acs", false},
		{"HTTP://sp.example.com/saml2/acs", false},

		{"http://localhost/saml2/acs", true},
		{"http://LocalHost:8080/saml2/acs", true},
		{"http://sp.localhost:8080/saml2/acs", true},
		{"http://127.0.0.1/saml2/acs", true},
		{"http://127.10.20.30:8000/saml2/acs", true},
		{"http://[::1]:8000/saml2/acs", true},
		{"http://[::ffff:127.0.0.1]/saml2/acs", true},
		{"http://user@sp.example.com@localhost/saml2/acs", true},

		{"http://localhost.example.com/saml2/acs", false},
		{"http://127.0.0.1.example.com/saml2/acs", false},
		{"http://notlocalhost/saml2/acs", false},
		{"http://0.0.0.0/saml2/acs", false},
		{"http://[::]/saml2/acs", false},
		{"http://10.0.0.1/saml2/acs", false},

		{"", false},
		{"/saml2/acs", false},
		{"//sp.example.com/saml2/acs", false},
		{"https:///saml2/acs", false},
		{"https://:443/saml2/acs", false},
		{"https:sp.example.com/saml2/acs", false},
		{"ftp://sp.example.com/saml2/acs", false},
		{"javascript:alert(1)", false},
		{"https://sp.example.com/%zz", false},
		{"https://sp example.com/saml2/acs", false},
	} {
		t.Run(tc.location, func(t *testing.T) {
			assert.Equal(t, isSecureEndpointLocation(tc.location), tc.secure)
		})
	}
}

func TestCheckServiceProviderEndpoint(t *testing.T) {
	idp := &IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}}}
	assert.NoError(t, idp.CheckServiceProviderEndpoint(context.Background(), "https://sp.example.com/acs"))
	assert.NoError(t, idp.CheckServiceProviderEndpoint(context.Background(), "http://localhost:8080/acs"))
	err := idp.CheckServiceProviderEndpoint(context.Background(), "http://sp.example.com/acs")
	assert.True(t, errors.Is(err, ErrInsecureEndpoint), "error: %v", err)

	idpConfig(idp).AllowInsecureServiceProviderEndpoints = true
	assert.NoError(t, idp.CheckServiceProviderEndpoint(context.Background(), "http://sp.example.com/acs"))
	assert.NoError(t, idp.CheckServiceProviderEndpoint(context.Background(), "HTTP://sp.example.com/acs"))

	for _, location := range []string{"", "/acs", "//sp.example.com/acs", "http:///acs", "ftp://sp.example.com/acs", "http://%zz/"} {
		assert.True(t, errors.Is(idp.CheckServiceProviderEndpoint(context.Background(), location), ErrInsecureEndpoint), "location %q", location)
	}
}

func TestCheckServiceProviderBackChannelEndpoint(t *testing.T) {
	testCases := []struct {
		name     string
		location string
		insecure bool
		ok       bool
	}{
		{"ShouldAllowHTTPS", "https://sp.example.com/slo", false, true},
		{"ShouldAllowHTTPSLoopback", "https://127.0.0.1:8443/slo", false, true},
		{"ShouldRefuseHTTPLoopbackAddress", "http://127.0.0.1:8080/slo", false, false},
		{"ShouldRefuseHTTPLocalhost", "http://localhost:8080/slo", false, false},
		{"ShouldRefuseHTTP", "http://sp.example.com/slo", false, false},
		{"ShouldAllowHTTPLoopbackWithAllowInsecure", "http://127.0.0.1:8080/slo", true, true},
		{"ShouldAllowHTTPWithAllowInsecure", "http://sp.example.com/slo", true, true},
		{"ShouldRefuseRelative", "/slo", false, false},
		{"ShouldRefuseRelativeWithAllowInsecure", "/slo", true, false},
		{"ShouldRefuseSchemeRelativeWithAllowInsecure", "//sp.example.com/slo", true, false},
		{"ShouldRefuseNotHTTPWithAllowInsecure", "ftp://sp.example.com/slo", true, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idp := &IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}, AllowInsecureServiceProviderEndpoints: tc.insecure}}

			err := idp.CheckServiceProviderBackChannelEndpoint(context.Background(), tc.location)
			if tc.ok {
				assert.NoError(t, err)
			} else {
				assert.True(t, errors.Is(err, ErrInsecureEndpoint), "error: %v", err)
			}
		})
	}
}

func TestIDPRefusesInsecureACS(t *testing.T) {
	test := insecureEndpointTestIDP(t, insecureACS)

	for name, attrs := range map[string]string{
		"by url":   `AssertionConsumerServiceURL="http://sp.example.com/saml2/acs"`,
		"by index": `AssertionConsumerServiceIndex="1"`,
		"default":  ``,
	} {
		t.Run(name, func(t *testing.T) {
			req, err := hardeningValidate(test, insecureEndpointRequest(attrs))
			assert.True(t, errors.Is(err, ErrInsecureEndpoint), "error: %v", err)
			assert.True(t, req.ACSEndpoint == nil, "an insecure endpoint must not be selected")
			assert.True(t, req.WriteErrorResponse(httptest.NewRecorder(), ErrServerError) != nil)
		})
	}
}

func TestIDPAllowsInsecureACSWhenEnabled(t *testing.T) {
	test := insecureEndpointTestIDP(t, insecureACS)
	test.Config().AllowInsecureServiceProviderEndpoints = true

	for name, attrs := range map[string]string{
		"by url":   `AssertionConsumerServiceURL="http://sp.example.com/saml2/acs"`,
		"by index": `AssertionConsumerServiceIndex="1"`,
		"default":  ``,
	} {
		t.Run(name, func(t *testing.T) {
			req, err := hardeningValidate(test, insecureEndpointRequest(attrs))
			require.NoError(t, err)
			assert.Equal(t, req.ACSEndpoint.Location, insecureACS.Location)
		})
	}
}

func TestIDPAllowsLoopbackACS(t *testing.T) {
	loopback := IndexedEndpoint{Binding: HTTPPostBinding, Location: "http://localhost:8080/saml2/acs", Index: 1}
	test := insecureEndpointTestIDP(t, loopback)

	req, err := hardeningValidate(test, insecureEndpointRequest(`AssertionConsumerServiceURL="http://localhost:8080/saml2/acs"`))
	require.NoError(t, err)
	assert.Equal(t, req.ACSEndpoint.Location, loopback.Location)
}

func TestIDPMixedACSEndpoints(t *testing.T) {
	isDefault := true
	defaultInsecure := insecureACS
	defaultInsecure.IsDefault = &isDefault
	test := insecureEndpointTestIDP(t, defaultInsecure, secureACS)

	t.Run("secure url", func(t *testing.T) {
		req, err := hardeningValidate(test, insecureEndpointRequest(`AssertionConsumerServiceURL="https://sp.example.com/saml2/acs"`))
		require.NoError(t, err)
		assert.Equal(t, req.ACSEndpoint.Location, secureACS.Location)
	})

	t.Run("secure index", func(t *testing.T) {
		req, err := hardeningValidate(test, insecureEndpointRequest(`AssertionConsumerServiceIndex="2"`))
		require.NoError(t, err)
		assert.Equal(t, req.ACSEndpoint.Location, secureACS.Location)
	})

	t.Run("default", func(t *testing.T) {
		req, err := hardeningValidate(test, insecureEndpointRequest(``))
		require.NoError(t, err)
		assert.Equal(t, req.ACSEndpoint.Location, secureACS.Location)
	})

	t.Run("insecure url", func(t *testing.T) {
		req, err := hardeningValidate(test, insecureEndpointRequest(`AssertionConsumerServiceURL="http://sp.example.com/saml2/acs"`))
		assert.True(t, errors.Is(err, ErrInsecureEndpoint), "error: %v", err)
		assert.Nil(t, req.ACSEndpoint)
	})

	t.Run("insecure index", func(t *testing.T) {
		req, err := hardeningValidate(test, insecureEndpointRequest(`AssertionConsumerServiceIndex="1"`))
		assert.True(t, errors.Is(err, ErrInsecureEndpoint), "error: %v", err)
		assert.Nil(t, req.ACSEndpoint)
	})

	t.Run("enabled default", func(t *testing.T) {
		test.Config().AllowInsecureServiceProviderEndpoints = true

		t.Cleanup(func() { test.Config().AllowInsecureServiceProviderEndpoints = false })

		req, err := hardeningValidate(test, insecureEndpointRequest(``))
		require.NoError(t, err)
		assert.Equal(t, req.ACSEndpoint.Location, insecureACS.Location)
	})
}

func TestIDPServeSSORefusesInsecureACS(t *testing.T) {
	test := insecureEndpointTestIDP(t, insecureACS)
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session {
			t.Error("request must be rejected before the session is looked up")
			return nil
		},
	}
	test.Config().AssertionMaker = refusingAssertionMaker{t}

	request := insecureEndpointRequest(`AssertionConsumerServiceURL="http://sp.example.com/saml2/acs"`)
	body := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(request)}}.Encode()
	r := httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	test.IDP.ServeSSO(w, r)

	assert.Equal(t, w.Code, http.StatusBadRequest)
	assert.False(t, strings.Contains(w.Body.String(), "SAMLResponse"))
	assert.False(t, strings.Contains(w.Body.String(), "http://sp.example.com"))
}

func TestIDPServeIDPInitiatedRefusesInsecureACS(t *testing.T) {
	session := func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session {
		return &Session{ID: "f00df00df00d", NameID: "alice", UserName: "alice"}
	}

	t.Run("refused", func(t *testing.T) {
		test := insecureEndpointTestIDP(t, insecureACS)
		useSessionProvider(&test.IDP, &mockSessionProvider{GetSessionFunc: session})
		test.Config().AssertionMaker = refusingAssertionMaker{t}

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/services/sp/whoami", nil)
		test.IDP.ServeIDPInitiated(w, r, IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String(), RelayState: "relay"})
		assert.Equal(t, w.Code, http.StatusInternalServerError)
		assert.False(t, strings.Contains(w.Body.String(), "SAMLResponse"))
	})

	t.Run("secure endpoint chosen", func(t *testing.T) {
		test := insecureEndpointTestIDP(t, insecureACS, secureACS)
		useSessionProvider(&test.IDP, &mockSessionProvider{GetSessionFunc: session})

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/services/sp/whoami", nil)
		test.IDP.ServeIDPInitiated(w, r, IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String(), RelayState: "relay"})
		assert.Equal(t, w.Code, http.StatusOK)
		assert.Contains(t, w.Body.String(), `action="https://sp.example.com/saml2/acs"`)
	})

	t.Run("enabled", func(t *testing.T) {
		test := insecureEndpointTestIDP(t, insecureACS)
		test.Config().AllowInsecureServiceProviderEndpoints = true
		useSessionProvider(&test.IDP, &mockSessionProvider{GetSessionFunc: session})

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/services/sp/whoami", nil)
		test.IDP.ServeIDPInitiated(w, r, IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String(), RelayState: "relay"})
		assert.Equal(t, w.Code, http.StatusOK)
		assert.Contains(t, w.Body.String(), `action="http://sp.example.com/saml2/acs"`)
	})
}

func TestIDPPostBindingRefusesInsecureACS(t *testing.T) {
	_, req := errorResponseRequest(t)
	req.ACSEndpoint = &insecureACS

	_, err := req.PostBinding()
	assert.True(t, errors.Is(err, ErrInsecureEndpoint), "error: %v", err)
	assert.True(t, req.ResponseEl == nil, "no response must be made for an insecure endpoint")

	w := httptest.NewRecorder()
	err = req.WriteErrorResponse(w, ErrServerError)
	assert.True(t, errors.Is(err, ErrInsecureEndpoint), "error: %v", err)
	assert.Equal(t, w.Body.Len(), 0)
}

func TestServeSLORefusesInsecureEndpoint(t *testing.T) {
	t.Run("location", func(t *testing.T) {
		test, provider := insecureLogoutTestIDP(t, Endpoint{Binding: HTTPRedirectBinding, Location: "http://sp.example.com/saml2/slo"})
		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		w := serveSLO(test, r)
		assert.Equal(t, w.Code, http.StatusBadRequest)
		assert.Equal(t, w.Header().Get("Location"), "")
		assert.Len(t, provider.terminated, 0)
	})

	t.Run("response location", func(t *testing.T) {
		test, provider := insecureLogoutTestIDP(t, Endpoint{
			Binding:          HTTPPostBinding,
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
		test, _ := insecureLogoutTestIDP(t, Endpoint{
			Binding:          HTTPRedirectBinding,
			Location:         "http://sp.example.com/saml2/slo",
			ResponseLocation: "https://sp.example.com/saml2/slo-response",
		})
		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		location, _ := redirectedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, location.Scheme, "https")
	})

	t.Run("secure endpoint chosen", func(t *testing.T) {
		test, _ := insecureLogoutTestIDP(t,
			Endpoint{Binding: HTTPRedirectBinding, Location: "http://sp.example.com/saml2/slo"},
			Endpoint{Binding: HTTPPostBinding, Location: "https://sp.example.com/saml2/slo"},
		)
		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		_, _, response := postedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, response.Destination, "https://sp.example.com/saml2/slo")
	})

	t.Run("enabled", func(t *testing.T) {
		test, provider := insecureLogoutTestIDP(t, Endpoint{Binding: HTTPRedirectBinding, Location: "http://sp.example.com/saml2/slo"})
		test.Config().AllowInsecureServiceProviderEndpoints = true
		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		location, _ := redirectedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, location.Scheme, "http")
		assert.Len(t, provider.terminated, 1)
	})

	t.Run("loopback", func(t *testing.T) {
		test, _ := insecureLogoutTestIDP(t, Endpoint{Binding: HTTPRedirectBinding, Location: "http://127.0.0.1:8080/saml2/slo"})
		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		location, _ := redirectedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, location.Host, "127.0.0.1:8080")
	})
}

func insecureEndpointTestIDP(t *testing.T, acs ...IndexedEndpoint) *IdentityProviderTest {
	t.Helper()
	test := NewIdentityProviderTest(t, applyKey)
	metadata := test.SP.Metadata(context.Background())
	metadata.SPSSODescriptors[0].AssertionConsumerServices = acs
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (RegisteredServiceProvider, error) {
			if serviceProviderID == spConfig(&test.SP).MetadataURL.String() {
				return metadata, nil
			}

			return nil, errors.New("unknown service provider")
		},
	}

	return test
}

func insecureEndpointRequest(acsAttrs string) []byte {
	return []byte(`<AuthnRequest xmlns="urn:oasis:names:tc:SAML:2.0:protocol" ` + acsAttrs + ` ` +
		`Destination="https://idp.example.com/saml/sso" ID="id-1" ` +
		`IssueInstant="` + testNow().UTC().Format(time.RFC3339) + `" Version="2.0">` + hardeningIssuer + `</AuthnRequest>`)
}

type refusingAssertionMaker struct{ t *testing.T }

func (m refusingAssertionMaker) MakeAssertion(context.Context, *IdpAuthnRequest, *Session) error {
	m.t.Error("no assertion must be made for an insecure endpoint")
	return errors.New("refused")
}

func insecureLogoutTestIDP(t *testing.T, slo ...Endpoint) (*IdentityProviderTest, *logoutSessionProvider) {
	t.Helper()
	test, provider := logoutTestIDP(t)
	metadata := test.SP.Metadata(context.Background())
	metadata.SPSSODescriptors[0].SingleLogoutServices = slo
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(context.Context, string) (RegisteredServiceProvider, error) { return metadata, nil },
	}

	return test, provider
}
