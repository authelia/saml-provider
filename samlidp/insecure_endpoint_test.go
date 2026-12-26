// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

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

	"authelia.com/provider/saml"
)

func TestCheckServiceProviderEndpoint(t *testing.T) {
	idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}
	assert.NoError(t, idp.CheckServiceProviderEndpoint(context.Background(), "https://sp.example.com/acs"))
	assert.NoError(t, idp.CheckServiceProviderEndpoint(context.Background(), "http://localhost:8080/acs"))
	err := idp.CheckServiceProviderEndpoint(context.Background(), "http://sp.example.com/acs")
	assert.True(t, errors.Is(err, saml.ErrInsecureEndpoint), "error: %v", err)

	idpConfig(idp).AllowInsecureServiceProviderEndpoints = true
	assert.NoError(t, idp.CheckServiceProviderEndpoint(context.Background(), "http://sp.example.com/acs"))
	assert.NoError(t, idp.CheckServiceProviderEndpoint(context.Background(), "HTTP://sp.example.com/acs"))

	for _, location := range []string{"", "/acs", "//sp.example.com/acs", "http:///acs", "ftp://sp.example.com/acs", "http://%zz/"} {
		assert.True(t, errors.Is(idp.CheckServiceProviderEndpoint(context.Background(), location), saml.ErrInsecureEndpoint), "location %q", location)
	}
}

func TestCheckServiceProviderBackChannelEndpoint(t *testing.T) {
	testCases := []struct {
		name         string
		haveLocation string
		haveInsecure bool
		expected     bool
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
			idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, AllowInsecureServiceProviderEndpoints: tc.haveInsecure}}

			err := idp.CheckServiceProviderBackChannelEndpoint(context.Background(), tc.haveLocation)
			if tc.expected {
				assert.NoError(t, err)
			} else {
				assert.True(t, errors.Is(err, saml.ErrInsecureEndpoint), "error: %v", err)
			}
		})
	}
}

func TestIDPRefusesInsecureACS(t *testing.T) {
	test := insecureEndpointTestIDP(t, insecureACS)

	testCases := []struct {
		name string
		have string
	}{
		{name: "ByURL", have: `AssertionConsumerServiceURL="http://sp.example.com/saml2/acs"`},
		{name: "ByIndex", have: `AssertionConsumerServiceIndex="1"`},
		{name: "Default", have: ``},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := hardeningValidate(test, insecureEndpointRequest(tc.have))
			assert.True(t, errors.Is(err, saml.ErrInsecureEndpoint), "error: %v", err)
			assert.True(t, req.acsEndpoint == nil, "an insecure endpoint must not be selected")
			assert.True(t, req.WriteErrorResponse(httptest.NewRecorder(), saml.ErrServerError) != nil)
		})
	}
}

func TestIDPAllowsInsecureACSWhenEnabled(t *testing.T) {
	test := insecureEndpointTestIDP(t, insecureACS)
	test.Config().AllowInsecureServiceProviderEndpoints = true

	testCases := []struct {
		name string
		have string
	}{
		{name: "ByURL", have: `AssertionConsumerServiceURL="http://sp.example.com/saml2/acs"`},
		{name: "ByIndex", have: `AssertionConsumerServiceIndex="1"`},
		{name: "Default", have: ``},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := hardeningValidate(test, insecureEndpointRequest(tc.have))
			require.NoError(t, err)
			assert.Equal(t, req.acsEndpoint.Location, insecureACS.Location)
		})
	}
}

func TestIDPAllowsLoopbackACS(t *testing.T) {
	loopback := saml.IndexedEndpoint{Binding: saml.HTTPPostBinding, Location: "http://localhost:8080/saml2/acs", Index: 1}
	test := insecureEndpointTestIDP(t, loopback)

	req, err := hardeningValidate(test, insecureEndpointRequest(`AssertionConsumerServiceURL="http://localhost:8080/saml2/acs"`))
	require.NoError(t, err)
	assert.Equal(t, req.acsEndpoint.Location, loopback.Location)
}

func TestIDPMixedACSEndpoints(t *testing.T) {
	isDefault := true
	defaultInsecure := insecureACS
	defaultInsecure.IsDefault = &isDefault
	test := insecureEndpointTestIDP(t, defaultInsecure, secureACS)

	t.Run("SecureURL", func(t *testing.T) {
		req, err := hardeningValidate(test, insecureEndpointRequest(`AssertionConsumerServiceURL="https://sp.example.com/saml2/acs"`))
		require.NoError(t, err)
		assert.Equal(t, req.acsEndpoint.Location, secureACS.Location)
	})

	t.Run("SecureIndex", func(t *testing.T) {
		req, err := hardeningValidate(test, insecureEndpointRequest(`AssertionConsumerServiceIndex="2"`))
		require.NoError(t, err)
		assert.Equal(t, req.acsEndpoint.Location, secureACS.Location)
	})

	t.Run("Default", func(t *testing.T) {
		req, err := hardeningValidate(test, insecureEndpointRequest(``))
		require.NoError(t, err)
		assert.Equal(t, req.acsEndpoint.Location, secureACS.Location)
	})

	t.Run("InsecureURL", func(t *testing.T) {
		req, err := hardeningValidate(test, insecureEndpointRequest(`AssertionConsumerServiceURL="http://sp.example.com/saml2/acs"`))
		assert.True(t, errors.Is(err, saml.ErrInsecureEndpoint), "error: %v", err)
		assert.Nil(t, req.acsEndpoint)
	})

	t.Run("InsecureIndex", func(t *testing.T) {
		req, err := hardeningValidate(test, insecureEndpointRequest(`AssertionConsumerServiceIndex="1"`))
		assert.True(t, errors.Is(err, saml.ErrInsecureEndpoint), "error: %v", err)
		assert.Nil(t, req.acsEndpoint)
	})

	t.Run("EnabledDefault", func(t *testing.T) {
		test.Config().AllowInsecureServiceProviderEndpoints = true

		t.Cleanup(func() { test.Config().AllowInsecureServiceProviderEndpoints = false })

		req, err := hardeningValidate(test, insecureEndpointRequest(``))
		require.NoError(t, err)
		assert.Equal(t, req.acsEndpoint.Location, insecureACS.Location)
	})
}

func TestIDPServeSSORefusesInsecureACS(t *testing.T) {
	test := insecureEndpointTestIDP(t, insecureACS)
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session {
			assert.Fail(t, "request must be rejected before the session is looked up")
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
	session := func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session {
		return &saml.Session{ID: "f00df00df00d", NameID: "alice", UserName: "alice"}
	}

	t.Run("Refused", func(t *testing.T) {
		test := insecureEndpointTestIDP(t, insecureACS)
		useSessionProvider(&test.IDP, &mockSessionProvider{GetSessionFunc: session})
		test.Config().AssertionMaker = refusingAssertionMaker{t}

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/services/sp/whoami", nil)
		test.IDP.ServeIDPInitiated(w, r, IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String(), RelayState: "relay"})
		assert.Equal(t, w.Code, http.StatusInternalServerError)
		assert.False(t, strings.Contains(w.Body.String(), "SAMLResponse"))
	})

	t.Run("SecureEndpointChosen", func(t *testing.T) {
		test := insecureEndpointTestIDP(t, insecureACS, secureACS)
		useSessionProvider(&test.IDP, &mockSessionProvider{GetSessionFunc: session})

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/services/sp/whoami", nil)
		test.IDP.ServeIDPInitiated(w, r, IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String(), RelayState: "relay"})
		assert.Equal(t, w.Code, http.StatusOK)
		assert.Contains(t, w.Body.String(), `action="https://sp.example.com/saml2/acs"`)
	})

	t.Run("Enabled", func(t *testing.T) {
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
	req.acsEndpoint = &insecureACS

	_, err := req.PostBinding()
	assert.True(t, errors.Is(err, saml.ErrInsecureEndpoint), "error: %v", err)
	assert.True(t, req.responseEl == nil, "no response must be made for an insecure endpoint")

	w := httptest.NewRecorder()
	err = req.WriteErrorResponse(w, saml.ErrServerError)
	assert.True(t, errors.Is(err, saml.ErrInsecureEndpoint), "error: %v", err)
	assert.Equal(t, w.Body.Len(), 0)
}

func insecureEndpointTestIDP(t *testing.T, acs ...saml.IndexedEndpoint) *IdentityProviderTest {
	t.Helper()
	test := NewIdentityProviderTest(t, applyKey)
	metadata := test.SP.Metadata(context.Background())
	metadata.SPSSODescriptors[0].AssertionConsumerServices = acs
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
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

func (m refusingAssertionMaker) MakeAssertion(context.Context, *AuthnRequest, *saml.Session) error {
	assert.Fail(m.t, "no assertion must be made for an insecure endpoint")
	return errors.New("refused")
}
