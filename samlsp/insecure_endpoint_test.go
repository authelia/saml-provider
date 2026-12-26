// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestServiceProviderInsecureIdentityProviderEndpoint(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		allow    bool
		expected bool
	}{
		// SAMLProf §4.1.3.3, §4.4.3.1, §4.4.3.4.
		{name: "ShouldUseHTTPS", have: "https://idp.example.com/saml", expected: true},
		{name: "ShouldUseHTTPOnLoopback", have: "http://localhost:8080/saml", expected: true},
		{name: "ShouldNotUseHTTP", have: "http://idp.example.com/saml"},
		{name: "ShouldUseHTTPWhenAllowed", have: "http://idp.example.com/saml", allow: true, expected: true},
		{name: "ShouldNotUseOtherSchemeWhenAllowed", have: "javascript:alert(1)", allow: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp := NewIdentityProviderTest(t, applyKey).SP
			spConfig(&sp).AllowInsecureIdentityProviderEndpoints = tc.allow
			spStore(&sp).IDPMetadata = insecureEndpointMetadata(spStore(&sp).IDPMetadata, tc.have)

			sendTestCases := []struct {
				name string
				have func() error
			}{
				{"AuthnRequestRedirect", func() error { _, err := spRedirectAuthenticationRequest(context.Background(), &sp, ""); return err }},
				{"AuthnRequestPOST", func() error { _, err := spPostAuthenticationRequest(context.Background(), &sp, ""); return err }},
				{"AuthnRequest", func() error {
					_, err := sp.MakeAuthenticationRequest(context.Background(), tc.have, saml.HTTPPostBinding, saml.HTTPPostBinding)
					return err
				}},
				{"LogoutRequestRedirect", func() error {
					_, err := spRedirectLogoutRequest(context.Background(), &sp, "alice", "")
					return err
				}},
				{"LogoutRequestPOST", func() error { _, err := spPostLogoutRequest(context.Background(), &sp, "alice", ""); return err }},
				{"LogoutRequest", func() error { _, err := sp.MakeLogoutRequest(context.Background(), tc.have, "alice"); return err }},
				{"LogoutResponseRedirect", func() error { _, err := spRedirectLogoutResponse(context.Background(), &sp, "id-1", ""); return err }},
				{"LogoutResponsePOST", func() error { _, err := spPostLogoutResponse(context.Background(), &sp, "id-1", ""); return err }},
				{"LogoutResponse", func() error { _, err := sp.MakeLogoutResponse(context.Background(), tc.have, "id-1"); return err }},
			}

			for _, sub := range sendTestCases {
				t.Run(sub.name, func(t *testing.T) {
					err := sub.have()

					if !tc.expected {
						assert.ErrorIs(t, err, saml.ErrInsecureEndpoint)

						return
					}

					assert.NoError(t, err)
				})
			}

			location := tc.have
			if !tc.expected {
				location = ""
			}

			assert.Equal(t, location, sp.GetSSOBindingLocation(context.Background(), saml.HTTPRedirectBinding))
			assert.Equal(t, location, sp.GetSLOBindingLocation(context.Background(), saml.HTTPRedirectBinding))
		})
	}
}

func TestServiceProviderPassesOverInsecureEndpoint(t *testing.T) {
	sp := NewIdentityProviderTest(t, applyKey).SP
	spStore(&sp).IDPMetadata = insecureEndpointMetadata(spStore(&sp).IDPMetadata, "http://idp.example.com/saml")

	descriptor := &spStore(&sp).IDPMetadata.IDPSSODescriptors[0]
	descriptor.SingleLogoutServices = append(descriptor.SingleLogoutServices, saml.Endpoint{Binding: saml.HTTPRedirectBinding, Location: "https://idp.example.com/slo"})

	request, err := spRedirectLogoutRequest(context.Background(), &sp, "alice", "")
	require.NoError(t, err)
	assert.Equal(t, "https", request.Scheme)

	binding, location := sp.logoutResponseEndpoint(context.Background(), saml.HTTPPostBinding, saml.HTTPRedirectBinding)
	assert.Equal(t, saml.HTTPRedirectBinding, binding)
	assert.Equal(t, "https://idp.example.com/slo", location)
}

func TestServiceProviderLogoutResponseLocation(t *testing.T) {
	testCases := []struct {
		name     string
		have     saml.Endpoint
		expected string
	}{
		// SAMLMeta §2.2.2, SAMLProf §4.4.3.4.
		{
			name:     "ShouldUseSecureResponseLocation",
			have:     saml.Endpoint{Binding: saml.HTTPRedirectBinding, Location: "http://idp.example.com/slo", ResponseLocation: "https://idp.example.com/slo/response"},
			expected: "https://idp.example.com/slo/response",
		},
		{
			name: "ShouldNotUseInsecureResponseLocation",
			have: saml.Endpoint{Binding: saml.HTTPRedirectBinding, Location: "https://idp.example.com/slo", ResponseLocation: "http://idp.example.com/slo/response"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp := NewIdentityProviderTest(t, applyKey).SP
			spStore(&sp).IDPMetadata = insecureEndpointMetadata(spStore(&sp).IDPMetadata, "https://idp.example.com/saml")
			spStore(&sp).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = []saml.Endpoint{tc.have}

			_, location := sp.logoutResponseEndpoint(context.Background(), saml.HTTPRedirectBinding)
			assert.Equal(t, tc.expected, location)

			current, err := sp.withCurrentIDPMetadata(context.Background())
			require.NoError(t, err)

			request := &receivedLogoutRequest{sp: current, binding: saml.HTTPRedirectBinding, request: saml.LogoutRequest{ID: "id-1"}}
			w := httptest.NewRecorder()
			answer := request.writeResponse(w, httptest.NewRequest(http.MethodGet, "/saml/slo", nil), saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}})

			response, err := spRedirectLogoutResponse(context.Background(), &sp, "id-1", "")

			if tc.expected == "" {
				assert.ErrorIs(t, err, saml.ErrInsecureEndpoint)
				assert.ErrorIs(t, answer, saml.ErrInsecureEndpoint)

				return
			}

			require.NoError(t, err)
			require.NoError(t, answer)
			assert.Equal(t, tc.expected, response.Scheme+"://"+response.Host+response.Path)
			assert.True(t, strings.HasPrefix(w.Header().Get("Location"), tc.expected+"?"))
		})
	}
}

func insecureEndpointMetadata(metadata *saml.EntityDescriptor, location string) *saml.EntityDescriptor {
	endpoints := []saml.Endpoint{
		{Binding: saml.HTTPRedirectBinding, Location: location},
		{Binding: saml.HTTPPostBinding, Location: location},
	}

	changed := *metadata
	changed.IDPSSODescriptors = []saml.IDPSSODescriptor{metadata.IDPSSODescriptors[0]}
	changed.IDPSSODescriptors[0].SingleSignOnServices = endpoints
	changed.IDPSSODescriptors[0].SingleLogoutServices = endpoints

	return &changed
}
