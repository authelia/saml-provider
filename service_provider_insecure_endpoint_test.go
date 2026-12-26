// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

			for message, send := range map[string]func() error{
				"AuthnRequest Redirect": func() error { _, err := sp.makeRedirectAuthenticationRequest(context.Background(), ""); return err },
				"AuthnRequest POST":     func() error { _, err := sp.makePostAuthenticationRequest(context.Background(), ""); return err },
				"AuthnRequest": func() error {
					_, err := sp.MakeAuthenticationRequest(context.Background(), tc.have, HTTPPostBinding, HTTPPostBinding)
					return err
				},
				"LogoutRequest Redirect": func() error {
					_, err := sp.makeRedirectLogoutRequest(context.Background(), "alice", "")
					return err
				},
				"LogoutRequest POST":      func() error { _, err := sp.makePostLogoutRequest(context.Background(), "alice", ""); return err },
				"LogoutRequest":           func() error { _, err := sp.MakeLogoutRequest(context.Background(), tc.have, "alice"); return err },
				"LogoutResponse Redirect": func() error { _, err := sp.makeRedirectLogoutResponse(context.Background(), "id-1", ""); return err },
				"LogoutResponse POST":     func() error { _, err := sp.makePostLogoutResponse(context.Background(), "id-1", ""); return err },
				"LogoutResponse":          func() error { _, err := sp.MakeLogoutResponse(context.Background(), tc.have, "id-1"); return err },
			} {
				err := send()

				if !tc.expected {
					assert.ErrorIs(t, err, ErrInsecureEndpoint, message)

					continue
				}

				assert.NoError(t, err, message)
			}

			location := tc.have
			if !tc.expected {
				location = ""
			}

			assert.Equal(t, location, sp.GetSSOBindingLocation(context.Background(), HTTPRedirectBinding))
			assert.Equal(t, location, sp.GetSLOBindingLocation(context.Background(), HTTPRedirectBinding))
		})
	}
}

func TestServiceProviderPassesOverInsecureEndpoint(t *testing.T) {
	sp := NewIdentityProviderTest(t, applyKey).SP
	spStore(&sp).IDPMetadata = insecureEndpointMetadata(spStore(&sp).IDPMetadata, "http://idp.example.com/saml")

	descriptor := &spStore(&sp).IDPMetadata.IDPSSODescriptors[0]
	descriptor.SingleLogoutServices = append(descriptor.SingleLogoutServices, Endpoint{Binding: HTTPRedirectBinding, Location: "https://idp.example.com/slo"})

	request, err := sp.makeRedirectLogoutRequest(context.Background(), "alice", "")
	require.NoError(t, err)
	assert.Equal(t, "https", request.Scheme)

	binding, location := sp.logoutResponseEndpoint(context.Background(), HTTPPostBinding, HTTPRedirectBinding)
	assert.Equal(t, HTTPRedirectBinding, binding)
	assert.Equal(t, "https://idp.example.com/slo", location)
}

func TestServiceProviderLogoutResponseLocation(t *testing.T) {
	testCases := []struct {
		name     string
		have     Endpoint
		expected string
	}{
		// SAMLMeta §2.2.2, SAMLProf §4.4.3.4.
		{
			name:     "ShouldUseSecureResponseLocation",
			have:     Endpoint{Binding: HTTPRedirectBinding, Location: "http://idp.example.com/slo", ResponseLocation: "https://idp.example.com/slo/response"},
			expected: "https://idp.example.com/slo/response",
		},
		{
			name: "ShouldNotUseInsecureResponseLocation",
			have: Endpoint{Binding: HTTPRedirectBinding, Location: "https://idp.example.com/slo", ResponseLocation: "http://idp.example.com/slo/response"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp := NewIdentityProviderTest(t, applyKey).SP
			spStore(&sp).IDPMetadata = insecureEndpointMetadata(spStore(&sp).IDPMetadata, "https://idp.example.com/saml")
			spStore(&sp).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = []Endpoint{tc.have}

			_, location := sp.logoutResponseEndpoint(context.Background(), HTTPRedirectBinding)
			assert.Equal(t, tc.expected, location)

			current, err := sp.withCurrentIDPMetadata(context.Background())
			require.NoError(t, err)

			request := &receivedLogoutRequest{sp: current, binding: HTTPRedirectBinding, request: LogoutRequest{ID: "id-1"}}
			w := httptest.NewRecorder()
			answer := request.writeResponse(w, httptest.NewRequest(http.MethodGet, "/saml/slo", nil), Status{StatusCode: StatusCode{Value: StatusSuccess}})

			response, err := sp.makeRedirectLogoutResponse(context.Background(), "id-1", "")

			if tc.expected == "" {
				assert.ErrorIs(t, err, ErrInsecureEndpoint)
				assert.ErrorIs(t, answer, ErrInsecureEndpoint)

				return
			}

			require.NoError(t, err)
			require.NoError(t, answer)
			assert.Equal(t, tc.expected, response.Scheme+"://"+response.Host+response.Path)
			assert.True(t, strings.HasPrefix(w.Header().Get("Location"), tc.expected+"?"))
		})
	}
}

func insecureEndpointMetadata(metadata *EntityDescriptor, location string) *EntityDescriptor {
	endpoints := []Endpoint{
		{Binding: HTTPRedirectBinding, Location: location},
		{Binding: HTTPPostBinding, Location: location},
	}

	changed := *metadata
	changed.IDPSSODescriptors = []IDPSSODescriptor{metadata.IDPSSODescriptors[0]}
	changed.IDPSSODescriptors[0].SingleSignOnServices = endpoints
	changed.IDPSSODescriptors[0].SingleLogoutServices = endpoints

	return &changed
}
