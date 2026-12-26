// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
)

func TestIdpAuthnRequestReturnsWhatEachStageMade(t *testing.T) {
	testCases := []struct {
		name     string
		have     int
		expected []bool
	}{
		{
			name:     "ShouldReturnNothingBeforeValidate",
			have:     0,
			expected: []bool{false, false, false, false, false},
		},
		{
			name:     "ShouldReturnRequesterAfterValidate",
			have:     1,
			expected: []bool{true, true, true, false, false},
		},
		{
			name:     "ShouldReturnAssertionElementAfterMakeAssertionEl",
			have:     2,
			expected: []bool{true, true, true, true, false},
		},
		{
			name:     "ShouldReturnResponseAfterMakeResponse",
			have:     3,
			expected: []bool{true, true, true, true, true},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			req := &AuthnRequest{
				Now:           testNow(),
				IDP:           &test.IDP,
				RequestBuffer: golden.Get(t, "TestIDPMakeResponse_request_buffer"),
			}
			req.HTTPRequest, _ = http.NewRequest(http.MethodPost, "http://idp.example.com/saml/sso", nil)

			stages := []func() error{
				req.Validate,
				func() error {
					if err := (DefaultAssertionMaker{}).MakeAssertion(context.Background(), req, &saml.Session{ID: "f00df00df00d", NameID: "alice", UserName: "alice"}); err != nil {
						return err
					}

					return req.MakeAssertionEl()
				},
				req.MakeResponse,
			}

			for _, stage := range stages[:tc.have] {
				require.NoError(t, stage())
			}

			assert.Equal(t, tc.expected, []bool{
				req.ServiceProviderMetadata() != nil,
				req.SPSSODescriptor() != nil,
				req.ACSEndpoint() != nil,
				req.AssertionEl() != nil,
				req.ResponseEl() != nil,
			})
			assert.Equal(t, tc.expected[2], req.Respondable())
		})
	}
}

func TestIdpAuthnRequestWithoutValidateIsNotAnswered(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(req *AuthnRequest) error
		expected error
	}{
		{
			name:     "ShouldNotMakeResponse",
			have:     func(req *AuthnRequest) error { return req.MakeResponse() },
			expected: errNoACSEndpoint,
		},
		{
			name: "ShouldNotMakeForm",
			have: func(req *AuthnRequest) error {
				_, err := req.PostBinding()

				return err
			},
			expected: errNoACSEndpoint,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			req := &AuthnRequest{
				Now:           testNow(),
				IDP:           &test.IDP,
				RequestBuffer: golden.Get(t, "TestIDPMakeResponse_request_buffer"),
				Assertion:     &saml.Assertion{},
			}
			req.HTTPRequest, _ = http.NewRequest(http.MethodPost, "http://idp.example.com/saml/sso", nil)

			assert.ErrorIs(t, tc.have(req), tc.expected)
			assert.Nil(t, req.ResponseEl())
		})
	}
}

func TestIdpRequestEndpointIsACopy(t *testing.T) {
	acs := &saml.IndexedEndpoint{Binding: saml.HTTPPostBinding, Location: "https://sp.example.com/acs", ResponseLocation: new("https://sp.example.com/response"), Index: 1, IsDefault: new(true)}
	front := &saml.Endpoint{Binding: saml.HTTPPostBinding, Location: "https://sp.example.com/in", ResponseLocation: "https://sp.example.com/out"}

	testCases := []struct {
		name     string
		have     func() any
		change   func(endpoint any)
		expected any
	}{
		{
			name: "ShouldCopyACSEndpoint",
			have: func() any { return (&AuthnRequest{acsEndpoint: acs}).ACSEndpoint() },
			change: func(endpoint any) {
				e := endpoint.(*saml.IndexedEndpoint)
				e.Location, *e.ResponseLocation, *e.IsDefault = "https://evil.example.com", "https://evil.example.com", false
			},
			expected: &saml.IndexedEndpoint{Binding: saml.HTTPPostBinding, Location: "https://sp.example.com/acs", ResponseLocation: new("https://sp.example.com/response"), Index: 1, IsDefault: new(true)},
		},
		{
			name:     "ShouldCopySLOEndpoint",
			have:     func() any { return (&LogoutRequest{sloEndpoint: front}).SLOEndpoint() },
			change:   func(endpoint any) { *endpoint.(*saml.Endpoint) = saml.Endpoint{Location: "https://evil.example.com"} },
			expected: &saml.Endpoint{Binding: saml.HTTPPostBinding, Location: "https://sp.example.com/in", ResponseLocation: "https://sp.example.com/out"},
		},
		{
			name:     "ShouldCopyResponseEndpoint",
			have:     func() any { return (&ManageNameIDRequest{responseEndpoint: front}).ResponseEndpoint() },
			change:   func(endpoint any) { *endpoint.(*saml.Endpoint) = saml.Endpoint{Location: "https://evil.example.com"} },
			expected: &saml.Endpoint{Binding: saml.HTTPPostBinding, Location: "https://sp.example.com/in", ResponseLocation: "https://sp.example.com/out"},
		},
		{
			name:     "ShouldReturnNoACSEndpointBeforeValidate",
			have:     func() any { return (&AuthnRequest{}).ACSEndpoint() },
			expected: (*saml.IndexedEndpoint)(nil),
		},
		{
			name:     "ShouldReturnNoSLOEndpointBeforeValidate",
			have:     func() any { return (&LogoutRequest{}).SLOEndpoint() },
			expected: (*saml.Endpoint)(nil),
		},
		{
			name:     "ShouldReturnNoResponseEndpointBeforeValidate",
			have:     func() any { return (&ManageNameIDRequest{}).ResponseEndpoint() },
			expected: (*saml.Endpoint)(nil),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.change != nil {
				tc.change(tc.have())
			}

			assert.Equal(t, tc.expected, tc.have())
		})
	}
}
