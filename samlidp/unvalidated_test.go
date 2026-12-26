// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestIDPUnvalidatedAuthnRequestReturnsErrors(t *testing.T) {
	testCases := []struct {
		name     string
		haveCall func(*AuthnRequest) error
		haveReq  func(*IdentityProviderTest) *AuthnRequest
		expected string
	}{
		{"MakeAssertionElWithoutAnAssertion", func(req *AuthnRequest) error { return req.MakeAssertionEl() },
			unvalidatedAuthnRequest, "call MakeAssertion first"},
		{"MakeResponseWithoutAnAssertion", func(req *AuthnRequest) error { return req.MakeResponse() },
			unvalidatedAuthnRequest, "call Validate first"},
		{"MakeResponseWithoutAnEndpoint", func(req *AuthnRequest) error { return req.MakeResponse() },
			func(test *IdentityProviderTest) *AuthnRequest { return withAssertion(unvalidatedAuthnRequest(test)) }, "call Validate first"},
		{"PostBindingWithoutAnAssertion", func(req *AuthnRequest) error { _, err := req.PostBinding(); return err },
			unvalidatedAuthnRequest, "call Validate first"},
		{"PostBindingWithoutAnEndpoint", func(req *AuthnRequest) error { _, err := req.PostBinding(); return err },
			func(test *IdentityProviderTest) *AuthnRequest { return withAssertion(unvalidatedAuthnRequest(test)) }, "call Validate first"},
		{"WriteResponseWithoutAnAssertion", func(req *AuthnRequest) error { return req.WriteResponse(httptest.NewRecorder()) },
			unvalidatedAuthnRequest, "call Validate first"},
		{"WriteResponseWithoutAnEndpoint", func(req *AuthnRequest) error { return req.WriteResponse(httptest.NewRecorder()) },
			func(test *IdentityProviderTest) *AuthnRequest { return withAssertion(unvalidatedAuthnRequest(test)) }, "call Validate first"},
		{"MakeAssertionElWithAnEndpointAndNoAssertion", func(req *AuthnRequest) error { return req.MakeAssertionEl() },
			func(test *IdentityProviderTest) *AuthnRequest {
				req := unvalidatedAuthnRequest(test)
				req.acsEndpoint = &saml.IndexedEndpoint{Binding: saml.HTTPPostBinding, Location: "https://sp.example.com/saml2/acs"}

				return req
			}, "call MakeAssertion first"},
		{"MakeResponseWithAnEndpointAndNoAssertion", func(req *AuthnRequest) error { return req.MakeResponse() },
			func(test *IdentityProviderTest) *AuthnRequest {
				req := unvalidatedAuthnRequest(test)
				req.acsEndpoint = &saml.IndexedEndpoint{Binding: saml.HTTPPostBinding, Location: "https://sp.example.com/saml2/acs"}

				return req
			}, "call MakeAssertion first"},
		{"CheckReplayWithoutAnIssuer", func(req *AuthnRequest) error { return req.CheckReplay() },
			unvalidatedAuthnRequest, "call Validate first"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			req := tc.haveReq(test)

			require.NotPanics(t, func() {
				assert.ErrorContains(t, tc.haveCall(req), tc.expected)
			})
			assert.Nil(t, req.responseEl)
		})
	}
}

func TestIDPPostBindingChecksBindingBeforeSigning(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	req := withAssertion(unvalidatedAuthnRequest(test))
	req.acsEndpoint = &saml.IndexedEndpoint{Binding: saml.HTTPRedirectBinding, Location: "https://sp.example.com/saml2/acs"}

	require.NotPanics(t, func() {
		_, err := req.PostBinding()
		assert.ErrorContains(t, err, "unsupported binding "+saml.HTTPRedirectBinding)
	})

	assert.Nil(t, req.assertionEl)
	assert.Nil(t, req.responseEl)
	assert.Nil(t, req.Assertion.Signature)
}

func TestIDPUnvalidatedLogoutRequestReturnsErrors(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	status := saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}

	testCases := []struct {
		name string
		have *LogoutRequest
	}{
		{name: "NoServiceProvider", have: &LogoutRequest{IDP: &test.IDP, HTTPRequest: httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/slo", nil), Now: testNow()}},
		{name: "NoEndpoint", have: &LogoutRequest{
			IDP: &test.IDP, HTTPRequest: httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/slo", nil), Now: testNow(),
			serviceProviderMetadata: test.SP.Metadata(context.Background()),
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()

			require.NotPanics(t, func() {
				assert.ErrorContains(t, tc.have.WriteResponse(w, status), "call Validate first")
			})

			assert.Empty(t, w.Body.String())
			assert.Empty(t, w.Header())
		})
	}
}

func unvalidatedAuthnRequest(test *IdentityProviderTest) *AuthnRequest {
	metadata := test.SP.Metadata(context.Background())

	return &AuthnRequest{
		IDP:                     &test.IDP,
		HTTPRequest:             httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", nil),
		Now:                     testNow(),
		serviceProviderMetadata: metadata,
		spSSODescriptor:         &metadata.SPSSODescriptors[0],
	}
}

func withAssertion(req *AuthnRequest) *AuthnRequest {
	req.Session = &saml.Session{ID: "f00df00df00d", NameID: "alice"}
	req.Assertion = &saml.Assertion{ID: "id-1", IssueInstant: saml.RelaxedTime{Time: req.Now}, Issuer: saml.Issuer{Value: req.IDP.entityID(samlcore.RequestContext(req.HTTPRequest))}}

	return req
}
