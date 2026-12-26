// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIDPUnvalidatedAuthnRequestReturnsErrors(t *testing.T) {
	testCases := []struct {
		name string
		call func(*IdpAuthnRequest) error
		req  func(*IdentityProviderTest) *IdpAuthnRequest
		err  string
	}{
		{"MakeAssertionEl without an assertion", func(req *IdpAuthnRequest) error { return req.MakeAssertionEl() },
			unvalidatedAuthnRequest, "call MakeAssertion first"},
		{"MakeResponse without an assertion", func(req *IdpAuthnRequest) error { return req.MakeResponse() },
			unvalidatedAuthnRequest, "call Validate first"},
		{"MakeResponse without an endpoint", func(req *IdpAuthnRequest) error { return req.MakeResponse() },
			func(test *IdentityProviderTest) *IdpAuthnRequest { return withAssertion(unvalidatedAuthnRequest(test)) }, "call Validate first"},
		{"PostBinding without an assertion", func(req *IdpAuthnRequest) error { _, err := req.PostBinding(); return err },
			unvalidatedAuthnRequest, "call Validate first"},
		{"PostBinding without an endpoint", func(req *IdpAuthnRequest) error { _, err := req.PostBinding(); return err },
			func(test *IdentityProviderTest) *IdpAuthnRequest { return withAssertion(unvalidatedAuthnRequest(test)) }, "call Validate first"},
		{"WriteResponse without an assertion", func(req *IdpAuthnRequest) error { return req.WriteResponse(httptest.NewRecorder()) },
			unvalidatedAuthnRequest, "call Validate first"},
		{"WriteResponse without an endpoint", func(req *IdpAuthnRequest) error { return req.WriteResponse(httptest.NewRecorder()) },
			func(test *IdentityProviderTest) *IdpAuthnRequest { return withAssertion(unvalidatedAuthnRequest(test)) }, "call Validate first"},
		{"MakeAssertionEl with an endpoint and no assertion", func(req *IdpAuthnRequest) error { return req.MakeAssertionEl() },
			func(test *IdentityProviderTest) *IdpAuthnRequest {
				req := unvalidatedAuthnRequest(test)
				req.acsEndpoint = &IndexedEndpoint{Binding: HTTPPostBinding, Location: "https://sp.example.com/saml2/acs"}

				return req
			}, "call MakeAssertion first"},
		{"MakeResponse with an endpoint and no assertion", func(req *IdpAuthnRequest) error { return req.MakeResponse() },
			func(test *IdentityProviderTest) *IdpAuthnRequest {
				req := unvalidatedAuthnRequest(test)
				req.acsEndpoint = &IndexedEndpoint{Binding: HTTPPostBinding, Location: "https://sp.example.com/saml2/acs"}

				return req
			}, "call MakeAssertion first"},
		{"CheckReplay without an issuer", func(req *IdpAuthnRequest) error { return req.CheckReplay() },
			unvalidatedAuthnRequest, "call Validate first"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			req := tc.req(test)

			require.NotPanics(t, func() {
				assert.ErrorContains(t, tc.call(req), tc.err)
			})
			assert.Nil(t, req.responseEl)
		})
	}
}

func TestIDPPostBindingChecksBindingBeforeSigning(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	req := withAssertion(unvalidatedAuthnRequest(test))
	req.acsEndpoint = &IndexedEndpoint{Binding: HTTPRedirectBinding, Location: "https://sp.example.com/saml2/acs"}

	require.NotPanics(t, func() {
		_, err := req.PostBinding()
		assert.ErrorContains(t, err, "unsupported binding "+HTTPRedirectBinding)
	})

	assert.Nil(t, req.assertionEl)
	assert.Nil(t, req.responseEl)
	assert.Nil(t, req.Assertion.Signature)
}

func TestIDPUnvalidatedLogoutRequestReturnsErrors(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	status := Status{StatusCode: StatusCode{Value: StatusSuccess}}

	for name, req := range map[string]*IdpLogoutRequest{
		"no service provider": {IDP: &test.IDP, HTTPRequest: httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/slo", nil), Now: testNow()},
		"no endpoint": {
			IDP: &test.IDP, HTTPRequest: httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/slo", nil), Now: testNow(),
			serviceProviderMetadata: test.SP.Metadata(context.Background()),
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()

			require.NotPanics(t, func() {
				assert.ErrorContains(t, req.WriteResponse(w, status), "call Validate first")
			})

			assert.Empty(t, w.Body.String())
			assert.Empty(t, w.Header())
		})
	}
}

func unvalidatedAuthnRequest(test *IdentityProviderTest) *IdpAuthnRequest {
	metadata := test.SP.Metadata(context.Background())

	return &IdpAuthnRequest{
		IDP:                     &test.IDP,
		HTTPRequest:             httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", nil),
		Now:                     testNow(),
		serviceProviderMetadata: metadata,
		spSSODescriptor:         &metadata.SPSSODescriptors[0],
	}
}

func withAssertion(req *IdpAuthnRequest) *IdpAuthnRequest {
	req.Session = &Session{ID: "f00df00df00d", NameID: "alice"}
	req.Assertion = &Assertion{ID: "id-1", IssueInstant: RelaxedTime{Time: req.Now}, Issuer: Issuer{Value: req.IDP.entityID(requestContext(req.HTTPRequest))}}

	return req
}
