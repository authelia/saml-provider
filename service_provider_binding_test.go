// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSPEncodesEveryBrowserMessageOnEveryBinding(t *testing.T) {
	test, _ := logoutTestIDP(t)
	ctx := context.Background()

	authnRequest, err := test.SP.MakeAuthenticationRequest(ctx, signatureTestSSOURL, HTTPPostBinding, HTTPPostBinding)
	require.NoError(t, err)

	logoutRequest, err := test.SP.MakeLogoutRequest(ctx, logoutTestSLOURL, "alice")
	require.NoError(t, err)

	logoutResponse, err := test.SP.MakeLogoutResponse(ctx, logoutTestSLOURL, "id-request")
	require.NoError(t, err)

	testCases := []struct {
		name        string
		have        BrowserMessage
		expected    string
		destination string
	}{
		{
			name:        "ShouldEncodeAuthnRequest",
			have:        authnRequest,
			expected:    "SAMLRequest",
			destination: signatureTestSSOURL,
		},
		{
			name:        "ShouldEncodeLogoutRequest",
			have:        logoutRequest,
			expected:    "SAMLRequest",
			destination: logoutTestSLOURL,
		},
		{
			name:        "ShouldEncodeLogoutResponse",
			have:        logoutResponse,
			expected:    "SAMLResponse",
			destination: logoutTestSLOURL,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// SAMLBind §3.4.4.1: the message is signed in the query, and has no signature of its own.
			u, err := test.SP.RedirectURL(ctx, tc.have, "relay")
			require.NoError(t, err)

			query := u.Query()

			assert.True(t, strings.HasPrefix(u.String(), tc.destination+"?"))
			assert.True(t, query.Has(tc.expected))
			assert.Equal(t, "relay", query.Get("RelayState"))
			assert.True(t, query.Has("SigAlg"))
			assert.True(t, query.Has("Signature"))
			assert.NotNil(t, tc.have.Element().FindElement("./Signature"))

			form, err := test.SP.PostForm(ctx, tc.have, "relay", "")
			require.NoError(t, err)

			fields := formFields(string(form))

			assert.Contains(t, string(form), `action="`+tc.destination+`"`)
			assert.Len(t, fields, 2)
			assert.Contains(t, fields, tc.expected)
			assert.Equal(t, "relay", fields["RelayState"])

			// SimpleSign §2.5.
			form, err = test.SP.PostSimpleSignForm(ctx, tc.have, "relay", "")
			require.NoError(t, err)

			fields = formFields(string(form))

			assert.Contains(t, string(form), `action="`+tc.destination+`"`)
			assert.Len(t, fields, 4)
			assert.Contains(t, fields, tc.expected)
			assert.Contains(t, fields, "SigAlg")
			assert.Contains(t, fields, "Signature")
		})
	}
}

func TestSPChecksRelayStateOfRequestOnEveryBinding(t *testing.T) {
	test, _ := logoutReceiver(t)
	ctx := context.Background()
	long := strings.Repeat("a", MaxRelayStateLength+1)

	testCases := []struct {
		name     string
		have     BrowserMessage
		expected error
	}{
		{
			name:     "ShouldRefuseLongRelayStateOfAuthnRequest",
			have:     &AuthnRequest{Destination: signatureTestSSOURL},
			expected: ErrRelayStateTooLong,
		},
		{
			name:     "ShouldRefuseLongRelayStateOfLogoutRequest",
			have:     &LogoutRequest{Destination: logoutTestSLOURL},
			expected: ErrRelayStateTooLong,
		},
		{
			// SAMLBind §3.4.3: the RelayState of a request is returned as it was received.
			name: "ShouldReturnLongRelayStateOfLogoutResponse",
			have: &LogoutResponse{Destination: logoutTestSLOURL},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := test.SP.RedirectURL(ctx, tc.have, long)
			assertErrorIsOrNil(t, tc.expected, err)

			_, err = test.SP.PostForm(ctx, tc.have, long, "")
			assertErrorIsOrNil(t, tc.expected, err)

			_, err = test.SP.PostSimpleSignForm(ctx, tc.have, long, "")
			assertErrorIsOrNil(t, tc.expected, err)
		})
	}
}

func TestSPRefusesToEncodeWhatIsNotABrowserMessage(t *testing.T) {
	test, _ := logoutReceiver(t)
	ctx := context.Background()

	testCases := []struct {
		name     string
		have     BrowserMessage
		expected string
	}{
		{
			name:     "ShouldRefuseNil",
			expected: "cannot send a <nil> through the browser",
		},
		{
			name:     "ShouldRefuseNilAuthnRequest",
			have:     (*AuthnRequest)(nil),
			expected: "cannot send a *saml.AuthnRequest through the browser",
		},
		{
			name:     "ShouldRefuseNilLogoutRequest",
			have:     (*LogoutRequest)(nil),
			expected: "cannot send a *saml.LogoutRequest through the browser",
		},
		{
			name:     "ShouldRefuseNilLogoutResponse",
			have:     (*LogoutResponse)(nil),
			expected: "cannot send a *saml.LogoutResponse through the browser",
		},
		{
			name:     "ShouldRefuseArtifactResolve",
			have:     &ArtifactResolve{},
			expected: "cannot send a *saml.ArtifactResolve through the browser",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := test.SP.RedirectURL(ctx, tc.have, "")
			assert.ErrorContains(t, err, tc.expected)

			_, err = test.SP.PostForm(ctx, tc.have, "", "")
			assert.ErrorContains(t, err, tc.expected)

			_, err = test.SP.PostSimpleSignForm(ctx, tc.have, "", "")
			assert.ErrorContains(t, err, tc.expected)
		})
	}
}

func TestSPMakesMessageForBinding(t *testing.T) {
	ctx := context.Background()

	testCases := []struct {
		name     string
		have     string
		expected string
		err      string
	}{
		{
			name:     "ShouldMakeForRedirect",
			have:     HTTPRedirectBinding,
			expected: logoutTestSLOURL,
		},
		{
			name: "ShouldRefuseBindingWithoutEndpoint",
			have: HTTPArtifactBinding,
			err:  "has no SingleLogoutService for the binding " + HTTPArtifactBinding,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, _ := logoutReceiver(t)

			request, err := test.SP.MakeLogoutRequestForBinding(ctx, tc.have, "alice")
			response, responseErr := test.SP.MakeLogoutResponseForBinding(ctx, tc.have, "id-request")

			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)
				assert.ErrorContains(t, responseErr, tc.err)
				assert.Nil(t, request)
				assert.Nil(t, response)

				_, err = test.SP.MakeAuthenticationRequestForBinding(ctx, tc.have, HTTPPostBinding)
				assert.ErrorContains(t, err, "has no SingleSignOnService for the binding "+tc.have)

				return
			}

			require.NoError(t, err)
			require.NoError(t, responseErr)

			assert.Equal(t, tc.expected, request.Destination)
			assert.Equal(t, tc.expected, response.Destination)
		})
	}
}

func assertErrorIsOrNil(t *testing.T, expected, err error) {
	t.Helper()

	if expected == nil {
		assert.NoError(t, err)

		return
	}

	assert.ErrorIs(t, err, expected)
}
