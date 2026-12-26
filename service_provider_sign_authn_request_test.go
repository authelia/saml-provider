// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
)

func TestServiceProviderSignsAuthnRequest(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(sp *ServiceProvider)
		expected string
	}{
		// SAMLCore §3.4.1.
		{name: "ShouldSignByDefault", have: func(sp *ServiceProvider) {}, expected: dsig.RSASHA256SignatureMethod},
		{name: "ShouldSignWithSignatureMethod", have: func(sp *ServiceProvider) { spConfig(sp).SignatureMethod = dsig.RSASHA512SignatureMethod }, expected: dsig.RSASHA512SignatureMethod},
		{name: "ShouldNotSignWhenOptedOut", have: func(sp *ServiceProvider) { spConfig(sp).SendUnsignedAuthnRequests = true }},
		{name: "ShouldNotSignWhenOptedOutWithSignatureMethod", have: func(sp *ServiceProvider) {
			spConfig(sp).SendUnsignedAuthnRequests, spConfig(sp).SignatureMethod = true, dsig.RSASHA256SignatureMethod
		}},
		{name: "ShouldNotSignWithoutKey", have: func(sp *ServiceProvider) { spConfig(sp).Key = nil }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp := NewIdentityProviderTest(t, applyKey).SP
			spConfig(&sp).SendUnsignedAuthnRequests = false
			tc.have(&sp)

			assert.Equal(t, tc.expected != "", *sp.Metadata(context.Background()).SPSSODescriptors[0].AuthnRequestsSigned)

			request, err := sp.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/sso", HTTPPostBinding, HTTPPostBinding)
			require.NoError(t, err)

			if tc.expected == "" {
				assert.Nil(t, request.Signature)
			} else {
				require.NotNil(t, request.Signature)
				assert.Equal(t, tc.expected, request.Signature.FindElement("./SignedInfo/SignatureMethod").SelectAttrValue("Algorithm", ""))
			}

			location, err := sp.RedirectURL(context.Background(), request, "")
			require.NoError(t, err)
			assert.Equal(t, tc.expected, location.Query().Get("SigAlg"))

			form, err := sp.PostSimpleSignForm(context.Background(), request, "", "")
			require.NoError(t, err)
			assert.Equal(t, tc.expected, simpleSignFields(form).Get("SigAlg"))
		})
	}
}

func simpleSignFields(form []byte) url.Values {
	fields := url.Values{}
	for _, field := range specFormField.FindAllSubmatch(form, -1) {
		fields.Set(string(field[1]), string(field[2]))
	}

	return fields
}
