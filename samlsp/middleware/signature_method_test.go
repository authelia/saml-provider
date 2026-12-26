// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

func TestDefaultServiceProviderSignatureMethod(t *testing.T) {
	testCases := []struct {
		name     string
		have     []saml.SigningMethod
		expected string
	}{
		// Metadata Profile for Algorithm Support §2.5.
		{name: "ShouldUseDefaultWithoutListedMethods", expected: dsig.RSASHA256SignatureMethod},
		{name: "ShouldUseFirstListedMethod", have: []saml.SigningMethod{{Algorithm: dsig.RSASHA512SignatureMethod}, {Algorithm: dsig.RSASHA256SignatureMethod}}, expected: dsig.RSASHA512SignatureMethod},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewMiddlewareTest(t)

			sp := DefaultServiceProvider(Options{
				URL:         mustParseURL("https://sp.example.com/"),
				Key:         test.Key,
				Certificate: test.Certificate,
				IDPMetadata: &saml.EntityDescriptor{
					EntityID:          "https://idp.example.com/metadata",
					Extensions:        &saml.Extensions{SigningMethods: tc.have},
					IDPSSODescriptors: []saml.IDPSSODescriptor{{}},
				},
			})

			request, err := sp.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/sso", saml.HTTPPostBinding, saml.HTTPPostBinding)
			require.NoError(t, err)
			require.NotNil(t, request.Signature)
			assert.Equal(t, tc.expected, request.Signature.FindElement("./SignedInfo/SignatureMethod").SelectAttrValue("Algorithm", ""))
		})
	}
}
