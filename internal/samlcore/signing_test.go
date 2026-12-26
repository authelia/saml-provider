// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

func TestSignMessageEnveloped(t *testing.T) {
	testCases := []struct {
		name     string
		have     SignableMessage
		expected string
	}{
		{name: "ShouldSignAuthnRequest", have: &saml.AuthnRequest{}},
		{name: "ShouldSignLogoutRequest", have: &saml.LogoutRequest{}},
		{name: "ShouldSignLogoutResponse", have: &saml.LogoutResponse{}},
		{name: "ShouldSignArtifactResolve", have: &saml.ArtifactResolve{}},
		{name: "ShouldSignManageNameIDRequest", have: &saml.ManageNameIDRequest{}},
		{name: "ShouldSignManageNameIDResponse", have: &saml.ManageNameIDResponse{}},
		{name: "ShouldSignNameIDMappingRequest", have: &saml.NameIDMappingRequest{}},
		{name: "ShouldSignNameIDMappingResponse", have: &saml.NameIDMappingResponse{}},
		{name: "ShouldSignAttributeQuery", have: &saml.AttributeQuery{}},
		{name: "ShouldSignAuthnQuery", have: &saml.AuthnQuery{}},
		{name: "ShouldSignAssertionIDRequest", have: &saml.AssertionIDRequest{}},
		{name: "ShouldRefuseElementThatIsNoMessage", have: &saml.RequestedAuthnContext{}, expected: "cannot sign a message of the type *saml.RequestedAuthnContext"},
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	signingContext, err := dsig.NewSigningContext(key, nil)
	require.NoError(t, err)
	require.NoError(t, signingContext.SetSignatureMethod(dsig.ECDSASHA256SignatureMethod))

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for range 2 {
				el, err := SignMessageEnveloped(signingContext, tc.have)

				if tc.expected != "" {
					require.EqualError(t, err, tc.expected)

					return
				}

				require.NoError(t, err)
				assert.Len(t, el.FindElements("./Signature"), 1)
			}
		})
	}
}
