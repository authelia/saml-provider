// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRequestAcsByIndex(t *testing.T) {
	for _, binding := range []string{HTTPPostBinding, HTTPArtifactBinding, HTTPPostSimpleSignBinding} {
		t.Run(binding, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			spConfig(&test.SP).RequestAcsByIndex = true
			test.Config().ArtifactResolutionURL = mustParseURL("https://idp.example.com/saml/artifact")

			request, err := test.SP.MakeAuthenticationRequest(context.Background(), test.Config().SSOURL.String(), HTTPPostBinding, binding)
			require.NoError(t, err)

			el := request.Element()
			assert.NotEmpty(t, el.SelectAttrValue("AssertionConsumerServiceIndex", ""))
			assert.Nil(t, el.SelectAttr("AssertionConsumerServiceURL"))
			assert.Nil(t, el.SelectAttr("ProtocolBinding"))

			received, err := hardeningValidate(test, []byte(elementToString(el)))
			require.NoError(t, err)
			assert.Equal(t, binding, received.ACSEndpoint.Binding)
			assert.Equal(t, spConfig(&test.SP).AcsURL.String(), received.ACSEndpoint.Location)
		})
	}
}

func TestRequestAcsByIndexNeedsABindingOfTheMetadata(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), "", HTTPPostBinding, PAOSBinding)
	require.NoError(t, err)
	assert.Equal(t, spConfig(&test.SP).AcsURL.String(), request.AssertionConsumerServiceURL)
	assert.Equal(t, PAOSBinding, request.ProtocolBinding)
	assert.Empty(t, request.AssertionConsumerServiceIndex)

	spConfig(&test.SP).RequestAcsByIndex = true
	for _, binding := range []string{PAOSBinding, ""} {
		_, err = test.SP.MakeAuthenticationRequest(context.Background(), "", HTTPPostBinding, binding)
		assert.ErrorContains(t, err, "no AssertionConsumerService")
	}
}
