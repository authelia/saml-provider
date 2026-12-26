// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestRequestAcsByIndex(t *testing.T) {
	for _, binding := range []string{saml.HTTPPostBinding, saml.HTTPArtifactBinding, saml.HTTPPostSimpleSignBinding} {
		t.Run(binding, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			spConfig(&test.SP).RequestAcsByIndex = true
			test.Config().ArtifactResolutionURL = mustParseURL("https://idp.example.com/saml/artifact")

			request, err := test.SP.MakeAuthenticationRequest(context.Background(), test.Config().SSOURL.String(), saml.HTTPPostBinding, binding)
			require.NoError(t, err)

			el := request.Element()
			assert.NotEmpty(t, el.SelectAttrValue("AssertionConsumerServiceIndex", ""))
			assert.Nil(t, el.SelectAttr("AssertionConsumerServiceURL"))
			assert.Nil(t, el.SelectAttr("ProtocolBinding"))

			received, err := hardeningValidate(test, []byte(samlcore.ElementToString(el)))
			require.NoError(t, err)
			assert.Equal(t, binding, received.acsEndpoint.Binding)
			assert.Equal(t, spConfig(&test.SP).AcsURL.String(), received.acsEndpoint.Location)
		})
	}
}
