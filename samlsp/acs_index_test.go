// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestRequestAcsByIndexNeedsABindingOfTheMetadata(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), "", saml.HTTPPostBinding, saml.PAOSBinding)
	require.NoError(t, err)
	assert.Equal(t, spConfig(&test.SP).AcsURL.String(), request.AssertionConsumerServiceURL)
	assert.Equal(t, saml.PAOSBinding, request.ProtocolBinding)
	assert.Empty(t, request.AssertionConsumerServiceIndex)

	spConfig(&test.SP).RequestAcsByIndex = true
	for _, binding := range []string{saml.PAOSBinding, ""} {
		_, err = test.SP.MakeAuthenticationRequest(context.Background(), "", saml.HTTPPostBinding, binding)
		assert.ErrorContains(t, err, "no AssertionConsumerService")
	}
}
