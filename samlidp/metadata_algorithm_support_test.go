// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

func TestAlgorithmSupportOfAFederationServiceProviderIsTyped(t *testing.T) {
	metadata := parseExtensionsFixture(t)

	assert.Equal(t, []saml.DigestMethod{{Algorithm: dsig.SHA256DigestMethod}}, metadata.Extensions.DigestMethods)

	for _, other := range metadata.Extensions.Other {
		assert.True(t, other.XMLName.Space != testNSAlg)
	}
}
