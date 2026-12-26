// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml"
)

func TestDefaultServiceProviderArtifactResolution(t *testing.T) {
	sourceID := &[20]byte{1}

	sp := DefaultServiceProvider(Options{IDPArtifactSourceID: sourceID, AllowInsecureArtifactResolution: true})
	assert.Equal(t, sourceID, sp.Config.(*saml.ServiceProviderConfig).IDPArtifactSourceID)
	assert.True(t, sp.Config.(*saml.ServiceProviderConfig).AllowInsecureArtifactResolution)

	sp = DefaultServiceProvider(Options{})
	assert.Nil(t, sp.Config.(*saml.ServiceProviderConfig).IDPArtifactSourceID)
	assert.False(t, sp.Config.(*saml.ServiceProviderConfig).AllowInsecureArtifactResolution)
}
