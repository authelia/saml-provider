// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml/samlsp"
)

func TestDefaultServiceProviderArtifactResolution(t *testing.T) {
	sourceID := &[20]byte{1}

	sp := DefaultServiceProvider(Options{IDPArtifactSourceID: sourceID, AllowInsecureArtifactResolution: true})
	assert.Equal(t, sourceID, sp.Config.(*samlsp.Config).IDPArtifactSourceID)
	assert.True(t, sp.Config.(*samlsp.Config).AllowInsecureArtifactResolution)

	sp = DefaultServiceProvider(Options{})
	assert.Nil(t, sp.Config.(*samlsp.Config).IDPArtifactSourceID)
	assert.False(t, sp.Config.(*samlsp.Config).AllowInsecureArtifactResolution)
}
