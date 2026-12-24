// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDefaultServiceProviderArtifactResolution(t *testing.T) {
	sourceID := &[20]byte{1}

	sp := DefaultServiceProvider(Options{IDPArtifactSourceID: sourceID, AllowInsecureArtifactResolution: true})
	assert.Equal(t, sourceID, sp.IDPArtifactSourceID)
	assert.True(t, sp.AllowInsecureArtifactResolution)

	sp = DefaultServiceProvider(Options{})
	assert.Nil(t, sp.IDPArtifactSourceID)
	assert.False(t, sp.AllowInsecureArtifactResolution)
}
