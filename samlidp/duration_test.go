// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml"
)

func TestXSDDurationDuration(t *testing.T) {
	testCases := []struct {
		name     string
		have     saml.XSDDuration
		expected time.Duration
	}{
		{"Empty", "", 0},
		{"Hour", "PT1H", time.Hour},
		{"SurroundingSpace", " P1DT30M ", 24*time.Hour + 30*time.Minute},
		{"Negative", "-PT5S", -5 * time.Second},
		{"NotAnXSDDuration", "1h", 0},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, tc.have.Duration())
		})
	}

	assert.Equal(t, saml.XSDDuration(""), newXSDDuration(0))
	assert.Equal(t, saml.XSDDuration("PT48H"), newXSDDuration(48*time.Hour))
}
