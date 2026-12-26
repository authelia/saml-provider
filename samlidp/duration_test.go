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
		duration saml.XSDDuration
		expected time.Duration
	}{
		{"", 0},
		{"PT1H", time.Hour},
		{" P1DT30M ", 24*time.Hour + 30*time.Minute},
		{"-PT5S", -5 * time.Second},
		{"1h", 0},
	}

	for _, tc := range testCases {
		assert.Equal(t, tc.expected, tc.duration.Duration(), string(tc.duration))
	}

	assert.Equal(t, saml.XSDDuration(""), newXSDDuration(0))
	assert.Equal(t, saml.XSDDuration("PT48H"), newXSDDuration(48*time.Hour))
}
