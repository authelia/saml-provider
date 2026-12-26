// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDuration(t *testing.T) {
	for _, tc := range durationMarshalTestCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := Duration(tc.have).MarshalText()
			assert.NoError(t, err)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestDurationUnmarshal(t *testing.T) {
	for _, tc := range durationUnmarshalTestCases {
		t.Run(tc.name, func(t *testing.T) {
			var actual Duration

			err := actual.UnmarshalText(tc.have)
			if tc.err == nil {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.err.Error())
			}

			assert.Equal(t, Duration(tc.expected), actual)
		})
	}
}

func TestShortestCacheDuration(t *testing.T) {
	testCases := []struct {
		name                   string
		haveA, haveB, expected XSDDuration
	}{
		{"BothEmpty", "", "", ""},
		{"OnlyTheFirst", "PT1H", "", "PT1H"},
		{"OnlyTheSecond", "", "PT1H", "PT1H"},
		{"EqualDurations", "PT60M", "PT1H", "PT60M"},
		{"MonthAndHours", "P1M", "PT2H", "PT2H"},
		{"HoursAndMonth", "PT2H", "P1M", "PT2H"},
		{"ZeroAndHours", "PT0S", "PT2H", "PT0S"},
		{"HoursAndZero", "PT2H", "PT0S", "PT0S"},
		{"OnlyZeroFirst", "PT0S", "", "PT0S"},
		{"OnlyZeroSecond", "", "PT0S", "PT0S"},
		{"NegativeIsShortest", "-PT1H", "PT2H", "-PT1H"},
		{"InvalidFirst", "invalid", "PT2H", "PT2H"},
		{"InvalidSecond", "PT2H", "invalid", "PT2H"},
		{"InvalidAndEmpty", "invalid", "", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, shortestCacheDuration(tc.haveA, tc.haveB))
		})
	}
}
