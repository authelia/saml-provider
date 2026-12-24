// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestDuration(t *testing.T) {
	for i, testCase := range durationMarshalTests {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			actual, err := Duration(testCase.in).MarshalText()
			assert.NoError(t, err)
			assert.Equal(t, testCase.expected, actual)
		})
	}
}

func TestDurationUnmarshal(t *testing.T) {
	for i, testCase := range durationUnmarshalTests {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			var actual Duration

			err := actual.UnmarshalText(testCase.in)
			if testCase.err == nil {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, testCase.err.Error())
			}

			assert.Equal(t, Duration(testCase.expected), actual)
		})
	}
}

func TestXSDDurationDuration(t *testing.T) {
	testCases := []struct {
		duration XSDDuration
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

	assert.Equal(t, XSDDuration(""), newXSDDuration(0))
	assert.Equal(t, XSDDuration("PT48H"), newXSDDuration(48*time.Hour))
}

func TestShortestCacheDuration(t *testing.T) {
	testCases := []struct {
		a, b, expected XSDDuration
	}{
		{"", "", ""},
		{"PT1H", "", "PT1H"},
		{"", "PT1H", "PT1H"},
		{"PT60M", "PT1H", "PT60M"},
		{"P1M", "PT2H", "PT2H"},
		{"PT2H", "P1M", "PT2H"},
		{"PT0S", "PT2H", "PT0S"},
		{"PT2H", "PT0S", "PT0S"},
		{"PT0S", "", "PT0S"},
		{"", "PT0S", "PT0S"},
		{"-PT1H", "PT2H", "-PT1H"},
		{"invalid", "PT2H", "PT2H"},
		{"PT2H", "invalid", "PT2H"},
		{"invalid", "", ""},
	}

	for _, tc := range testCases {
		assert.Equal(t, tc.expected, shortestCacheDuration(tc.a, tc.b), "%q and %q", tc.a, tc.b)
	}
}
