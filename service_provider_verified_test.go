// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestVerifiedAssertionReturnsItsAssertion(t *testing.T) {
	assertion := &Assertion{ID: "id-assertion"}

	testCases := []struct {
		name     string
		have     *VerifiedAssertion
		expected *Assertion
	}{
		{
			name: "ShouldReturnNothingForNil",
		},
		{
			name: "ShouldReturnNothingForZeroValue",
			have: &VerifiedAssertion{},
		},
		{
			name:     "ShouldReturnAssertion",
			have:     &VerifiedAssertion{assertion: assertion},
			expected: assertion,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Same(t, tc.expected, tc.have.Assertion())
		})
	}
}

func TestVerifiedAssertionIsOnlyMadeOfAcceptedAssertion(t *testing.T) {
	assertion := &Assertion{ID: "id-assertion"}
	errRefused := errors.New("refused")

	testCases := []struct {
		name     string
		have     *Assertion
		err      error
		expected *Assertion
	}{
		{
			name:     "ShouldReturnAcceptedAssertion",
			have:     assertion,
			expected: assertion,
		},
		{
			name: "ShouldReturnNothingWithError",
			have: assertion,
			err:  errRefused,
		},
		{
			name: "ShouldReturnNothingWithoutAssertion",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := verifiedAssertion(tc.have, tc.err)

			assert.ErrorIs(t, err, tc.err)
			assert.Same(t, tc.expected, actual.Assertion())
			assert.Equal(t, tc.expected == nil, actual == nil)
		})
	}
}
