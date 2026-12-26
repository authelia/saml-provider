// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package verified

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml"
)

func TestNewAssertion(t *testing.T) {
	testCases := []struct {
		name string
		have *saml.Assertion
	}{
		{
			name: "ShouldReturnVerifiedAssertion",
			have: &saml.Assertion{ID: "id-assertion"},
		},
		{
			name: "ShouldReturnVerifiedAssertionWithoutAssertion",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Same(t, tc.have, NewAssertion(tc.have).Assertion())
		})
	}
}
