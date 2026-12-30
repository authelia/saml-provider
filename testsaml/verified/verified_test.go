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

		expected string
	}{
		{
			name: "ShouldReturnVerifiedAssertion",
			have: &saml.Assertion{ID: "id-assertion"},
		},
		{
			name: "ShouldReturnTheRequestOfTheBearerConfirmation",
			have: &saml.Assertion{Subject: &saml.Subject{SubjectConfirmations: []saml.SubjectConfirmation{
				{Method: "urn:oasis:names:tc:SAML:2.0:cm:sender-vouches", SubjectConfirmationData: &saml.SubjectConfirmationData{InResponseTo: "id-other"}},
				{Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer"},
				{Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer", SubjectConfirmationData: &saml.SubjectConfirmationData{InResponseTo: "id-request"}},
			}}},
			expected: "id-request",
		},
		{
			name: "ShouldReturnVerifiedAssertionWithoutAssertion",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual := NewAssertion(tc.have)
			assert.Same(t, tc.have, actual.Assertion())
			assert.Equal(t, tc.expected, actual.InResponseTo())
		})
	}
}
