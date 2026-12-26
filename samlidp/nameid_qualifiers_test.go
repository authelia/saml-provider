// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestDefaultSubjectEnforcerQualifiers(t *testing.T) {
	const (
		email = string(saml.EmailAddressNameIDFormat)
		idp   = "https://idp.example.com/saml/metadata"
		sp    = "https://sp.example.com/saml2/metadata"
	)

	testCases := []struct {
		name     string
		have     saml.NameID
		asserted saml.NameID
		expected string
	}{
		// SAMLCore §2.2.2.
		{
			name:     "ShouldMatchImpliedQualifiers",
			have:     saml.NameID{Format: email, Value: "alice@example.com", NameQualifier: idp, SPNameQualifier: sp},
			asserted: saml.NameID{Format: email, Value: "alice@example.com"},
		},
		{
			name:     "ShouldRefuseOtherSPNameQualifier",
			have:     saml.NameID{Format: email, Value: "alice@example.com", SPNameQualifier: testAffiliationID},
			asserted: saml.NameID{Format: email, Value: "alice@example.com"},
			expected: `the NameID SPNameQualifier is "" and the request names "` + testAffiliationID + `"`,
		},
		{
			name:     "ShouldRefuseOtherAssertedSPNameQualifier",
			have:     saml.NameID{Format: email, Value: "alice@example.com", SPNameQualifier: sp},
			asserted: saml.NameID{Format: email, Value: "alice@example.com", SPNameQualifier: testAffiliationID},
			expected: `the NameID SPNameQualifier is "` + testAffiliationID + `" and the request names "` + sp + `"`,
		},
		{
			name:     "ShouldRefuseOtherAssertedNameQualifier",
			have:     saml.NameID{Format: email, Value: "alice@example.com", NameQualifier: idp},
			asserted: saml.NameID{Format: email, Value: "alice@example.com", NameQualifier: "https://other.example.com"},
			expected: `the NameID NameQualifier is "https://other.example.com" and the request names "` + idp + `"`,
		},
		{
			name:     "ShouldMatchQualifiersOfOpenFormat",
			have:     saml.NameID{Value: "alice", NameQualifier: idp, SPNameQualifier: sp},
			asserted: saml.NameID{Format: string(saml.PersistentNameIDFormat), Value: "alice", NameQualifier: idp, SPNameQualifier: sp},
		},
		{
			name:     "ShouldRefusePersistentAssertedWithoutQualifiers",
			have:     saml.NameID{Format: string(saml.PersistentNameIDFormat), Value: "alice", NameQualifier: idp},
			asserted: saml.NameID{Format: string(saml.PersistentNameIDFormat), Value: "alice"},
			expected: `the NameID NameQualifier is "" and the request names "` + idp + `"`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)

			req := nameIDTestRequest(test, nil)
			req.Request.Subject = &saml.Subject{NameID: &tc.have}
			req.Assertion = &saml.Assertion{Subject: &saml.Subject{NameID: &tc.asserted}}

			err := DefaultSubjectEnforcer{}.EnforceSubject(context.Background(), req, nil)

			if tc.expected != "" {
				assert.EqualError(t, err, tc.expected)

				return
			}

			assert.NoError(t, err)
		})
	}
}

func TestCompleteMappedNameIDQualifiers(t *testing.T) {
	const (
		email  = string(saml.EmailAddressNameIDFormat)
		target = "https://sp-b.example.com/saml2/metadata"
	)

	named := target

	testCases := []struct {
		name     string
		have     saml.NameID
		policy   *saml.NameIDPolicy
		expected saml.NameID
	}{
		// SAMLCore §2.2.2.
		{
			name:     "ShouldOmitQualifierThatIsNotRequested",
			have:     saml.NameID{Format: email, Value: "alice@example.com"},
			policy:   &saml.NameIDPolicy{},
			expected: saml.NameID{Format: email, Value: "alice@example.com"},
		},
		{
			name:     "ShouldStateRequestedSPNameQualifier",
			have:     saml.NameID{Format: email, Value: "alice@example.com"},
			policy:   &saml.NameIDPolicy{SPNameQualifier: &named},
			expected: saml.NameID{Format: email, Value: "alice@example.com", SPNameQualifier: target},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req := &NameIDMappingRequest{
				Request:        saml.NameIDMappingRequest{NameIDPolicy: tc.policy},
				TargetMetadata: &saml.EntityDescriptor{EntityID: target},
			}

			mapped, err := req.completeMappedNameID(&tc.have)

			require.NoError(t, err)
			assert.Equal(t, tc.expected, *mapped)
		})
	}
}
