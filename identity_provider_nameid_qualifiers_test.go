// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultSubjectEnforcerQualifiers(t *testing.T) {
	const (
		email = string(EmailAddressNameIDFormat)
		idp   = "https://idp.example.com/saml/metadata"
		sp    = "https://sp.example.com/saml2/metadata"
	)

	testCases := []struct {
		name     string
		have     NameID
		asserted NameID
		expected string
	}{
		// SAMLCore §2.2.2.
		{
			name:     "ShouldMatchImpliedQualifiers",
			have:     NameID{Format: email, Value: "alice@example.com", NameQualifier: idp, SPNameQualifier: sp},
			asserted: NameID{Format: email, Value: "alice@example.com"},
		},
		{
			name:     "ShouldRefuseOtherSPNameQualifier",
			have:     NameID{Format: email, Value: "alice@example.com", SPNameQualifier: testAffiliationID},
			asserted: NameID{Format: email, Value: "alice@example.com"},
			expected: `the NameID SPNameQualifier is "" and the request names "` + testAffiliationID + `"`,
		},
		{
			name:     "ShouldRefuseOtherAssertedSPNameQualifier",
			have:     NameID{Format: email, Value: "alice@example.com", SPNameQualifier: sp},
			asserted: NameID{Format: email, Value: "alice@example.com", SPNameQualifier: testAffiliationID},
			expected: `the NameID SPNameQualifier is "` + testAffiliationID + `" and the request names "` + sp + `"`,
		},
		{
			name:     "ShouldRefuseOtherAssertedNameQualifier",
			have:     NameID{Format: email, Value: "alice@example.com", NameQualifier: idp},
			asserted: NameID{Format: email, Value: "alice@example.com", NameQualifier: "https://other.example.com"},
			expected: `the NameID NameQualifier is "https://other.example.com" and the request names "` + idp + `"`,
		},
		{
			name:     "ShouldMatchQualifiersOfOpenFormat",
			have:     NameID{Value: "alice", NameQualifier: idp, SPNameQualifier: sp},
			asserted: NameID{Format: string(PersistentNameIDFormat), Value: "alice", NameQualifier: idp, SPNameQualifier: sp},
		},
		{
			name:     "ShouldRefusePersistentAssertedWithoutQualifiers",
			have:     NameID{Format: string(PersistentNameIDFormat), Value: "alice", NameQualifier: idp},
			asserted: NameID{Format: string(PersistentNameIDFormat), Value: "alice"},
			expected: `the NameID NameQualifier is "" and the request names "` + idp + `"`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)

			req := nameIDTestRequest(test, nil)
			req.Request.Subject = &Subject{NameID: &tc.have}
			req.Assertion = &Assertion{Subject: &Subject{NameID: &tc.asserted}}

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
		email  = string(EmailAddressNameIDFormat)
		target = "https://sp-b.example.com/saml2/metadata"
	)

	named := target

	testCases := []struct {
		name     string
		have     NameID
		policy   *NameIDPolicy
		expected NameID
	}{
		// SAMLCore §2.2.2.
		{
			name:     "ShouldOmitQualifierThatIsNotRequested",
			have:     NameID{Format: email, Value: "alice@example.com"},
			policy:   &NameIDPolicy{},
			expected: NameID{Format: email, Value: "alice@example.com"},
		},
		{
			name:     "ShouldStateRequestedSPNameQualifier",
			have:     NameID{Format: email, Value: "alice@example.com"},
			policy:   &NameIDPolicy{SPNameQualifier: &named},
			expected: NameID{Format: email, Value: "alice@example.com", SPNameQualifier: target},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req := &IdpNameIDMappingRequest{
				Request:        NameIDMappingRequest{NameIDPolicy: tc.policy},
				TargetMetadata: &EntityDescriptor{EntityID: target},
			}

			mapped, err := req.completeMappedNameID(&tc.have)

			require.NoError(t, err)
			assert.Equal(t, tc.expected, *mapped)
		})
	}
}
