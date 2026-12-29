// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestVerifiedAssertionReturnsItsAssertion(t *testing.T) {
	assertion := &saml.Assertion{ID: "id-assertion"}

	testCases := []struct {
		name     string
		have     *VerifiedAssertion
		expected *saml.Assertion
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

func TestVerifiedAssertionInResponseTo(t *testing.T) {
	accept := func(saml.Response, []string) error { return nil }

	testCases := []struct {
		name         string
		have         string
		haveIDs      []string
		haveValidate func(saml.Response, []string) error
		idpInitiated bool
		refused      bool
	}{
		{name: "Solicited", have: loginRequestID, haveIDs: []string{"id-other", loginRequestID}},
		{name: "Unsolicited", idpInitiated: true, haveIDs: []string{loginRequestID}},
		{name: "SolicitedWithIDPInitiatedAllowed", have: loginRequestID, haveIDs: []string{loginRequestID}, idpInitiated: true},
		{name: "ValidateRequestID", have: loginRequestID, haveIDs: []string{loginRequestID}, haveValidate: accept},
		{name: "Refused", have: loginRequestID, haveIDs: []string{"id-other"}, refused: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newLoginResponseTest(t)
			spConfig(test.sp).AllowIDPInitiated = tc.idpInitiated
			spConfig(test.sp).ValidateRequestID = tc.haveValidate

			response := func(id string) *etree.Element {
				return test.response(t, tc.have, test.assertion(t, id, tc.have))
			}

			posted, postErr := test.sp.ParseXMLResponse(t.Context(), elementDocument(t, response("id-1")), tc.haveIDs, spConfig(test.sp).AcsURL)
			resolved, resolveErr := test.sp.ParseXMLArtifactResponse(t.Context(), soapEnvelopeOf(t, test.artifactResponse(t, response("id-2"))), tc.haveIDs, artifactResolveID)

			if tc.refused {
				require.ErrorIs(t, postErr, saml.ErrInResponseToMismatch)
				require.ErrorIs(t, resolveErr, saml.ErrInResponseToMismatch)
				assert.Nil(t, posted)
				assert.Nil(t, resolved)
				assert.Empty(t, posted.InResponseTo())

				return
			}

			require.NoError(t, postErr)
			require.NoError(t, resolveErr)
			assert.Equal(t, tc.have, posted.InResponseTo())
			assert.Equal(t, tc.have, resolved.InResponseTo())
		})
	}
}
