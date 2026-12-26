// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"encoding/xml"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMarshalledTimesAreUTC(t *testing.T) {
	at := time.Date(2026, time.January, 2, 1, 30, 0, 0, time.FixedZone("", 2*60*60))

	testCases := []struct {
		name string
		have any
	}{
		{name: "LogoutRequest", have: LogoutRequest{IssueInstant: RelaxedTime{Time: at}, NotOnOrAfter: &RelaxedTime{Time: at}}},
		{name: "AuthnRequest", have: AuthnRequest{IssueInstant: RelaxedTime{Time: at}}},
		{name: "ArtifactResolve", have: ArtifactResolve{IssueInstant: RelaxedTime{Time: at}}},
		{name: "ArtifactResponse", have: ArtifactResponse{IssueInstant: RelaxedTime{Time: at}}},
		{name: "Response", have: Response{IssueInstant: RelaxedTime{Time: at}}},
		{name: "LogoutResponse", have: LogoutResponse{IssueInstant: RelaxedTime{Time: at}}},
		{name: "Assertion", have: Assertion{IssueInstant: RelaxedTime{Time: at}}},
		{name: "SubjectConfirmationData", have: SubjectConfirmationData{NotBefore: RelaxedTime{Time: at}, NotOnOrAfter: RelaxedTime{Time: at}}},
		{name: "Conditions", have: Conditions{NotBefore: RelaxedTime{Time: at}, NotOnOrAfter: RelaxedTime{Time: at}}},
		{name: "AuthnStatement", have: AuthnStatement{AuthnInstant: RelaxedTime{Time: at}, SessionNotOnOrAfter: &RelaxedTime{Time: at}}},
		{name: "ManageNameIDRequest", have: ManageNameIDRequest{IssueInstant: RelaxedTime{Time: at}}},
		{name: "ManageNameIDResponse", have: ManageNameIDResponse{IssueInstant: RelaxedTime{Time: at}}},
		{name: "NameIDMappingRequest", have: NameIDMappingRequest{IssueInstant: RelaxedTime{Time: at}}},
		{name: "NameIDMappingResponse", have: NameIDMappingResponse{IssueInstant: RelaxedTime{Time: at}}},
		{name: "AttributeQuery", have: AttributeQuery{IssueInstant: RelaxedTime{Time: at}}},
		{name: "AuthnQuery", have: AuthnQuery{IssueInstant: RelaxedTime{Time: at}}},
		{name: "AssertionIDRequest", have: AssertionIDRequest{IssueInstant: RelaxedTime{Time: at}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			buf, err := xml.Marshal(tc.have)
			require.NoError(t, err)
			assert.Contains(t, string(buf), `="2026-01-01T23:30:00Z"`)
			assert.NotContains(t, string(buf), "+02:00")
		})
	}
}
