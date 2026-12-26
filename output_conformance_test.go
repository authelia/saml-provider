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

	for name, value := range map[string]any{
		"LogoutRequest":           LogoutRequest{IssueInstant: RelaxedTime{Time: at}, NotOnOrAfter: &RelaxedTime{Time: at}},
		"AuthnRequest":            AuthnRequest{IssueInstant: RelaxedTime{Time: at}},
		"ArtifactResolve":         ArtifactResolve{IssueInstant: RelaxedTime{Time: at}},
		"ArtifactResponse":        ArtifactResponse{IssueInstant: RelaxedTime{Time: at}},
		"Response":                Response{IssueInstant: RelaxedTime{Time: at}},
		"LogoutResponse":          LogoutResponse{IssueInstant: RelaxedTime{Time: at}},
		"Assertion":               Assertion{IssueInstant: RelaxedTime{Time: at}},
		"SubjectConfirmationData": SubjectConfirmationData{NotBefore: RelaxedTime{Time: at}, NotOnOrAfter: RelaxedTime{Time: at}},
		"Conditions":              Conditions{NotBefore: RelaxedTime{Time: at}, NotOnOrAfter: RelaxedTime{Time: at}},
		"AuthnStatement":          AuthnStatement{AuthnInstant: RelaxedTime{Time: at}, SessionNotOnOrAfter: &RelaxedTime{Time: at}},
		"ManageNameIDRequest":     ManageNameIDRequest{IssueInstant: RelaxedTime{Time: at}},
		"ManageNameIDResponse":    ManageNameIDResponse{IssueInstant: RelaxedTime{Time: at}},
		"NameIDMappingRequest":    NameIDMappingRequest{IssueInstant: RelaxedTime{Time: at}},
		"NameIDMappingResponse":   NameIDMappingResponse{IssueInstant: RelaxedTime{Time: at}},
		"AttributeQuery":          AttributeQuery{IssueInstant: RelaxedTime{Time: at}},
		"AuthnQuery":              AuthnQuery{IssueInstant: RelaxedTime{Time: at}},
		"AssertionIDRequest":      AssertionIDRequest{IssueInstant: RelaxedTime{Time: at}},
	} {
		t.Run(name, func(t *testing.T) {
			buf, err := xml.Marshal(value)
			require.NoError(t, err)
			assert.Contains(t, string(buf), `="2026-01-01T23:30:00Z"`)
			assert.NotContains(t, string(buf), "+02:00")
		})
	}
}
