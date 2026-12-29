// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestSPRemembersAOneTimeUseLoginForAsLongAsItsConditionsHold(t *testing.T) {
	now := testNow()

	testCases := []struct {
		name     string
		have     *saml.Conditions
		expected time.Duration
	}{
		{name: "NoConditions", expected: time.Minute},
		{name: "NotOneTimeUse", have: &saml.Conditions{NotOnOrAfter: saml.RelaxedTime{Time: now.Add(8 * time.Hour)}}, expected: time.Minute},
		{name: "OneTimeUse", have: &saml.Conditions{NotOnOrAfter: saml.RelaxedTime{Time: now.Add(8 * time.Hour)}, OneTimeUse: &saml.OneTimeUse{}}, expected: 8 * time.Hour},
		{name: "OneTimeUseWithoutNotOnOrAfter", have: &saml.Conditions{OneTimeUse: &saml.OneTimeUse{}}, expected: time.Minute},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := &expiryStore{}
			sp := &Provider{Store: &Store{ReplayStore: store}, Config: &Config{Clock: testClock{}, EntityID: "https://sp.example.com", MaxClockSkew: -1}}

			require.NoError(t, sp.checkReplay(t.Context(), &saml.Assertion{
				ID: "id-assertion", IssueInstant: saml.RelaxedTime{Time: now}, Conditions: tc.have,
				Subject: &saml.Subject{SubjectConfirmations: []saml.SubjectConfirmation{{
					Method:                  samlcore.BearerSubjectConfirmationMethod,
					SubjectConfirmationData: &saml.SubjectConfirmationData{NotOnOrAfter: saml.RelaxedTime{Time: now.Add(time.Minute)}},
				}}},
			}))

			assert.WithinDuration(t, now.Add(tc.expected), store.expires, time.Second)
		})
	}
}

type expiryStore struct {
	saml.ReplayStore

	expires time.Time
}

func (s *expiryStore) Consume(_ context.Context, _ string, expires time.Time) error {
	s.expires = expires

	return nil
}

var (
	_ saml.ReplayStore = (*expiryStore)(nil)
)
