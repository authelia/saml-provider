// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestLogoutRequestOutlivesTheAssertion(t *testing.T) {
	testCases := []struct {
		name     string
		have     []time.Duration
		expected time.Duration
	}{
		// SAMLCore §3.7.3.2.
		{name: "ShouldExpireWithTheLatestAssertion", have: []time.Duration{time.Hour, 2 * time.Hour, time.Minute}, expected: 2 * time.Hour},
		{name: "ShouldExpireWithTheLogoutWhenThatIsLater", have: []time.Duration{time.Second}, expected: 5 * time.Minute},
		{name: "ShouldExpireWithTheLogoutWhenUnknown", have: []time.Duration{0}, expected: 5 * time.Minute},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, _ := logoutTestIDP(t)
			metadata := test.SP.Metadata(context.Background())

			participants := make([]SessionParticipant, 0, len(tc.have))
			for _, lifetime := range tc.have {
				var notOnOrAfter time.Time
				if lifetime != 0 {
					notOnOrAfter = testNow().Add(lifetime)
				}

				participants = append(participants, SessionParticipant{
					ServiceProviderEntityID: metadata.EntityID,
					NameID:                  saml.NameID{Value: "alice"},
					SessionIndex:            "index",
					NotOnOrAfter:            notOnOrAfter,
				})
			}

			r := httptest.NewRequest(http.MethodGet, "/logout", nil)

			state := newLogoutState(r.Context(), &test.IDP, participants, "")
			require.Len(t, state.Participants, 1)

			request, err := test.IDP.makeLogoutRequest(r, state, &state.Participants[0], metadata, &metadata.SPSSODescriptors[0].SingleLogoutServices[0])
			require.NoError(t, err)
			assert.True(t, request.NotOnOrAfter.Equal(testNow().Add(tc.expected)), "%s", request.NotOnOrAfter)
		})
	}
}

func TestSessionParticipantHasTheExpiryOfTheAssertion(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().AssertionLifetime = time.Hour

	req := issuanceAssertion(t, test, &saml.Session{ID: "f00d", NameID: "alice"})
	test.Store().SessionParticipantProvider = &propagationSessionProvider{}
	req.Session = &saml.Session{ID: "f00d", NameID: "alice"}

	participant, err := req.sessionParticipant()
	require.NoError(t, err)
	assert.True(t, participant.NotOnOrAfter.Equal(testNow().Add(time.Hour)))
}
