// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestJWTSessionCodecSessionNotOnOrAfter(t *testing.T) {
	testCases := []struct {
		name     string
		have     []time.Duration
		ignore   bool
		expected time.Duration
		err      error
	}{
		// SAMLProf §4.1.4.3 (errata E26).
		{name: "ShouldLastForMaxAgeWithout", expected: time.Hour},
		{name: "ShouldEndAtSessionNotOnOrAfter", have: []time.Duration{time.Minute}, expected: time.Minute},
		{name: "ShouldEndAtEarliest", have: []time.Duration{30 * time.Minute, time.Minute, 2 * time.Minute}, expected: time.Minute},
		{name: "ShouldNotOutlastMaxAge", have: []time.Duration{2 * time.Hour}, expected: time.Hour},
		{name: "ShouldRefuseReached", have: []time.Duration{0}, err: ErrSessionExpired},
		{name: "ShouldRefusePassed", have: []time.Duration{time.Minute, -time.Minute}, err: ErrSessionExpired},
		{name: "ShouldIgnoreWhenOptedOut", have: []time.Duration{-time.Minute}, ignore: true, expected: time.Hour},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
			codec := newTestSessionCodec(t)
			setTestNow(t, now)

			codec.Clock, codec.MaxAge, codec.IgnoreSessionNotOnOrAfter = testClock{}, time.Hour, tc.ignore

			assertion := &saml.Assertion{AuthnStatements: []saml.AuthnStatement{{}}}
			for _, end := range tc.have {
				assertion.AuthnStatements = append(assertion.AuthnStatements, saml.AuthnStatement{SessionNotOnOrAfter: &saml.RelaxedTime{Time: now.Add(end)}})
			}

			session, err := codec.New(t.Context(), assertion)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, now.Add(tc.expected), session.(JWTSessionClaims).Expiry.Time().UTC())
		})
	}
}
