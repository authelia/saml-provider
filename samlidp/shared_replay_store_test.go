// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestIdentityProviderSharedReplayStoreClock(t *testing.T) {
	now := time.Date(2015, 12, 1, 0, 0, 0, 0, time.UTC)

	testCases := []struct {
		name     string
		have     saml.Clock
		expected int
	}{
		{name: "OfTheProvider", expected: 1},
		{name: "OfTheStore", have: saml.FixedClock(now.Add(time.Hour))},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := saml.NewMemoryReplayStore(4)
			store.Clock = tc.have
			idp := &Provider{Store: &Store{ReplayStore: store}, Config: &Config{Clock: saml.FixedClock(now)}}

			require.NoError(t, idp.checkReplay(t.Context(), replayKindAuthnRequest, "sp", "id", now.Add(time.Minute)))
			assert.Equal(t, tc.expected, store.Len())

			if tc.expected != 0 {
				assert.ErrorIs(t, idp.checkReplay(t.Context(), replayKindAuthnRequest, "sp", "id", now.Add(time.Minute)), saml.ErrReplayed)
			}
		})
	}
}
