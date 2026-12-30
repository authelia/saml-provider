// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestConsumeMessages(t *testing.T) {
	now := time.Date(2026, time.December, 30, 12, 0, 0, 0, time.UTC)
	valid := now.Add(time.Minute)

	testCases := []struct {
		name     string
		have     []ReplayMessage
		expected error
		length   int
	}{
		{name: "None"},
		{name: "One", have: []ReplayMessage{{Issuer: "idp", ID: "a", Expires: valid}}, length: 1},
		{name: "Several", have: []ReplayMessage{{Issuer: "idp", ID: "a", Expires: valid}, {Issuer: "idp", ID: "b", Expires: valid}}, length: 2},
		{name: "SameIDOfAnotherIssuer", have: []ReplayMessage{{Issuer: "idp", ID: "a", Expires: valid}, {Issuer: "other", ID: "a", Expires: valid}}, length: 2},
		{name: "SameIDTwice", have: []ReplayMessage{{Issuer: "idp", ID: "a", Expires: valid}, {Issuer: "idp", ID: "a", Expires: valid}}, expected: saml.ErrReplayed},
		{name: "OneExpired", have: []ReplayMessage{{Issuer: "idp", ID: "a", Expires: valid}, {Issuer: "idp", ID: "b", Expires: now}}, expected: saml.ErrRequestNotCurrent, length: 1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := saml.NewMemoryReplayStore(8)
			store.Clock = saml.FixedClock(now)

			err := ConsumeMessages(t.Context(), store, store.Clock, 0, "assertion", "sp", tc.have)
			require.ErrorIs(t, err, tc.expected)
			assert.Equal(t, tc.length, store.Len())
		})
	}

	t.Run("WithoutAStore", func(t *testing.T) {
		err := ConsumeMessages(t.Context(), NoReplayStore{}, nil, 0, "assertion", "sp", testReplayMessages(valid))
		assert.ErrorIs(t, err, saml.ErrServerError)
	})

	t.Run("DefaultStore", func(t *testing.T) {
		store := DefaultReplayStore{Store: saml.NewMemoryReplayStore(8)}
		store.Store.Clock = saml.FixedClock(now)

		require.NoError(t, ConsumeMessages(t.Context(), store, store.Store.Clock, 0, "assertion", "sp", testReplayMessages(valid)))
		assert.ErrorIs(t, ConsumeMessages(t.Context(), store.WithClock(store.Store.Clock), store.Store.Clock, 0, "assertion", "sp", testReplayMessages(valid)), saml.ErrReplayed)
	})
}

func testReplayMessages(expires time.Time) []ReplayMessage {
	return []ReplayMessage{{Issuer: "idp", ID: "a", Expires: expires}, {Issuer: "idp", ID: "b", Expires: expires}}
}
