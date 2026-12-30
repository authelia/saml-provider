// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestServiceProviderSharedReplayStoreClock(t *testing.T) {
	now := time.Date(2015, 12, 1, 0, 0, 0, 0, time.UTC)
	store := saml.NewMemoryReplayStore(4)
	sp := &Provider{Store: &Store{ReplayStore: store}, Config: &Config{Clock: saml.FixedClock(now)}}
	assertions := []samlcore.ReplayMessage{{Issuer: "idp", ID: "id", Expires: now.Add(time.Minute)}}

	require.NoError(t, sp.consumeAssertions(t.Context(), assertions))
	assert.Equal(t, 1, store.Len())
	assert.ErrorIs(t, sp.consumeAssertions(t.Context(), assertions), saml.ErrReplayed)

	require.NoError(t, sp.artifactReplayStore(t.Context()).Consume(t.Context(), "artifact", now.Add(time.Minute)))
	assert.Equal(t, 2, store.Len())
}
