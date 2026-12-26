// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestMemorySessionRevocationStore(t *testing.T) {
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	clock := &movingClock{now: now}
	store := NewMemorySessionRevocationStore(2)
	store.Clock = clock

	revoke := func(issued, revokedAt, expires time.Duration, keys ...string) error {
		return store.RevokeSessions(t.Context(), keys, SessionRevocation{IssueInstant: now.Add(issued), RevokedAt: now.Add(revokedAt), Expires: now.Add(expires)})
	}
	records := func(keys ...string) []SessionRevocation {
		t.Helper()

		got, err := store.SessionRevocations(t.Context(), keys)
		require.NoError(t, err)

		return got
	}

	require.NoError(t, revoke(2, 1, time.Hour, "a"))
	assert.Equal(t, []SessionRevocation{{IssueInstant: now.Add(2), RevokedAt: now.Add(1), Expires: now.Add(time.Hour)}}, records("b", "a"))
	assert.Empty(t, records("b"))

	require.NoError(t, revoke(1, 3, time.Minute, "a"))
	assert.Equal(t, []SessionRevocation{{IssueInstant: now.Add(2), RevokedAt: now.Add(3), Expires: now.Add(time.Hour)}}, records("a"))

	assert.ErrorIs(t, revoke(0, 0, time.Hour, "b", "c"), ErrSessionRevocationStoreFull)
	assert.Empty(t, records("b", "c"))

	clock.now = now.Add(time.Hour - time.Nanosecond)

	require.NoError(t, revoke(0, 0, 2*time.Hour, "b", "b"))
	assert.Len(t, records("a", "b"), 2)
	assert.ErrorIs(t, revoke(0, 0, 2*time.Hour, "c"), ErrSessionRevocationStoreFull)

	clock.now = now.Add(time.Hour)

	require.NoError(t, revoke(0, 0, 2*time.Hour, "c"))
	assert.Empty(t, records("a"))
	assert.Len(t, records("b", "c"), 2)
}

func TestSessionRevocationEnds(t *testing.T) {
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	revocation := SessionRevocation{IssueInstant: now, RevokedAt: now}

	for name, tc := range map[string]struct {
		issued, created time.Duration
		ends            bool
	}{
		"before both":                         {-1, -1, true},
		"at both":                             {0, 0, true},
		"assertion arrived late":              {0, time.Minute, true},
		"made before by a clock that differs": {time.Minute, 0, true},
		"another login":                       {1, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.ends, revocation.ends(&SAMLSession{IssueInstant: now.Add(tc.issued), CreatedAt: now.Add(tc.created)}))
		})
	}
}

func TestLogoutRefersToSession(t *testing.T) {
	for name, tc := range map[string]struct {
		logout  func(*SAMLSession)
		session func(*SAMLSession)
		ends    bool
	}{
		"same index":             {ends: true},
		"no index in the logout": {logout: func(s *SAMLSession) { s.SessionIndexes = nil }, ends: true},
		"one of several indexes": {logout: func(s *SAMLSession) { s.SessionIndexes = []string{"zero", "one"} }, ends: true},
		"another index":          {logout: func(s *SAMLSession) { s.SessionIndexes = []string{"two"} }},
		"session has no index":   {session: func(s *SAMLSession) { s.SessionIndexes = nil }},
		"another principal":      {session: func(s *SAMLSession) { s.NameID.Value = "bob" }},
		"another issuer":         {session: func(s *SAMLSession) { s.Issuer = "https://other.example.com" }},
		"another format":         {session: func(s *SAMLSession) { s.NameID.Format = string(saml.PersistentNameIDFormat) }},
		"unspecified format":     {session: func(s *SAMLSession) { s.NameID.Format = string(saml.UnspecifiedNameIDFormat) }, ends: true},
		"qualifiers omitted":     {logout: func(s *SAMLSession) { s.NameID.NameQualifier, s.NameID.SPNameQualifier = "", "" }, ends: true},
		"value split differently": {
			logout:  func(s *SAMLSession) { s.NameID.Value, s.SessionIndexes = "alic", []string{"eone"} },
			session: func(s *SAMLSession) { s.NameID.Value, s.SessionIndexes = "alice", []string{"one"} },
		},
	} {
		t.Run(name, func(t *testing.T) {
			build := func(mutate func(*SAMLSession)) *SAMLSession {
				session := &SAMLSession{
					Issuer:         idp1,
					NameID:         saml.NameID{Value: "alice", NameQualifier: idp1, SPNameQualifier: "https://sp.example.com"},
					SessionIndexes: []string{"one"},
				}
				if mutate != nil {
					mutate(session)
				}

				return session
			}

			logout, session := build(tc.logout), build(tc.session)
			assert.Equal(t, tc.ends, logout.refersTo(session))
			assert.False(t, logout.refersTo(nil))

			store := NewMemorySessionRevocationStore(0)
			require.NoError(t, store.RevokeSessions(t.Context(), logout.revokedKeys(), SessionRevocation{Expires: time.Now().Add(time.Hour)}))

			records, err := store.SessionRevocations(t.Context(), session.keys())
			require.NoError(t, err)
			assert.Equal(t, tc.ends, len(records) != 0)

			for _, key := range session.keys() {
				assert.LessOrEqual(t, len(key), 80)
				assert.NotContains(t, key, "alice")
			}
		})
	}
}

type movingClock struct {
	now time.Time
}

func (c *movingClock) Now() time.Time {
	return c.now
}

type recordingRevocationStore struct {
	SessionRevocationStore
	expires              []time.Time
	revokeErr, lookupErr error
}

func (s *recordingRevocationStore) RevokeSessions(ctx context.Context, keys []string, revocation SessionRevocation) error {
	if s.revokeErr != nil {
		return s.revokeErr
	}

	s.expires = append(s.expires, revocation.Expires)

	return s.SessionRevocationStore.RevokeSessions(ctx, keys, revocation)
}

func (s *recordingRevocationStore) SessionRevocations(ctx context.Context, keys []string) ([]SessionRevocation, error) {
	if s.lookupErr != nil {
		return nil, s.lookupErr
	}

	return s.SessionRevocationStore.SessionRevocations(ctx, keys)
}
