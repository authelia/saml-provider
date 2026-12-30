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
	"authelia.com/provider/saml/samlsp"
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

	testCases := []struct {
		name                    string
		haveIssued, haveCreated time.Duration
		expected                bool
	}{
		{"BeforeBoth", -1, -1, true},
		{"AtBoth", 0, 0, true},
		{"AssertionArrivedLate", 0, time.Minute, true},
		{"MadeBeforeByAClockThatDiffers", time.Minute, 0, true},
		{"AnotherLogin", 1, 1, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, revocation.ends(&SAMLSession{IssueInstant: now.Add(tc.haveIssued), CreatedAt: now.Add(tc.haveCreated)}))
		})
	}
}

func TestLogoutRefersToSession(t *testing.T) {
	testCases := []struct {
		name           string
		haveLogout     func(*SAMLSession)
		haveSession    func(*SAMLSession)
		haveNoProvider bool
		expected       bool
	}{
		{name: "SameIndex", expected: true},
		{name: "NoIndexInTheLogout", haveLogout: func(s *SAMLSession) { s.SessionIndexes = nil }, expected: true},
		{name: "OneOfSeveralIndexes", haveLogout: func(s *SAMLSession) { s.SessionIndexes = []string{"zero", "one"} }, expected: true},
		{name: "AnotherIndex", haveLogout: func(s *SAMLSession) { s.SessionIndexes = []string{"two"} }},
		{name: "SessionHasNoIndex", haveSession: func(s *SAMLSession) { s.SessionIndexes = nil }},
		{name: "AnotherPrincipal", haveSession: func(s *SAMLSession) { s.NameID.Value = "bob" }},
		{name: "AnotherIssuer", haveSession: func(s *SAMLSession) { s.Issuer = "https://other.example.com" }},
		{name: "AnotherFormat", haveSession: func(s *SAMLSession) { s.NameID.Format = string(saml.PersistentNameIDFormat) }},
		{name: "UnspecifiedFormat", haveSession: func(s *SAMLSession) { s.NameID.Format = string(saml.UnspecifiedNameIDFormat) }, expected: true},
		{name: "QualifiersOmittedInTheLogout", haveLogout: func(s *SAMLSession) { s.NameID.NameQualifier, s.NameID.SPNameQualifier = "", "" }, expected: true},
		{name: "QualifiersOmittedInTheSession", haveSession: func(s *SAMLSession) { s.NameID.NameQualifier, s.NameID.SPNameQualifier = "", "" }, expected: true},
		{name: "QualifiersOmittedInBoth", haveLogout: func(s *SAMLSession) { s.NameID.NameQualifier = "" }, haveSession: func(s *SAMLSession) { s.NameID.SPNameQualifier = "" }, expected: true},
		{name: "AnotherNameQualifier", haveLogout: func(s *SAMLSession) { s.NameID.NameQualifier = "https://other.example.com" }},
		{name: "AnotherSPNameQualifier", haveLogout: func(s *SAMLSession) { s.NameID.SPNameQualifier = "https://affiliation.example.com" }},
		{name: "AnotherSPNameQualifierWithoutAnIndex", haveLogout: func(s *SAMLSession) {
			s.NameID.SPNameQualifier, s.SessionIndexes = "https://affiliation.example.com", nil
		}},
		{
			name:        "AffiliationInBoth",
			haveLogout:  func(s *SAMLSession) { s.NameID.SPNameQualifier = "https://affiliation.example.com" },
			haveSession: func(s *SAMLSession) { s.NameID.SPNameQualifier = "https://affiliation.example.com" },
			expected:    true,
		},
		{name: "AffiliationOmittedInTheLogout", haveLogout: func(s *SAMLSession) { s.NameID.SPNameQualifier = "" }, haveSession: func(s *SAMLSession) { s.NameID.SPNameQualifier = "https://affiliation.example.com" }},
		{name: "AnotherSPNameQualifierWithoutAServiceProvider", haveNoProvider: true, haveLogout: func(s *SAMLSession) { s.NameID.SPNameQualifier = "https://affiliation.example.com" }, expected: true},
		{
			name:        "ValueSplitDifferently",
			haveLogout:  func(s *SAMLSession) { s.NameID.Value, s.SessionIndexes = "alic", []string{"eone"} },
			haveSession: func(s *SAMLSession) { s.NameID.Value, s.SessionIndexes = "alice", []string{"one"} },
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			build := func(mutate func(*SAMLSession)) *SAMLSession {
				session := &SAMLSession{
					Issuer:         idp1,
					NameID:         saml.NameID{Value: "alice", NameQualifier: idp1, SPNameQualifier: "https://sp.example.com"},
					SessionIndexes: []string{"one"},
					AssertionID:    "id-assertion",
				}
				if mutate != nil {
					mutate(session)
				}

				return session
			}

			provider := CookieSessionProvider{ServiceProvider: &samlsp.Provider{Config: &samlsp.Config{EntityID: "https://sp.example.com"}}}
			if tc.haveNoProvider {
				provider.ServiceProvider = nil
			}

			logout, session := provider.qualified(t.Context(), build(tc.haveLogout)), provider.qualified(t.Context(), build(tc.haveSession))
			assert.Equal(t, tc.expected, logout.refersTo(session))
			assert.False(t, logout.refersTo(provider.qualified(t.Context(), nil)))

			store := NewMemorySessionRevocationStore(0)
			require.NoError(t, store.RevokeSessions(t.Context(), logout.revokedKeys(), SessionRevocation{Expires: time.Now().Add(time.Hour)}))

			records, err := store.SessionRevocations(t.Context(), session.keys())
			require.NoError(t, err)
			assert.Equal(t, tc.expected, len(records) != 0)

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
