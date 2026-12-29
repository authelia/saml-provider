// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"time"

	"authelia.com/provider/saml"
)

// SessionRevocationStore records which sessions a logout ended, until they would have expired. A service provider that
// runs as several instances must give them a store that they share, or a session ends only at the instance that received
// the LogoutRequest. The clocks of the instances must agree: a session made just before a logout by an instance whose clock
// is ahead may otherwise remain, if its assertion was also issued later than SessionRevocation.IssueInstant.
//
// A key stands for the sessions of a principal, for those of a principal with one SessionIndex, or for the session that was
// made from one assertion. It is at most 80 bytes
// of printable ASCII, and holds nothing secret or personal. It must be safe for concurrent use.
type SessionRevocationStore interface {
	// RevokeSessions records revocation for each of keys. If there is one for a key already, the later of each of the times
	// must be kept, and that must not race with another call. It returns an error unless all of them are recorded.
	RevokeSessions(ctx context.Context, keys []string, revocation SessionRevocation) error

	// SessionRevocations returns the records for keys, in any order and without those that there are none for. It must
	// return an error if it can't tell.
	SessionRevocations(ctx context.Context, keys []string) ([]SessionRevocation, error)
}

// SessionRevocation records that the sessions of a key are ended.
type SessionRevocation struct {
	// IssueInstant ends the sessions made from an assertion that was issued no later, by the clock of the identity
	// provider. Those are the ones whose assertion arrives after the logout.
	IssueInstant time.Time

	// RevokedAt ends the sessions that were made no later, by the clock of the service provider. They are ended whenever
	// their assertion was issued, as the clocks of an identity provider that runs as several instances may differ.
	RevokedAt time.Time

	// Expires is when the record may be forgotten, as no session that it ends can be left.
	Expires time.Time
}

// ends returns whether the record, which is for one of the keys of session, ends it.
func (r SessionRevocation) ends(session *SAMLSession) bool {
	return !session.IssueInstant.After(r.IssueInstant) || !session.CreatedAt.After(r.RevokedAt)
}

// MemorySessionRevocationStore is a SessionRevocationStore in the memory of the process. It is emptied by a restart, after
// which a session that was ended is accepted again until it expires, unless the key that signs the sessions has changed.
type MemorySessionRevocationStore struct {
	// Clock gives the time that records expire at. If it is nil, it is that of the system. It must not be ahead of that of
	// the CookieSessionProvider.
	Clock saml.Clock

	mu        sync.RWMutex
	capacity  int
	records   map[string]SessionRevocation
	nextSweep time.Time
}

// NewMemorySessionRevocationStore returns a MemorySessionRevocationStore for at most capacity keys, or
// DefaultMemorySessionRevocationStoreCapacity if it is not positive. A key is never forgotten early to make room.
func NewMemorySessionRevocationStore(capacity int) *MemorySessionRevocationStore {
	if capacity <= 0 {
		capacity = DefaultMemorySessionRevocationStoreCapacity
	}

	return &MemorySessionRevocationStore{capacity: capacity, records: map[string]SessionRevocation{}}
}

// RevokeSessions implements SessionRevocationStore.
func (s *MemorySessionRevocationStore) RevokeSessions(_ context.Context, keys []string, revocation SessionRevocation) error {
	now := clockTime(s.Clock)

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.records)+len(keys) > s.capacity || !now.Before(s.nextSweep) {
		for key, record := range s.records {
			if !record.Expires.After(now) {
				delete(s.records, key)
			}
		}

		s.nextSweep = now.Add(sessionRevocationSweepInterval)
	}

	added := map[string]struct{}{}

	for _, key := range keys {
		if _, ok := s.records[key]; !ok {
			added[key] = struct{}{}
		}
	}

	if len(s.records)+len(added) > s.capacity {
		return ErrSessionRevocationStoreFull
	}

	for _, key := range keys {
		record := s.records[key]
		s.records[key] = SessionRevocation{
			IssueInstant: latest(record.IssueInstant, revocation.IssueInstant),
			RevokedAt:    latest(record.RevokedAt, revocation.RevokedAt),
			Expires:      latest(record.Expires, revocation.Expires),
		}
	}

	return nil
}

// SessionRevocations implements SessionRevocationStore.
func (s *MemorySessionRevocationStore) SessionRevocations(_ context.Context, keys []string) ([]SessionRevocation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var revocations []SessionRevocation

	for _, key := range keys {
		if record, ok := s.records[key]; ok {
			revocations = append(revocations, record)
		}
	}

	return revocations, nil
}

func latest(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}

	return b
}

// keys returns the keys that the session is ended by: that of its principal, that of each of its SessionIndexes, and that of
// its assertion.
func (s *SAMLSession) keys() []string {
	return append(append(s.indexKeys(), s.key("principal")), s.assertionKeys()...)
}

// ownKeys returns the keys to record to end the session s alone: those of its SessionIndexes, or that of its assertion if it
// has none, as the principal may have other sessions. There are none if it can't be told from those.
func (s *SAMLSession) ownKeys() []string {
	if len(s.SessionIndexes) == 0 {
		return s.assertionKeys()
	}

	return s.indexKeys()
}

func (s *SAMLSession) assertionKeys() []string {
	if s.AssertionID == "" {
		return nil
	}

	return []string{s.key("assertion", s.AssertionID)}
}

// revokedKeys returns the keys to record to end the sessions that s refers to: those of its SessionIndexes, or that of the
// principal if it has none (SAMLCore §3.7.3.1).
func (s *SAMLSession) revokedKeys() []string {
	if len(s.SessionIndexes) == 0 {
		return []string{s.key("principal")}
	}

	return s.indexKeys()
}

func (s *SAMLSession) indexKeys() []string {
	keys := make([]string, 0, len(s.SessionIndexes)+2)
	for _, index := range s.SessionIndexes {
		keys = append(keys, s.key("session", index))
	}

	return keys
}

// key returns the key for the principal of s and parts. The parts are digested with their lengths, so that no two lists of
// them share a key. A NameID without a Format has the unspecified one (SAMLCore §2.2.2).
func (s *SAMLSession) key(kind string, parts ...string) string {
	format := s.NameID.Format
	if format == "" {
		format = string(saml.UnspecifiedNameIDFormat)
	}

	digest := sha256.New()

	var length [8]byte

	for _, part := range append([]string{s.Issuer, format, s.NameID.Value, s.NameID.NameQualifier, s.NameID.SPNameQualifier}, parts...) {
		binary.BigEndian.PutUint64(length[:], uint64(len(part)))
		digest.Write(length[:])
		digest.Write([]byte(part))
	}

	return kind + ":" + hex.EncodeToString(digest.Sum(nil))
}
