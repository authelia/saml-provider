// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package timeutil

import (
	"fmt"
	"time"
)

// Skew is how far the clock of another party may be behind or ahead of the clock of this one.
type Skew time.Duration

// NewSkew returns the clock skew that a MaxClockSkew field allows: DefaultMaxClockSkew if it isn't set, and none
// if it is negative.
func NewSkew(setting time.Duration) Skew {
	if setting == 0 {
		return Skew(DefaultMaxClockSkew)
	}

	return Skew(max(setting, 0))
}

// BeforeValidity reports whether now is before a NotBefore, allowing for the clock skew: it is so until
// the clock skew before notBefore, and not at that instant.
//
// ASVS v5.0.0-9.2.1: a token must not be accepted before its validity period begins.
func (s Skew) BeforeValidity(notBefore, now time.Time) bool {
	return now.Before(notBefore.Add(-time.Duration(s)))
}

// PastValidity reports whether now is at or after a NotOnOrAfter, allowing for the clock skew: it is so from
// the clock skew after notOnOrAfter, and at that instant. The zero time is in the past, so a caller for which a
// time that is absent means no limit checks for that first.
//
// ASVS v5.0.0-9.2.1: a token must not be accepted once its validity period has ended.
func (s Skew) PastValidity(notOnOrAfter, now time.Time) bool {
	return !now.Before(notOnOrAfter.Add(time.Duration(s)))
}

// ExpiredAt reports whether a validUntil has passed, allowing for the clock skew (SAMLMeta §2.3.2, SAML2Int
// SDP-G01), as PastValidity does for a NotOnOrAfter. The zero time counts as no validUntil.
func (s Skew) ExpiredAt(validUntil, now time.Time) bool {
	return !validUntil.IsZero() && s.PastValidity(validUntil, now)
}

// ValidBeyond reports whether a validUntil is further than maxValidity after now, allowing for the clock skew, as
// the clock of the publisher that worked the validUntil out may be ahead (SAML2Int SDP-MD03 and SDP-G01).
func (s Skew) ValidBeyond(validUntil, now time.Time, maxValidity time.Duration) bool {
	return validUntil.After(now.Add(maxValidity).Add(time.Duration(s)))
}

// CheckIssueInstant returns an error if a message, which what names in the error, is older than maxAge or was
// issued in the future. An IssueInstant with a maximum age is a validity period that begins at the IssueInstant
// and ends maxAge after it, and is checked as one: the message is accepted from the clock skew before its
// IssueInstant, inclusive, to maxAge and the clock skew after it, exclusive. Every check of the age of a message in
// this package is this one.
func (s Skew) CheckIssueInstant(what string, issueInstant, now time.Time, maxAge time.Duration) error {
	if expires := issueInstant.Add(maxAge); s.PastValidity(expires, now) {
		return fmt.Errorf("%s expired at %s", what, expires)
	}

	if s.BeforeValidity(issueInstant, now) {
		return fmt.Errorf("%s issued in the future at %s", what, issueInstant)
	}

	return nil
}
