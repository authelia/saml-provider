package saml

import (
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"time"
)

// RelaxedTime is a time of a SAML document, an xs:dateTime. It is a [time.Time], whose methods it has, which is written
// in UTC to the millisecond, as SAMLCore §1.3.3 requires, and read from any of the forms of xs:dateTime that other
// parties write. An attribute whose time is zero is left out when it is marshalled, as one that is not set.
type RelaxedTime struct {
	time.Time
}

// MarshalText implements [encoding.TextMarshaler].
func (m RelaxedTime) MarshalText() ([]byte, error) {
	// According to section 1.2.2 of the OASIS SAML 1.1 spec, we can't trust
	// other applications to handle time resolution finer than a millisecond.
	//
	// The time MUST be expressed in UTC.
	return []byte(m.String()), nil
}

// AppendText implements [encoding.TextAppender].
func (m RelaxedTime) AppendText(b []byte) ([]byte, error) {
	return append(b, m.String()...), nil
}

// MarshalXMLAttr implements [xml.MarshalerAttr]. It leaves out the attribute if the time is zero.
func (m RelaxedTime) MarshalXMLAttr(name xml.Name) (xml.Attr, error) {
	if m.IsZero() {
		return xml.Attr{}, nil
	}

	return xml.Attr{Name: name, Value: m.String()}, nil
}

// MarshalJSON implements [json.Marshaler], with the text that MarshalText returns.
func (m RelaxedTime) MarshalJSON() ([]byte, error) {
	return json.Marshal(m.String())
}

// UnmarshalJSON implements [json.Unmarshaler], with the text that UnmarshalText reads.
func (m *RelaxedTime) UnmarshalJSON(data []byte) error {
	var text string

	if err := json.Unmarshal(data, &text); err != nil {
		return err
	}

	return m.UnmarshalText([]byte(text))
}

// String implements [fmt.Stringer].
func (m RelaxedTime) String() string {
	return m.Round(time.Millisecond).UTC().Format(timeFormat)
}

// UnmarshalText implements [encoding.TextUnmarshaler]. White space around the time is ignored, as xs:dateTime
// collapses it.
func (m *RelaxedTime) UnmarshalText(text []byte) error {
	text = bytes.Trim(text, xmlWhiteSpace)

	if len(text) == 0 {
		*m = RelaxedTime{}

		return nil
	}

	var first error

	for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02T15:04:05.999999999"} {
		t, err := time.Parse(layout, string(text))
		if err == nil {
			*m = RelaxedTime{Time: t.Round(time.Millisecond)}

			return nil
		}

		first = cmp.Or(first, err)
	}

	return first
}

// The validity of a message is the half-open interval from its NotBefore to its NotOnOrAfter (SAMLCore §2.5.1.2),
// and SAML2Int SDP-G01 requires clock skew to be allowed for at each end of it, so every check of a time that
// another party stated is one of the methods of clockSkew: with now on the clock of this party, the time is valid from
// the clock skew before its NotBefore, inclusive, to the clock skew after its NotOnOrAfter, exclusive.

// clockSkew is how far the clock of another party may be behind or ahead of the clock of this one.
type clockSkew time.Duration

// newClockSkew returns the clock skew that a MaxClockSkew field allows: defaultMaxClockSkew if it isn't set, and none
// if it is negative.
func newClockSkew(setting time.Duration) clockSkew {
	if setting == 0 {
		return clockSkew(defaultMaxClockSkew)
	}

	return clockSkew(max(setting, 0))
}

// beforeValidity reports whether now is before a NotBefore, allowing for the clock skew: it is so until
// the clock skew before notBefore, and not at that instant.
func (s clockSkew) beforeValidity(notBefore, now time.Time) bool {
	return now.Before(notBefore.Add(-time.Duration(s)))
}

// pastValidity reports whether now is at or after a NotOnOrAfter, allowing for the clock skew: it is so from
// the clock skew after notOnOrAfter, and at that instant. The zero time is in the past, so a caller for which a
// time that is absent means no limit checks for that first.
func (s clockSkew) pastValidity(notOnOrAfter, now time.Time) bool {
	return !now.Before(notOnOrAfter.Add(time.Duration(s)))
}

// expiredAt reports whether a validUntil has passed, allowing for the clock skew (SAMLMeta §2.3.2, SAML2Int
// SDP-G01), as pastValidity does for a NotOnOrAfter. The zero time counts as no validUntil.
func (s clockSkew) expiredAt(validUntil, now time.Time) bool {
	return !validUntil.IsZero() && s.pastValidity(validUntil, now)
}

// optionalTime returns t to be written as an optional attribute, or nil if it is zero, which is one that isn't set.
// Written out it would be a time in the year 1, which says that something has long expired.
func optionalTime(t time.Time) *RelaxedTime {
	if t.IsZero() {
		return nil
	}

	return &RelaxedTime{Time: t}
}

// roleExpiredAt is expiredAt for the validUntil of a role or an affiliation, which is nil if there is none.
func (s clockSkew) roleExpiredAt(validUntil *RelaxedTime, now time.Time) bool {
	return validUntil != nil && s.expiredAt(validUntil.Time, now)
}

// validBeyond reports whether a validUntil is further than maxValidity after now, allowing for the clock skew, as
// the clock of the publisher that worked the validUntil out may be ahead (SAML2Int SDP-MD03 and SDP-G01).
func (s clockSkew) validBeyond(validUntil, now time.Time, maxValidity time.Duration) bool {
	return validUntil.After(now.Add(maxValidity).Add(time.Duration(s)))
}

// checkIssueInstant returns an error if a message, which what names in the error, is older than maxAge or was
// issued in the future. An IssueInstant with a maximum age is a validity period that begins at the IssueInstant
// and ends maxAge after it, and is checked as one: the message is accepted from the clock skew before its
// IssueInstant, inclusive, to maxAge and the clock skew after it, exclusive. Every check of the age of a message in
// this package is this one.
func (s clockSkew) checkIssueInstant(what string, issueInstant, now time.Time, maxAge time.Duration) error {
	if expires := issueInstant.Add(maxAge); s.pastValidity(expires, now) {
		return fmt.Errorf("%s expired at %s", what, expires)
	}

	if s.beforeValidity(issueInstant, now) {
		return fmt.Errorf("%s issued in the future at %s", what, issueInstant)
	}

	return nil
}
