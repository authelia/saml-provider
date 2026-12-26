// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/xml"
	"time"

	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlutil"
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
	return m.Round(time.Millisecond).UTC().Format(timeutil.TimeFormat)
}

// UnmarshalText implements [encoding.TextUnmarshaler]. White space around the time is ignored, as xs:dateTime
// collapses it.
func (m *RelaxedTime) UnmarshalText(text []byte) error {
	text = bytes.Trim(text, xmlutil.XMLWhiteSpace)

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
// another party stated is one of the methods of ClockSkew: with now on the clock of this party, the time is valid from
// the clock skew before its NotBefore, inclusive, to the clock skew after its NotOnOrAfter, exclusive.
