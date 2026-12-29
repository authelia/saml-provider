// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/statuscheck"
)

// UntrustedValue returns s, cut to maxUntrustedValueLength bytes with the length that it had if it is longer.
//
// ASVS v5.0.0-1.3.3: untrusted input has to be trimmed if it is too long for where it goes, here a log.
func UntrustedValue(s string) string {
	if len(s) > MaxUntrustedValueLength {
		return fmt.Sprintf("%s... (%d bytes)", strings.ToValidUTF8(s[:MaxUntrustedValueLength], ""), len(s))
	}

	return s
}

// VersionError returns nil if version is 2.0, and otherwise the error for a request with that version.
// SAMLCore §3.2.2.2 defines RequestVersionTooHigh and RequestVersionTooLow for a major version other than
// 2. Any other version has no second level status.
func VersionError(version string) error {
	if version == "2.0" {
		return nil
	}

	debug := fmt.Sprintf("expected SAML request version 2.0 got %v", version)

	majorString, minorString, found := strings.Cut(version, ".")
	if !found {
		return saml.ErrVersionMismatch.WithDebug(debug)
	}

	major, err := strconv.Atoi(majorString)
	if err != nil {
		return saml.ErrVersionMismatch.WithDebug(debug)
	}

	if _, err = strconv.Atoi(minorString); err != nil {
		return saml.ErrVersionMismatch.WithDebug(debug)
	}

	switch {
	case major > 2:
		return saml.ErrRequestVersionTooHigh.WithDebug(debug)
	case major < 2:
		return saml.ErrRequestVersionTooLow.WithDebug(debug)
	default:
		return saml.ErrVersionMismatch.WithDebug(debug)
	}
}

// ErrorStatusCodes returns the Status that reports e to a party that is not authenticated, which must be told no more than
// the status codes. They are those of e, or Responder alone if its top-level code is not one that an error may have
// (SAMLCore §3.2.2.2), and a second-level code that is not an absolute URI is left out.
//
// ASVS v5.0.0-16.5.1: an error must not expose internal data, so a party that is not authenticated is only told generic
// codes.
func ErrorStatusCodes(e *saml.StatusError) saml.Status {
	switch e.TopLevelField {
	case saml.StatusRequester, saml.StatusResponder, saml.StatusVersionMismatch:
	default:
		return saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusResponder}}
	}

	status := saml.Status{StatusCode: saml.StatusCode{Value: e.TopLevelField}}

	if statuscheck.IsCodeURI(e.SecondLevelField) {
		status.StatusCode.StatusCode = &saml.StatusCode{Value: e.SecondLevelField}
	}

	return status
}

// ErrorStatus returns the Status that reports e to a party that is authenticated: that of ErrorStatusCodes with the
// StatusMessage and the StatusDetail of e and, if exposeDebug, its debug message. It also returns an error for each child
// of the StatusDetail that was left out, as it isn't in a namespace that it declares.
func ErrorStatus(e *saml.StatusError, exposeDebug bool) (saml.Status, []error) {
	status := ErrorStatusCodes(e)

	if e.StatusMessageField != "" {
		status.StatusMessage = &saml.StatusMessage{Value: e.StatusMessageField}
	}

	var (
		children []*etree.Element
		refused  []error
	)

	for _, child := range e.StatusDetailField {
		if err := statuscheck.DetailChild(child); err != nil {
			refused = append(refused, err)

			continue
		}

		children = append(children, child.Copy())
	}

	// ASVS v5.0.0-13.4.2, v5.0.0-16.5.1: debugging information must not be exposed in production, so it is left out
	// unless exposeDebug is set.
	if exposeDebug && e.DebugField != "" {
		children = append(children, newDebugStatusDetail(e.DebugField))
	}

	if len(children) != 0 {
		status.StatusDetail = &saml.StatusDetail{Children: children}
	}

	return status, refused
}

// newDebugStatusDetail returns the Debug element for the debug message.
func newDebugStatusDetail(debug string) *etree.Element {
	el := etree.NewElement("Debug")
	el.CreateAttr("xmlns", saml.StatusDetailDebugNamespace)
	el.SetText(xmlText(debug))

	return el
}

// xmlText returns s with every character that an XML 1.0 document can't hold replaced by U+FFFD.
func xmlText(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t', r == '\n', r == '\r':
			return r
		case r < 0x20, r == 0xFFFE, r == 0xFFFF:
			return unicode.ReplacementChar
		default:
			return r
		}
	}, strings.ToValidUTF8(s, string(unicode.ReplacementChar)))
}
