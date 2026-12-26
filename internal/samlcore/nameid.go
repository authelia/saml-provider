// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"authelia.com/provider/saml"
)

// NameIDFormatDefinesQualifiers reports whether format says what NameQualifier and SPNameQualifier mean, which only the
// persistent and transient formats do (SAMLCore §8.3.7, §8.3.8). They SHOULD be omitted with any other (SAMLCore
// §2.2.2).
func NameIDFormatDefinesQualifiers(format string) bool {
	return format == string(saml.PersistentNameIDFormat) || format == string(saml.TransientNameIDFormat)
}

// IsUnspecifiedNameIDFormat reports whether format leaves the format open, as SAMLCore §3.4.1.1
// describes: the 1.1 URI of errata E84, the 2.0 URI it replaced, or none.
func IsUnspecifiedNameIDFormat(format string) bool {
	switch format {
	case "", string(saml.UnspecifiedNameIDFormat), UnspecifiedNameIDFormat:
		return true
	default:
		return false
	}
}
