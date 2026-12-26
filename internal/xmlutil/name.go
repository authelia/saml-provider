// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlutil

import (
	"unicode"
	"unicode/utf8"
)

// IsNCName reports whether s is a name without a colon, as the NCName production of Namespaces in XML 1.0 defines
// it.
func IsNCName(s string) bool {
	// Ranging over invalid UTF-8 yields U+FFFD, which is a NameStartChar, so the bytes are checked first.
	if s == "" || !utf8.ValidString(s) {
		return false
	}

	for i, r := range s {
		if !isNameStartChar(r) && (i == 0 || !isNameChar(r)) {
			return false
		}
	}

	return true
}

// isNameStartChar reports whether r is a NameStartChar of XML 1.0 §2.3, but for the colon.
func isNameStartChar(r rune) bool {
	return unicode.Is(nameStartChars, r)
}

// isNameChar reports whether r is a NameChar of XML 1.0 §2.3 that is not a NameStartChar.
func isNameChar(r rune) bool {
	return r == '-' || r == '.' || ('0' <= r && r <= '9') || r == 0xB7 ||
		(0x300 <= r && r <= 0x36F) || (0x203F <= r && r <= 0x2040)
}
