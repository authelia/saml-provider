// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"io"
	"net/http"

	"authelia.com/provider/saml"
)

// cookieSize returns how many bytes the name and the value of a cookie have together, which is what browsers limit. The
// value is written in quotation marks if it has a space or a comma, which count too, and the attributes don't.
func cookieSize(name, value string) int {
	written := (&http.Cookie{Name: name, Value: value}).String() //nolint:gosec // It is only measured.

	return len(written) - len("=")
}

func randomBytes(n int) []byte {
	rv := make([]byte, n)

	if _, err := io.ReadFull(saml.RandReader, rv); err != nil {
		panic(err)
	}

	return rv
}
