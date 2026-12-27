// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"io"

	"authelia.com/provider/saml"
)

// randomBytes returns n random bytes, and panics if there are none.
//
// ASVS v5.0.0-11.5.1: the bytes are those of a CSPRNG, crypto/rand, and there is no weaker fallback.
func randomBytes(n int) []byte {
	rv := make([]byte, n)

	if _, err := io.ReadFull(saml.RandReader, rv); err != nil {
		panic(err)
	}

	return rv
}
