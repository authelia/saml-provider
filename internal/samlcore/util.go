// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"io"

	"authelia.com/provider/saml"
)

// RandomBytes returns n bytes from saml.RandReader, and panics if they can't be read.
//
// ASVS v5.0.0-11.5.1, v5.0.0-16.5.3: what must not be guessed has to come from a CSPRNG, and a failure of it must not
// fail open. The bytes are those of crypto/rand, and there is no weaker fallback.
func RandomBytes(n int) []byte {
	rv := make([]byte, n)

	if _, err := io.ReadFull(saml.RandReader, rv); err != nil {
		panic(err)
	}

	return rv
}
