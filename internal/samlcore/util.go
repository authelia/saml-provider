// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"io"

	"authelia.com/provider/saml"
)

// RandomBytes returns n bytes from saml.RandReader, and panics if they can't be read.
func RandomBytes(n int) []byte {
	rv := make([]byte, n)

	if _, err := io.ReadFull(saml.RandReader, rv); err != nil {
		panic(err)
	}

	return rv
}
