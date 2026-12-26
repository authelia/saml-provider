// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"authelia.com/provider/saml"
)

// signingMethodAllows reports whether a key of that many bits is within the sizes that the entity supports with the
// algorithm.
func signingMethodAllows(m saml.SigningMethod, bits int) bool {
	return (m.MinKeySize <= 0 || bits >= m.MinKeySize) && (m.MaxKeySize <= 0 || bits <= m.MaxKeySize)
}
