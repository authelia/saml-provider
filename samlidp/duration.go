// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"time"

	"authelia.com/provider/saml"
)

// newXSDDuration returns d as an xsd:duration, or the empty duration, which is absent, if d is zero.
func newXSDDuration(d time.Duration) saml.XSDDuration {
	if d == 0 {
		return ""
	}

	text, _ := saml.Duration(d).MarshalText()

	return saml.XSDDuration(text)
}
