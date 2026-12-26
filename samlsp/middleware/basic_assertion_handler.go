// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"authelia.com/provider/saml/samlsp"
)

// NopAssertionHandler is an implementation of AssertionHandler that does nothing.
type NopAssertionHandler struct{}

// HandleAssertion is called and passed a SAML assertion. This implementation does nothing.
func (as NopAssertionHandler) HandleAssertion(_ *samlsp.VerifiedAssertion) error {
	return nil
}

var (
	_ AssertionHandler = NopAssertionHandler{}
)
