// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import "authelia.com/provider/saml/samlsp"

// AssertionHandler is an interface implemented by types that can handle
// assertions and add extra functionality.
type AssertionHandler interface {
	HandleAssertion(assertion *samlsp.VerifiedAssertion) error
}
