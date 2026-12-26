// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// Package verified makes a saml.VerifiedAssertion for the test of code that takes one.
package verified

import (
	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/testhook"
)

// NewAssertion returns assertion as a [saml.VerifiedAssertion], although nothing verified it. It is for a test of code
// that takes one, such as a session provider, and must not be used otherwise: a VerifiedAssertion is what says that a
// service provider accepted the assertion.
func NewAssertion(assertion *saml.Assertion) *saml.VerifiedAssertion {
	return testhook.VerifiedAssertion(assertion).(*saml.VerifiedAssertion)
}
