// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package testhook

// VerifiedAssertion returns the *samlsp.VerifiedAssertion of a *saml.Assertion that nothing verified. Package samlsp
// sets it.
var VerifiedAssertion func(assertion any) any
