// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// Package testhook has what package saml lends to package testsaml, so that the API of package saml itself has no
// function that is only for tests.
package testhook

// VerifiedAssertion returns the *samlsp.VerifiedAssertion of a *saml.Assertion that nothing verified. Package samlsp
// sets it.
var VerifiedAssertion func(assertion any) any
