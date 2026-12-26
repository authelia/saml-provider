// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"authelia.com/provider/saml/internal/testhook"
)

// VerifiedAssertion is an assertion that a ServiceProvider accepted: it was issued by the identity provider, is signed
// or was received in a message that is, is for this service provider and is valid now, was not used before, and
// answers one of the requests that it was parsed for, or none if ServiceProviderConfig.AllowIDPInitiated allows that.
//
// Only ServiceProvider.ParseResponse, ParseXMLResponse and ParseXMLArtifactResponse return one, so a function that
// takes a VerifiedAssertion, such as the one that creates a session, can't be given an assertion that was only read
// from a message. The zero value has no assertion. A test makes one with the NewAssertion function of package testsaml/verified.
type VerifiedAssertion struct {
	assertion *Assertion
}

// Assertion returns the assertion, which is nil for the zero value and for nil. It must not be changed.
func (v *VerifiedAssertion) Assertion() *Assertion {
	if v == nil {
		return nil
	}

	return v.assertion
}

// verifiedAssertion returns assertion as one that was verified, for the functions that return an accepted assertion,
// and nil with the error if there is one.
func verifiedAssertion(assertion *Assertion, err error) (*VerifiedAssertion, error) {
	if err != nil || assertion == nil {
		return nil, err
	}

	return &VerifiedAssertion{assertion: assertion}, nil
}

func init() {
	testhook.VerifiedAssertion = func(assertion any) any {
		return &VerifiedAssertion{assertion: assertion.(*Assertion)}
	}
}
