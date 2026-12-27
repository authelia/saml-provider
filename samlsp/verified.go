// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/sphook"
	"authelia.com/provider/saml/internal/testhook"
)

// VerifiedAssertion is an assertion that a Provider accepted: it was issued by the identity provider, is signed or was
// received in a message that is, is for this service provider and is valid now, was not used before, and answers one of
// the requests that it was parsed for, or none if Config.AllowIDPInitiated allows that.
//
// Only Provider.ParseResponse, ParseXMLResponse and ParseXMLArtifactResponse return one, so a function that takes a
// VerifiedAssertion, such as the one that creates a session, can't be given an assertion that was only read from a
// message. The zero value has no assertion. A test makes one with the NewAssertion function of package
// testsaml/verified.
//
// ASVS v5.0.0-9.2.2: that an assertion was verified for a login is part of its type, so one that wasn't can't be used
// to create a session.
type VerifiedAssertion struct {
	assertion *saml.Assertion
}

// Assertion returns the assertion, which is nil for the zero value and for nil. It must not be changed.
func (v *VerifiedAssertion) Assertion() *saml.Assertion {
	if v == nil {
		return nil
	}

	return v.assertion
}

// verifiedAssertion returns assertion as one that was verified, for the functions that return an accepted assertion,
// and nil with the error if there is one.
func verifiedAssertion(assertion *saml.Assertion, err error) (*VerifiedAssertion, error) {
	if err != nil || assertion == nil {
		return nil, err
	}

	return &VerifiedAssertion{assertion: assertion}, nil
}

func init() {
	testhook.VerifiedAssertion = func(assertion any) any {
		return &VerifiedAssertion{assertion: assertion.(*saml.Assertion)}
	}

	sphook.Of = func(provider any) sphook.API {
		sp := provider.(*Provider)

		return sphook.API{
			ValidateSignature:     sp.validateSignature,
			IDPSigningCerts:       sp.getIDPSigningCerts,
			ParseArtifactResponse: sp.parseArtifactResponse,
			PostSOAP:              sp.postSOAP,
			CheckReplay:           sp.checkReplay,
			ElementDecrypter:      sp.elementDecrypter,
			IDPElementEncrypter:   sp.idpElementEncrypter,
			MessageSigningContext: sp.messageSigningContext,
			SignsAuthnRequests:    sp.signsAuthnRequests,
			CurrentReplayStore: func(ctx context.Context) (saml.ReplayStore, error) {
				current, err := sp.withCurrentIDPMetadata(ctx)
				if err != nil {
					return nil, err
				}

				return current.replayStore(ctx), nil
			},
		}
	}
}
