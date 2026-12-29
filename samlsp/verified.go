// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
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
type VerifiedAssertion struct {
	assertion    *saml.Assertion
	inResponseTo string
}

// Assertion returns the assertion, which is nil for the zero value and for nil. It must not be changed.
func (v *VerifiedAssertion) Assertion() *saml.Assertion {
	if v == nil {
		return nil
	}

	return v.assertion
}

// InResponseTo returns the ID of the request that the response with the assertion answered, which is one of those that it
// was parsed for, or whatever Config.ValidateRequestID accepted. It is empty for a response that no request asked for, and
// for the zero value and nil. The application can use it to find what it stored for the login.
func (v *VerifiedAssertion) InResponseTo() string {
	if v == nil {
		return ""
	}

	return v.inResponseTo
}

// bearerInResponseTo returns the InResponseTo of the first bearer confirmation of the assertion that has one.
func bearerInResponseTo(assertion *saml.Assertion) string {
	if assertion == nil || assertion.Subject == nil {
		return ""
	}

	for _, confirmation := range assertion.Subject.SubjectConfirmations {
		if data := confirmation.SubjectConfirmationData; confirmation.Method == samlcore.BearerSubjectConfirmationMethod && data != nil && data.InResponseTo != "" {
			return data.InResponseTo
		}
	}

	return ""
}

func init() {
	testhook.VerifiedAssertion = func(assertion any) any {
		verified := &VerifiedAssertion{assertion: assertion.(*saml.Assertion)}
		verified.inResponseTo = bearerInResponseTo(verified.assertion)

		return verified
	}

	sphook.Of = func(provider any) sphook.API {
		sp := provider.(*Provider)

		return sphook.API{
			ValidateSignature: sp.validateSignature,
			IDPSigningCerts:   sp.getIDPSigningCerts,
			ParseArtifactResponse: func(ctx context.Context, el *etree.Element, possibleRequestIDs []string, artifactRequestID string, now time.Time) (*saml.Assertion, error) {
				verified, err := sp.parseArtifactResponse(ctx, el, possibleRequestIDs, artifactRequestID, now)

				return verified.Assertion(), err
			},
			PostSOAP: sp.postSOAP,
			CheckReplay: func(ctx context.Context, assertion *saml.Assertion) error {
				return sp.checkReplay(ctx, assertion)
			},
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
