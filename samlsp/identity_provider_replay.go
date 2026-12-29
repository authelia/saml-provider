// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"errors"
	"time"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

// replayStore returns the ReplayStore of the service provider, or one that fails if the Store has none, so that every
// assertion is refused rather than accepted without the check.
func (sp *Provider) replayStore(ctx context.Context) saml.ReplayStore {
	return samlcore.ReplayStoreWithClock(sp.Store.GetReplayStore(ctx), sp.Config.GetClock(ctx))
}

// checkReplay consumes the IDs of the assertions of one Response in the ReplayStore of the service provider, which MUST
// ensure that a bearer assertion is not used twice (SAMLProf §4.1.4.5). The error is ErrReplayed if any of them was used
// before, ErrRequestNotCurrent if one expired before the store was asked, and ErrServerError if the store failed, in which
// case the assertions must not be used either. Every assertion is used once here, also one without a OneTimeUse condition.
//
// It must only be called for assertions that have passed every other check, so that a message which is refused uses nothing
// up, and only the identity provider can add to the store. For the same reason the store records all of them or none.
func (sp *Provider) checkReplay(ctx context.Context, assertions ...*saml.Assertion) error {
	messages := make([]samlcore.ReplayMessage, 0, len(assertions))

	for _, assertion := range assertions {
		if assertion.ID == "" {
			return responseFailure(saml.ErrInvalidResponse, errors.New("the assertion has no ID"))
		}

		messages = append(messages, samlcore.ReplayMessage{Issuer: assertion.Issuer.Value, ID: assertion.ID, Expires: sp.replayExpiry(ctx, assertion)})
	}

	return sp.consumeAssertions(ctx, messages)
}

// replayExpiry returns the time until which the assertion can be used to log in.
//
// It is valid until the sooner of MaxIssueDelay after its IssueInstant and the NotOnOrAfter of its bearer
// confirmation. One confirmation that holds is enough (errata E26), and which of them does may differ between two
// responses, as it depends on the request IDs that are possible, so it is the latest NotOnOrAfter that counts. One with a
// OneTimeUse condition is remembered for as long as checkOneTimeUse needs, as the answer to a query may have it later.
func (sp *Provider) replayExpiry(ctx context.Context, assertion *saml.Assertion) time.Time {
	var expires time.Time

	if assertion.Subject != nil {
		for _, confirmation := range assertion.Subject.SubjectConfirmations {
			data := confirmation.SubjectConfirmationData
			if confirmation.Method == samlcore.BearerSubjectConfirmationMethod && data != nil && data.NotOnOrAfter.After(expires) {
				expires = data.NotOnOrAfter.Time
			}
		}
	}

	if oldest := assertion.IssueInstant.Add(sp.maxIssueDelay(ctx)); oldest.Before(expires) {
		expires = oldest
	}

	if isOneTimeUse(assertion) && assertion.Conditions.NotOnOrAfter.After(expires) {
		expires = assertion.Conditions.NotOnOrAfter.Time
	}

	return expires
}

// checkLogoutResponseReplay consumes the ID of a LogoutResponse in the ReplayStore of the service provider (SAMLSec
// §6.1.2), until it is too old to be accepted. The errors are those of checkReplay. It must only be called for a response
// that the identity provider signed and that has passed every other check, so that nobody else can add to the store.
func (sp *Provider) checkLogoutResponseReplay(ctx context.Context, resp *saml.LogoutResponse) error {
	if resp.ID == "" {
		return responseFailure(saml.ErrInvalidResponse, errors.New("the logout response has no ID"))
	}

	return samlcore.ConsumeMessage(ctx, sp.replayStore(ctx), sp.Config.GetClock(ctx), sp.clockSkew(ctx), replayKindLogoutResponse,
		samlcore.FirstSet(sp.Config.GetEntityID(ctx), samlcore.UrlString(sp.Config.GetMetadataURL(ctx))), resp.Issuer.Value, resp.ID,
		resp.IssueInstant.Add(sp.maxIssueDelay(ctx)))
}

// checkOneTimeUse consumes the ID of every one of the assertions, which answer a query, that has a OneTimeUse condition in
// the ReplayStore of the service provider. The same assertion should then not have been processed before (SAMLCore
// §2.5.1.5), be it for a query or for single sign-on. The errors are those of checkReplay, and like that it must only be
// called once every one of the assertions has passed every other check, and records all of them or none.
//
// The Conditions limit how long the assertion can be used. It is remembered for MaxIssueDelay if they have no
// NotOnOrAfter, as the store can't keep it forever: the answer to an AttributeQuery or AuthnQuery is then too old, but not
// that to an AssertionIDRequest.
func (sp *Provider) checkOneTimeUse(ctx context.Context, assertions []saml.Assertion, now time.Time) error {
	var messages []samlcore.ReplayMessage

	for i := range assertions {
		assertion := &assertions[i]
		if !isOneTimeUse(assertion) {
			continue
		}

		if assertion.ID == "" {
			return responseFailure(saml.ErrInvalidResponse, errors.New("the assertion has no ID"))
		}

		expires := assertion.Conditions.NotOnOrAfter.Time
		if expires.IsZero() {
			expires = now.Add(sp.maxIssueDelay(ctx))
		}

		messages = append(messages, samlcore.ReplayMessage{Issuer: assertion.Issuer.Value, ID: assertion.ID, Expires: expires})
	}

	if err := sp.consumeAssertions(ctx, messages); err != nil {
		return replayFailure(err)
	}

	return nil
}

func isOneTimeUse(assertion *saml.Assertion) bool {
	return assertion.Conditions != nil && assertion.Conditions.OneTimeUse != nil
}

// consumeAssertions records the assertions in the ReplayStore until they expire, or none of them if it returns an error.
func (sp *Provider) consumeAssertions(ctx context.Context, assertions []samlcore.ReplayMessage) error {
	return samlcore.ConsumeMessages(ctx, sp.replayStore(ctx), sp.Config.GetClock(ctx), sp.clockSkew(ctx), replayKindAssertion,
		samlcore.FirstSet(sp.Config.GetEntityID(ctx), samlcore.UrlString(sp.Config.GetMetadataURL(ctx))), assertions)
}
