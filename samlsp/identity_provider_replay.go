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
	return sp.storeWithClock(ctx, sp.Store.GetReplayStore(ctx))
}

// storeWithClock returns store with the Clock of the service provider if it is the one that a Store makes when it has
// none, and one that fails if it is nil.
func (sp *Provider) storeWithClock(ctx context.Context, store saml.ReplayStore) saml.ReplayStore {
	switch store := store.(type) {
	case nil:
		return samlcore.NoReplayStore{}
	case samlcore.DefaultReplayStore:
		return store.WithClock(sp.Config.GetClock(ctx))
	default:
		return store
	}
}

// checkReplay consumes the IDs of the assertions of one Response in the ReplayStore of the service provider, which MUST
// ensure that a bearer assertion is not used twice (SAMLProf §4.1.4.5). The error is ErrReplayed if any of them was used
// before, ErrRequestNotCurrent if one expired before the store was asked, and ErrServerError if the store failed, in which
// case the assertions must not be used either. That an assertion has a OneTimeUse condition makes no difference, as every
// one is used once (SAMLCore §2.5.1.5).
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
// responses, as it depends on the request IDs that are possible, so it is the latest NotOnOrAfter that counts.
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

	return expires
}

// consumeAssertions records the assertions in the ReplayStore until they expire, or none of them if it returns an error.
func (sp *Provider) consumeAssertions(ctx context.Context, assertions []samlcore.ReplayMessage) error {
	return samlcore.ConsumeMessages(ctx, sp.replayStore(ctx), sp.Config.GetClock(ctx), sp.clockSkew(ctx), replayKindAssertion,
		samlcore.FirstSet(sp.Config.GetEntityID(ctx), samlcore.UrlString(sp.Config.GetMetadataURL(ctx))), assertions)
}
