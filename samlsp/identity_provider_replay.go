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
//
// ASVS v5.0.0-16.5.3: without a store every assertion is refused, and not accepted without the check.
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

// checkReplay consumes the ID of an assertion in the ReplayStore of the service provider, which MUST ensure that a
// bearer assertion is not used twice (SAMLProf §4.1.4.5). The error is ErrReplayed if the assertion was used before,
// ErrRequestNotCurrent if it expired before the store was asked, and ErrServerError if the store failed, in which case
// the assertion must not be used either. That an assertion has a OneTimeUse condition makes no difference, as every one
// is used once (SAMLCore §2.5.1.5).
//
// It must only be called for an assertion that has passed every other check and that is about to be returned, so that
// a message which is refused uses nothing up, and only the identity provider can add to the store.
//
// The assertion is valid until the sooner of MaxIssueDelay after its IssueInstant and the NotOnOrAfter of its bearer
// confirmation. One confirmation that holds is enough (errata E26), and which of them does may differ between two
// responses, as it depends on the request IDs that are possible, so it is the latest NotOnOrAfter that counts.
//
// ASVS v5.0.0-6.8.3: an assertion is used only once within its validity period, on any binding.
//
// ASVS v5.0.0-15.4.2: the check and the record are one operation of the store, so two requests at once can't both pass.
func (sp *Provider) checkReplay(ctx context.Context, assertion *saml.Assertion) error {
	if assertion.ID == "" {
		return responseFailure(saml.ErrInvalidResponse, errors.New("the assertion has no ID"))
	}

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

	return samlcore.ConsumeMessage(ctx, sp.replayStore(ctx), sp.Config.GetClock(ctx), sp.clockSkew(ctx), replayKindAssertion,
		samlcore.FirstSet(sp.Config.GetEntityID(ctx), samlcore.UrlString(sp.Config.GetMetadataURL(ctx))), assertion.Issuer.Value, assertion.ID, expires)
}
