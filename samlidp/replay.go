// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"time"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

// PrincipalReplayStore is an optional interface of a ReplayStore, for one that limits how many keys it holds for one
// principal. An AuthnRequest need not be signed, so a user who is logged in can make any number of them, each of which
// is recorded. A store with a fixed capacity that refuses every message once it is full, as MemoryReplayStore does,
// would otherwise let one user stop everyone from logging in.
//
// Provider calls ConsumeForPrincipal in place of Consume for an AuthnRequest that it answers for a session that
// identifies its principal. A store that has no such limit doesn't need it.
type PrincipalReplayStore interface {
	saml.ReplayStore

	// ConsumeForPrincipal is Consume for a key that is recorded for principal. It returns ErrReplayPrincipalLimit,
	// which may be wrapped, if key was not recorded because the store holds as many keys as it allows for principal.
	// The key alone decides whether it is a replay: one that was recorded for another principal, or by Consume, is
	// ErrReplayed.
	//
	// The principal is never empty, and has the form of a key: it is a digest, which holds nothing personal.
	ConsumeForPrincipal(ctx context.Context, principal, key string, expires time.Time) error
}

// ServiceProviderReplayStore is an optional interface of a ReplayStore, for one that limits how many keys it holds for
// one service provider. Each request that a service provider signs is recorded, and it can sign any number of them. A
// store with a fixed capacity that refuses every message once it is full, as MemoryReplayStore does, would otherwise
// let one service provider, or whoever has its key, stop everyone from logging in at any other.
//
// Provider calls ConsumeForServiceProvider in place of Consume for every request that a service provider sends itself,
// which is all but an AuthnRequest, and for an artifact that it resolves. A store that has no such limit doesn't need
// it.
type ServiceProviderReplayStore interface {
	saml.ReplayStore

	// ConsumeForServiceProvider is Consume for a key that is recorded for serviceProvider. It returns
	// ErrReplayServiceProviderLimit, which may be wrapped, if key was not recorded because the store holds as many keys
	// as it allows for serviceProvider. The key alone decides whether it is a replay, as for ConsumeForPrincipal.
	//
	// The serviceProvider is never empty, and has the form of a key: it is a digest of the entity ID.
	ConsumeForServiceProvider(ctx context.Context, serviceProvider, key string, expires time.Time) error
}

// replayStore returns the ReplayStore of the identity provider, or one that fails if the Store has none, so that every
// message is refused rather than accepted without the check.
//
// ASVS v5.0.0-16.5.3: an error must not fail open. Without a store every message is refused, rather than accepted
// unchecked.
func (idp *Provider) replayStore(ctx context.Context) saml.ReplayStore {
	switch store := idp.Store.GetReplayStore(ctx).(type) {
	case nil:
		return samlcore.NoReplayStore{}
	case samlcore.DefaultReplayStore:
		return store.WithClock(idp.Config.GetClock(ctx))
	default:
		return store
	}
}

// checkReplay consumes the ID of a message of the kind, which issuer sent to this identity provider, in the
// ReplayStore. The message states that it is valid until expires, which is its IssueInstant and its maximum age,
// or its NotOnOrAfter. It is accepted until MaxClockSkew after that (SAML2Int SDP-G01), and the ID stays in the
// store for MaxClockSkew longer still, for instances whose clocks differ. An ID is unique to the party that assigned it
// (SAMLCore §1.3.4), so it is recorded for the issuer, and one service provider can't use up the IDs of another.
//
// It must only be called for a message that is authenticated, or that the identity provider is about to act on for an
// authenticated user, and has passed every other check, so that nobody else can fill the store. That is after the
// signature is verified and after the checks of the request stage, so the endpoint for the response is already resolved
// from metadata. Every handler of a request calls it: ServeSSO and ServeECP through AuthnRequest.CheckReplay,
// LogoutRequest.Validate, the assertion query and request services, and the Validate of the name identifier management
// and mapping requests.
//
// The error is a StatusError. A replay is ErrReplayed, which is Requester with RequestDenied, as is
// ErrRequestNotCurrent, for a message that expired before the store was asked. A failure of the store is
// ErrServerError, which is Responder, as the message is refused although nothing is known to be wrong with it.
//
// A ServiceProviderReplayStore limits how many IDs it records for one issuer.
//
// ASVS v5.0.0-6.8.3, v5.0.0-15.4.2: a message must be accepted only once, and the check and its effect be one
// operation. The ID is looked up and recorded by a single Consume, and kept until the message has expired.
func (idp *Provider) checkReplay(ctx context.Context, kind, issuer, id string, expires time.Time) error {
	return samlcore.ConsumeMessage(ctx, idp.serviceProviderReplayStore(ctx, issuer), idp.Config.GetClock(ctx), idp.clockSkew(ctx), kind, idp.entityID(ctx), issuer, id, expires)
}

// serviceProviderReplayStore returns the ReplayStore of the identity provider, which records every key for the service
// provider with the entity ID if it is a ServiceProviderReplayStore.
//
// ASVS v5.0.0-2.4.1: excessive calls must not exhaust a quota. A store can limit the IDs of one service provider, as
// the default does, so that it can't fill the store for all others.
func (idp *Provider) serviceProviderReplayStore(ctx context.Context, entityID string) saml.ReplayStore {
	store := idp.replayStore(ctx)

	if limited, ok := store.(ServiceProviderReplayStore); ok {
		return serviceProviderReplayStore{store: limited, serviceProvider: samlcore.ReplayKey(replayKindServiceProvider, idp.entityID(ctx), entityID)}
	}

	return store
}

// serviceProviderReplayStore is a ReplayStore that records every key in store for serviceProvider.
type serviceProviderReplayStore struct {
	store           ServiceProviderReplayStore
	serviceProvider string
}

// Consume implements ReplayStore.
func (s serviceProviderReplayStore) Consume(ctx context.Context, key string, expires time.Time) error {
	return s.store.ConsumeForServiceProvider(ctx, s.serviceProvider, key, expires)
}

// checkPrincipalReplay is checkReplay for an AuthnRequest that is answered for the principal, which is that of
// replayPrincipal, or empty if it isn't known. A PrincipalReplayStore limits how many IDs it records for one. It isn't
// recorded for the issuer: the request need not be signed, so that a user could use up what the service provider has.
//
// ASVS v5.0.0-2.4.1: excessive calls must not exhaust a quota. A store can limit the IDs of one principal, as the
// default does, so that a user can't fill the store for all others.
func (idp *Provider) checkPrincipalReplay(ctx context.Context, principal, kind, issuer, id string, expires time.Time) error {
	store := idp.replayStore(ctx)

	if limited, ok := store.(PrincipalReplayStore); ok && principal != "" {
		store = principalReplayStore{store: limited, principal: principal}
	}

	return samlcore.ConsumeMessage(ctx, store, idp.Config.GetClock(ctx), idp.clockSkew(ctx), kind, idp.entityID(ctx), issuer, id, expires)
}

// principalReplayStore is a ReplayStore that records every key in store for principal.
type principalReplayStore struct {
	store     PrincipalReplayStore
	principal string
}

// Consume implements ReplayStore.
func (s principalReplayStore) Consume(ctx context.Context, key string, expires time.Time) error {
	return s.store.ConsumeForPrincipal(ctx, s.principal, key, expires)
}

// replayPrincipal returns what a PrincipalReplayStore knows the principal of session by, or an empty string if the
// session doesn't identify one. It is taken from what stays the same for a user who logs in again, as far as the
// session has it, so that another session is not another allowance.
//
// ASVS v5.0.0-14.2.6: no more sensitive data than is needed may be exposed, so the store is given a SHA-256 digest of
// the identifier.
func (idp *Provider) replayPrincipal(ctx context.Context, session *saml.Session) string {
	if session == nil {
		return ""
	}

	for _, identifier := range []struct{ name, value string }{
		{"PrincipalKey", session.PrincipalKey},
		{"SubjectID", session.SubjectID},
		{"UserName", session.UserName},
		{"NameID", session.NameID},
		{"ID", session.ID},
	} {
		if identifier.value != "" {
			return samlcore.ReplayKey(replayKindPrincipal, idp.entityID(ctx), identifier.name, identifier.value)
		}
	}

	return ""
}

// CheckReplay consumes the ID of the request in the ReplayStore of the identity provider, and returns an error
// if the request was consumed before. ServeSSO calls it once the SessionProvider has returned a session, and
// before the assertion is made, so an application that serves requests with its own handler must do the same.
//
// It is not part of Validate, because a SessionProvider that shows a login form re-presents the same request
// when the form is posted, perhaps several times, which is not a replay: the request is only used up when it is
// answered for a session. That also means the store only ever holds requests of authenticated users, as an
// AuthnRequest need not be signed. The ID is recorded for the issuer until the request would be refused for its
// age, which is MaxAuthnRequestAge and MaxClockSkew after its IssueInstant, and MaxClockSkew longer.
//
// If the store is a PrincipalReplayStore, as the default is, the ID is recorded for the principal of Session, which an
// application with its own handler must set first. A user who has reached the limit of the store is refused, and nobody
// else is.
//
// It must only be called after Validate has returned nil. The error is a StatusError: ErrReplayed for a replay,
// which is Requester with RequestDenied, and ErrServerError if the store failed, which is Responder, in which
// case the request must not be answered with an assertion either.
//
// ASVS v5.0.0-6.8.3: a message must be accepted only once. A request is used up when it is answered for a session, and
// an error means that it must not be answered with an assertion.
func (req *AuthnRequest) CheckReplay() error {
	if req.Request.Issuer == nil {
		return errors.New("the request has no issuer: call Validate first")
	}

	ctx := samlcore.RequestContext(req.HTTPRequest)

	return req.IDP.checkPrincipalReplay(ctx, req.IDP.replayPrincipal(ctx, req.Session), replayKindAuthnRequest, req.Request.Issuer.Value,
		req.Request.ID, req.Request.IssueInstant.Add(req.IDP.maxAuthnRequestAge(ctx)))
}

// checkReplay consumes the ID of the request in the ReplayStore of the identity provider. It is the last check of
// Validate, so the request is verified and its response endpoint resolved. The ID is recorded until the request
// would be refused for its age, which is MaxClockSkew after the sooner of its NotOnOrAfter and MaxIssueDelay after
// its IssueInstant, and MaxClockSkew longer.
//
// ASVS v5.0.0-6.8.3: a message must be accepted only once. The ID of a LogoutRequest is recorded until the request has
// expired.
func (req *LogoutRequest) checkReplay() error {
	expires := req.Request.IssueInstant.Add(req.IDP.maxIssueDelay(samlcore.RequestContext(req.HTTPRequest)))
	if notOnOrAfter := req.Request.NotOnOrAfter; notOnOrAfter != nil && notOnOrAfter.Before(expires) {
		expires = notOnOrAfter.Time
	}

	return req.IDP.checkReplay(samlcore.RequestContext(req.HTTPRequest), samlcore.ReplayKindLogoutRequest, req.Request.Issuer.Value,
		req.Request.ID, expires)
}
