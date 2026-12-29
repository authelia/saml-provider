// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"fmt"
	"time"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

// SessionParticipant is a service provider that received an assertion for a session (SAMLProfiles §4.4.2).
type SessionParticipant struct {
	ServiceProviderEntityID string
	NameID                  saml.NameID
	SessionIndex            string
	IssueInstant            time.Time

	// NotOnOrAfter is the latest NotOnOrAfter of the assertion. A LogoutRequest to the service provider doesn't expire
	// before it (SAMLCore §3.7.3.2). If it is zero, the request expires after LogoutStateLifetime.
	NotOnOrAfter time.Time

	// NameIDEncrypted is whether the NameID was asserted as an EncryptedID. A LogoutRequest to the service
	// provider then identifies the principal with an EncryptedID too, so that the identifier which was kept
	// from intermediaries at login isn't shown to them at logout.
	NameIDEncrypted bool

	// IdentityProviderEntityID is the entity ID that the identity provider had when it asserted to the service
	// provider, which is the Issuer of the response. A LogoutRequest to the service provider must have it as its Issuer
	// (SAMLProfiles §4.4.4.1), so it is sent in the context that Config.LogoutContext derives with it. It may be empty,
	// which is not checked.
	IdentityProviderEntityID string
}

// SessionParticipantProvider is set in Store.SessionParticipantProvider. With it the identity provider records every
// service provider that receives an assertion, so that a logout can reach them (SAMLProfiles §4.4.2). An AuthnRequest
// built outside ServeSSO or ServeIDPInitiated must set Session, or MakeResponse returns an error, as the participant
// can't be recorded without it.
type SessionParticipantProvider interface {
	// AddSessionParticipant records participant for session. It is called each time a response with an assertion is
	// sent, before it is sent, and an error stops it being sent. Checking that the session's participants aren't
	// closed and recording the participant must be one atomic operation with respect to CloseSessionParticipants for
	// the session, such as a conditional insert, or under the same lock. Once CloseSessionParticipants has been called
	// for the session, or once the session has been ended, it must return an error, such as
	// ErrSessionParticipantsClosed. The same participant may be added more than once.
	//
	// ASVS v5.0.0-15.4.2: a check and the action that depends on it must be one atomic operation; an implementation
	// must check that the session is open as it records the participant.
	AddSessionParticipant(ctx context.Context, session *saml.Session, participant SessionParticipant) error

	// CloseSessionParticipants is called when a logout of session begins. It returns the participants of the session
	// and stops AddSessionParticipant from recording any more, as one atomic operation with respect to
	// AddSessionParticipant for the session, so that a participant is either returned or refused. A session whose
	// participants are closed must no longer be returned by the SessionProvider, even if ending it fails, so that the
	// user authenticates again to a new session rather than being refused every assertion.
	CloseSessionParticipants(ctx context.Context, session *saml.Session) ([]SessionParticipant, error)

	// SessionParticipants returns the participants of session without closing them. It is used to find the NameID
	// that was asserted to a service provider, when an assertion is made and when a LogoutRequest is matched.
	SessionParticipants(ctx context.Context, session *saml.Session) ([]SessionParticipant, error)
}

// sessionParticipant returns the participant that the assertion of the request makes of its service provider, or
// nil if the identity provider has no SessionParticipantProvider.
func (req *AuthnRequest) sessionParticipant() (*SessionParticipant, error) {
	if req.IDP.Store.GetSessionParticipantProvider(samlcore.RequestContext(req.HTTPRequest)) == nil {
		return nil, nil
	}

	if req.Session == nil {
		return nil, errors.New("cannot record the service provider of a session without a session")
	}

	if req.serviceProviderMetadata == nil || req.Assertion == nil || req.Assertion.Subject == nil ||
		req.Assertion.Subject.NameID == nil || len(req.Assertion.AuthnStatements) == 0 {
		return nil, errors.New("cannot record the service provider of a session without a complete assertion")
	}

	return &SessionParticipant{
		ServiceProviderEntityID: req.serviceProviderMetadata.EntityID,
		NameID:                  *req.Assertion.Subject.NameID,
		SessionIndex:            req.Assertion.AuthnStatements[0].SessionIndex,
		IssueInstant:            req.Now,
		NotOnOrAfter:            assertionNotOnOrAfter(req.Assertion),
		NameIDEncrypted:         req.nameIDEncrypted,

		IdentityProviderEntityID: req.IDP.entityID(samlcore.RequestContext(req.HTTPRequest)),
	}, nil
}

// assertionNotOnOrAfter returns the latest NotOnOrAfter of the Conditions and the subject confirmations of assertion,
// or zero if it has none.
func assertionNotOnOrAfter(assertion *saml.Assertion) time.Time {
	var latest time.Time

	if assertion.Conditions != nil {
		latest = assertion.Conditions.NotOnOrAfter.Time
	}

	if assertion.Subject != nil {
		for _, confirmation := range assertion.Subject.SubjectConfirmations {
			if data := confirmation.SubjectConfirmationData; data != nil && data.NotOnOrAfter.After(latest) {
				latest = data.NotOnOrAfter.Time
			}
		}
	}

	return latest
}

// PublishResponse calls publish, which must send ResponseEl to the browser. If ResponseEl carries an assertion made
// by MakeResponse and the identity provider has a SessionParticipantProvider, the service
// provider is first recorded as a participant of the session, on every call. If the participant can't be recorded,
// such as because a logout of the session has begun, publish isn't called and an error is returned, so no assertion
// is sent once the participants of its session are closed. Otherwise the MessageObserver is shown the Response just
// before publish is called, so a Response that is never published is never shown.
//
// WriteResponse calls it. A caller which sends the response itself, such as one which renders the form PostBinding
// returns, must send it from publish, or a logout may miss the service provider.
//
// ASVS v5.0.0-7.6.1: the ends of sessions must be coordinated with relying parties; each service provider is recorded
// before it gets an assertion, so that a logout reaches it.
func (req *AuthnRequest) PublishResponse(publish func() error) error {
	if provider := req.IDP.Store.GetSessionParticipantProvider(samlcore.RequestContext(req.HTTPRequest)); provider != nil && req.responseParticipant != nil {
		// ASVS v5.0.0-7.4.1: a session that has ended must not be used any more; no assertion is sent once a logout has
		// closed its participants.
		if err := provider.AddSessionParticipant(samlcore.RequestContext(req.HTTPRequest), req.Session, *req.responseParticipant); err != nil {
			return fmt.Errorf("cannot record the service provider of a session: %w", err)
		}
	}

	req.traceResponse()

	return publish()
}
