// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"context"
	"net/http"
	"time"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
)

// Session is an interface implemented to contain a session.
type Session any

// SessionWithAttributes is a session that can expose the
// attributes provided by the SAML identity provider.
type SessionWithAttributes interface {
	Session
	GetAttributes() Attributes
}

// SessionProvider is an interface implemented by types that can track
// the active session of a user. The default implementation is CookieSessionProvider.
type SessionProvider interface {
	// CreateSession is called when we have received a valid SAML assertion and
	// should create a new session and modify the http response accordingly, e.g. by
	// setting a cookie.
	CreateSession(w http.ResponseWriter, r *http.Request, assertion *samlsp.VerifiedAssertion) error

	// DeleteSession is called to modify the response such that it removed the current
	// session, e.g. by deleting a cookie.
	DeleteSession(w http.ResponseWriter, r *http.Request) error

	// GetSession returns the current Session associated with the request, or
	// an error that matches ErrNoSession, by [errors.Is], if there is no valid session. It may wrap the reason that the
	// session of the request isn't accepted, which RequireAccount logs, so that must not have the session in it.
	GetSession(r *http.Request) (Session, error)
}

// SessionCodec is an interface to convert SAML assertions to a
// Session. The default implementation uses JWTs, JWTSessionCodec.
type SessionCodec interface {
	// New creates a Session from the SAML assertion. ctx is that of the request, by which the service provider and its
	// identity provider may differ: a session must only be accepted for those that it was made for.
	New(ctx context.Context, assertion *saml.Assertion) (Session, error)

	// Encode returns a serialized version of the Session.
	//
	// Note: When implementing this function, it is reasonable to expect that
	// Session is of the exact type returned by New(), and panic if it is not.
	Encode(s Session) (string, error)

	// Decode parses the serialized session that may have been returned by Encode
	// and returns a Session. The error for a session that has expired should match ErrSessionExpired, and no error
	// may have the serialized session in it, as it is logged. It returns an error for a session of another service provider
	// or identity provider than those of ctx.
	Decode(ctx context.Context, signed string) (Session, error)
}

// SAMLSession is what the identity provider knows a session by, which a LogoutRequest names it with (SAMLCore §3.7.1).
type SAMLSession struct {
	// Issuer is the entity ID of the identity provider that issued the assertion which the session was made from.
	Issuer string `json:"iss"`

	// NameID is the identifier of the principal in the assertion, with all of its attributes.
	NameID saml.NameID `json:"nid"`

	// SessionIndexes are the SessionIndexes of the AuthnStatements of the assertion.
	SessionIndexes []string `json:"idx,omitempty"`

	// AssertionID is the ID of the assertion, which no other session is made from. The service provider ends the session by
	// it if there is no SessionIndex.
	AssertionID string `json:"aid,omitempty"`

	// IssueInstant is that of the assertion, by the clock of the identity provider.
	IssueInstant time.Time `json:"iat"`

	// CreatedAt is when the session was made, by the clock of the service provider.
	CreatedAt time.Time `json:"at"`
}

// NewSAMLSession returns the SAMLSession of a session made from an assertion at createdAt, or nil if it has no NameID, as the
// identity provider can't name such a session.
func NewSAMLSession(assertion *saml.Assertion, createdAt time.Time) *SAMLSession {
	if assertion.Subject == nil || assertion.Subject.NameID == nil {
		return nil
	}

	session := &SAMLSession{
		Issuer:       assertion.Issuer.Value,
		NameID:       *assertion.Subject.NameID,
		AssertionID:  assertion.ID,
		IssueInstant: assertion.IssueInstant.Time,
		CreatedAt:    createdAt,
	}

	for _, statement := range assertion.AuthnStatements {
		if statement.SessionIndex != "" {
			session.SessionIndexes = append(session.SessionIndexes, statement.SessionIndex)
		}
	}

	return session
}

// LogoutSessionProvider is a SessionProvider that takes part in single logout. CookieSessionProvider is one.
type LogoutSessionProvider interface {
	SessionProvider

	// EndSessions ends the sessions that request, a verified LogoutRequest of the identity provider, refers to: those of
	// the principal that its NameID identifies which have one of its SessionIndexes, or all of them if it has none. It must
	// end them in every browser, and also refuse an assertion for one that arrives later but was issued no later than the
	// request (SAMLCore §3.7.3.1). r may not come from a browser, as the request may be on the SOAP binding.
	//
	// It returns an error if a session may remain, which the identity provider is then told of. It may set headers on w
	// but must not write to it.
	EndSessions(w http.ResponseWriter, r *http.Request, request *saml.LogoutRequest) error

	// EndCurrentSession ends the session of r, and not those that the user has in other browsers unless they have the same
	// SessionIndex. It returns what the identity provider knows it by, or nil if that isn't known. The error is ErrNoSession
	// if there is no session. If it returns a session with an error, only the session of the browser is known to have ended.
	// It may set headers on w but must not write to it.
	EndCurrentSession(w http.ResponseWriter, r *http.Request) (*SAMLSession, error)
}

// RevocableSessionCodec is a SessionCodec whose sessions can be ended before they expire, with a SessionRevocationStore.
type RevocableSessionCodec interface {
	SessionCodec

	// SAMLSession returns what the identity provider knows the session by, or nil if it can't name it. It must not be
	// possible for the user to change it.
	SAMLSession(session Session) *SAMLSession

	// SessionLifetime returns how long after it is made a session is accepted at most.
	SessionLifetime() time.Duration
}

type indexType int

const sessionIndex indexType = iota

// SessionFromContext returns the session associated with ctx, or nil
// if no session are associated.
func SessionFromContext(ctx context.Context) Session {
	v := ctx.Value(sessionIndex)
	if v == nil {
		return nil
	}

	return v.(Session)
}

// ContextWithSession returns a new context with session associated.
func ContextWithSession(ctx context.Context, session Session) context.Context {
	return context.WithValue(ctx, sessionIndex, session)
}

// AttributeFromContext is a convenience method that returns the named attribute
// from the session, if available.
func AttributeFromContext(ctx context.Context, name string) string {
	s := SessionFromContext(ctx)
	if s == nil {
		return ""
	}

	sa, ok := s.(SessionWithAttributes)
	if !ok {
		return ""
	}

	return sa.GetAttributes().Get(name)
}
