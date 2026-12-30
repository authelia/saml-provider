// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"errors"
)

// ErrNoSession is the error returned when the remote user does not have a session.
var ErrNoSession = errors.New("saml: session not present")

// ErrSessionExpired is the error that SessionCodec.Decode returns, or wraps, for a session that was valid and has expired.
// That is how a session normally ends, so RequireAccount doesn't log it.
var ErrSessionExpired = errors.New("saml: session has expired")

// ErrSessionsNotRevocable is returned by CookieSessionProvider.EndSessions if it has no Revocations, or a Codec that is
// not a RevocableSessionCodec, so that only the cookie of the browser could be removed.
var ErrSessionsNotRevocable = errors.New("saml: the sessions of other browsers can't be ended")

// ErrSessionEnded is returned by CookieSessionProvider.CreateSession for an assertion which was issued before the identity
// provider ended the session that it is for.
var ErrSessionEnded = errors.New("saml: the identity provider ended the session of the assertion")

// ErrSessionCookieTooLarge is returned by CookieSessionProvider.CreateSession for a session that doesn't fit in a cookie.
// A browser silently drops such a cookie, so the user would return without a session and be sent to the identity provider
// again, without end. It is usually due to the number of attributes in the assertion: have the identity provider send
// fewer, leave some out with a SessionCodec, or keep the sessions elsewhere with a SessionProvider.
var ErrSessionCookieTooLarge = errors.New("saml: the session cookie is larger than browsers accept")

// ErrSessionRevocationStoreFull is returned by MemorySessionRevocationStore.RevokeSessions when it has no room.
var ErrSessionRevocationStoreFull = errors.New("the session revocation store is full")

// errSessionOfAnotherProvider is a session cookie that was made for another service provider or identity provider.
var errSessionOfAnotherProvider = errors.New("the session is of another service provider or identity provider")

// errRequestOfAnotherProvider is a tracked request that another service provider sent, or that was sent to another identity
// provider or is answered at another endpoint.
var errRequestOfAnotherProvider = errors.New("the tracked request is of another service provider, identity provider or endpoint")

// errTrackingCookieTooLarge is a tracked request that doesn't fit in a cookie, even without its URI.
var errTrackingCookieTooLarge = errors.New("saml: the cookie that tracks the request is larger than browsers accept")

// errNoCookieKey is a codec without a key, or with one that is a typed nil.
var errNoCookieKey = errors.New("saml: there is no key to sign the cookies with")

// errNoSessionResult is a SessionProvider that breaks the contract of GetSession.
var errNoSessionResult = errors.New("saml: the session provider returned neither a session nor an error")
