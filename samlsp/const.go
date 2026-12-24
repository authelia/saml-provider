// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"errors"
	"time"
)

// maxLoggedValueSize limits how much of a value from a client is logged. A response can otherwise be
// logged at up to the size of the largest request the server accepts.
const maxLoggedValueSize = 4096

// These are variables so that they can be changed by tests.
var (
	// maxMetadataSize limits the size of fetched metadata, and allows for large federations.
	maxMetadataSize int64 = 256 * 1024 * 1024
	// defaultFetchMetadataTimeout is used if httpClient is nil.
	defaultFetchMetadataTimeout = 30 * time.Second
)

// cannotStartAuthFlow is what is logged with an error of HandleStartAuthFlow.
const cannotStartAuthFlow = "saml: cannot start the authentication flow"

// maxLogoutBodySize limits how much of the body of a request to the single logout endpoint is read.
const maxLogoutBodySize = 1 << 20

// requestFormPolicy is the Content-Security-Policy of a page that posts a request to the identity provider. The hash is
// that of the script of saml.AuthnRequest.Post and saml.LogoutRequest.Post, which is also that of their PostSimpleSign.
const requestFormPolicy = "default-src; " +
	"script-src 'sha256-AjPdJSbZmeWHnEc5ykvJFay8FTWeTeRbs9dutfZ0HqE='; " +
	"reflected-xss block; referrer no-referrer;"

// defaultMaxClockSkew is the clock skew that saml.ServiceProvider allows when its MaxClockSkew is zero.
const defaultMaxClockSkew = 3 * time.Minute

// ErrNoSession is the error returned when the remote user does not have a session.
var ErrNoSession = errors.New("saml: session not present")

// ErrSessionExpired is the error that SessionCodec.Decode returns, or wraps, for a session that was valid and has expired.
// That is how a session normally ends, so RequireAccount doesn't log it.
var ErrSessionExpired = errors.New("saml: session has expired")

const sessionIndex indexType = iota

const defaultSessionCookieName = "token"

// ErrSessionsNotRevocable is returned by CookieSessionProvider.EndSessions if it has no Revocations, or a Codec that is
// not a RevocableSessionCodec, so that only the cookie of the browser could be removed.
var ErrSessionsNotRevocable = errors.New("saml: the sessions of other browsers can't be ended")

// ErrSessionEnded is returned by CookieSessionProvider.CreateSession for an assertion which was issued before the identity
// provider ended the session that it is for.
var ErrSessionEnded = errors.New("saml: the identity provider ended the session of the assertion")

// maxSessionCookieSize is the most bytes that the name and the value of a cookie can have together for browsers to keep
// it. RFC 6265 §6.1 has them keep a cookie of at least 4096 bytes, and they silently drop one that is larger.
const maxSessionCookieSize = 4096

// ErrSessionCookieTooLarge is returned by CookieSessionProvider.CreateSession for a session that doesn't fit in a cookie.
// A browser silently drops such a cookie, so the user would return without a session and be sent to the identity provider
// again, without end. It is usually due to the number of attributes in the assertion: have the identity provider send
// fewer, leave some out with a SessionCodec, or keep the sessions elsewhere with a SessionProvider.
var ErrSessionCookieTooLarge = errors.New("saml: the session cookie is larger than browsers accept")

const (
	defaultSessionMaxAge  = time.Hour
	claimNameSessionIndex = "SessionIndex"
)

// DefaultMemorySessionRevocationStoreCapacity is the capacity of the MemorySessionRevocationStore that
// DefaultSessionProvider uses.
const DefaultMemorySessionRevocationStoreCapacity = 65536

// ErrSessionRevocationStoreFull is returned by MemorySessionRevocationStore.RevokeSessions when it has no room.
var ErrSessionRevocationStoreFull = errors.New("the session revocation store is full")

// sessionRevocationSweepInterval is how often the expired records are removed at most, unless the store is full.
const sessionRevocationSweepInterval = time.Minute
