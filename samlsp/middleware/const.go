// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"time"
)

// maxLoggedValueSize limits how much of a value from a client is logged. An error can otherwise be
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
// that of the script of the form of saml.ServiceProvider.PostForm, which is also that of its PostSimpleSignForm.
const requestFormPolicy = "default-src; " +
	"script-src 'sha256-AjPdJSbZmeWHnEc5ykvJFay8FTWeTeRbs9dutfZ0HqE='; " +
	"reflected-xss block; referrer no-referrer;"

// defaultMaxClockSkew is the clock skew that saml.ServiceProvider allows when its MaxClockSkew is zero.
const defaultMaxClockSkew = 3 * time.Minute

// DefaultTrackedRequestMaxAge is how long a user has to log in at the identity provider, which may take several steps.
const DefaultTrackedRequestMaxAge = 10 * time.Minute

// maxTrackedRequests is the most logins, or logouts, that a browser can have in progress. Each cookie has a signature to
// verify, and a browser sends all of them with a response.
const maxTrackedRequests = 32

const defaultSessionCookieName = "token"

// maxCookieSize is the most bytes that the name and the value of a cookie can have together for browsers to keep
// it. RFC 6265 §6.1 has them keep a cookie of at least 4096 bytes, and they silently drop one that is larger.
const maxCookieSize = 4096

// maxSessionCookies is the most cookies with the name of the session cookie that are looked at in a request.
const maxSessionCookies = 4

const (
	defaultSessionMaxAge  = time.Hour
	claimNameSessionIndex = "SessionIndex"
)

// DefaultMemorySessionRevocationStoreCapacity is the capacity of the MemorySessionRevocationStore that
// DefaultSessionProvider uses.
const DefaultMemorySessionRevocationStoreCapacity = 65536

// sessionRevocationSweepInterval is how often the expired records are removed at most, unless the store is full.
const sessionRevocationSweepInterval = time.Minute
