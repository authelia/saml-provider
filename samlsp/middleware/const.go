// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"time"
)

// maxLoggedValueSize limits how much of a value from a client is logged. A response can otherwise be
// logged at up to the size of the largest request the server accepts.
//
// ASVS v5.0.0-1.3.3: untrusted input is trimmed before it is logged.
const maxLoggedValueSize = 4096

// These are variables so that they can be changed by tests.
var (
	// maxMetadataSize limits the size of fetched metadata, and allows for large federations.
	//
	// ASVS v5.0.0-15.2.2: the size of what is fetched is limited.
	maxMetadataSize int64 = 256 * 1024 * 1024
	// defaultFetchMetadataTimeout is used if httpClient is nil.
	//
	// ASVS v5.0.0-13.2.6: a connection has a timeout.
	defaultFetchMetadataTimeout = 30 * time.Second
)

// cannotStartAuthFlow is what is logged with an error of HandleStartAuthFlow.
const cannotStartAuthFlow = "saml: cannot start the authentication flow"

// maxLogoutBodySize limits how much of the body of a request to the single logout endpoint is read.
//
// ASVS v5.0.0-15.2.2: the size of a request is limited before it is read.
const maxLogoutBodySize = 1 << 20

// requestFormPolicy is the Content-Security-Policy of a page that posts a request to the identity provider. The hash is
// that of the script of the form of saml.ServiceProvider.PostForm, which is also that of its PostSimpleSignForm.
//
// MISS ASVS v5.0.0-3.4.3, v5.0.0-3.4.6, v5.0.0-3.4.7: a policy must also have base-uri 'none', frame-ancestors, and a
// location to report violations to, which this one lacks. It does limit scripts to one by its hash, and has no objects.
const requestFormPolicy = "default-src; " +
	"script-src 'sha256-AjPdJSbZmeWHnEc5ykvJFay8FTWeTeRbs9dutfZ0HqE='; " +
	"reflected-xss block; referrer no-referrer;"

// defaultMaxClockSkew is the clock skew that saml.ServiceProvider allows when its MaxClockSkew is zero.
const defaultMaxClockSkew = 3 * time.Minute

const defaultSessionCookieName = "token"

// maxSessionCookieSize is the most bytes that the name and the value of a cookie can have together for browsers to keep
// it. RFC 6265 §6.1 has them keep a cookie of at least 4096 bytes, and they silently drop one that is larger.
const maxSessionCookieSize = 4096

const (
	// ASVS v5.0.0-7.3.2: a session has an absolute maximum lifetime, however much it is used.
	defaultSessionMaxAge  = time.Hour
	claimNameSessionIndex = "SessionIndex"
)

// DefaultMemorySessionRevocationStoreCapacity is the capacity of the MemorySessionRevocationStore that
// DefaultSessionProvider uses.
const DefaultMemorySessionRevocationStoreCapacity = 65536

// sessionRevocationSweepInterval is how often the expired records are removed at most, unless the store is full.
const sessionRevocationSweepInterval = time.Minute
