// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"time"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

// The kinds of request of the assertion query and request protocol (SAMLCore §3.3) that a service provider sends.
var (
	attributeQueryKind = &queryKind{
		message:     samlcore.AttributeQueryMessage,
		service:     "AttributeService",
		description: "attribute query",
		action:      "query attributes",
		failure:     saml.ErrAttributeQuery,
	}

	authnQueryKind = &queryKind{
		message:     samlcore.AuthnQueryMessage,
		service:     "AuthnQueryService",
		description: "authentication query",
		action:      "query authentications",
		failure:     saml.ErrAuthnQuery,
	}

	assertionIDRequestKind = &queryKind{
		message:     samlcore.AssertionIDRequestMessage,
		service:     "AssertionIDRequestService",
		description: "assertion ID request",
		action:      "request assertions",
		failure:     saml.ErrAssertionIDRequest,
	}
)

const replayKindAssertion = "assertion"

// logoutResponseFormPolicy is the Content-Security-Policy of the page that posts a LogoutResponse. The hash is that of
// the script of the form that Provider.PostForm returns.
//
// MISS ASVS v5.0.0-3.4.3, v5.0.0-3.4.6, v5.0.0-3.4.7: a policy must also have base-uri 'none', frame-ancestors, and a
// location to report violations to, which this one lacks. It does limit scripts to one by its hash, and has no objects.
const logoutResponseFormPolicy = "default-src 'none'; script-src 'sha256-ae3F9sw3MnGNUqmT+7gdyojm/I6ukOUOr9mHRkJJvCU='"

// defaultSOAPTimeout is used if neither HTTPClient nor [http.DefaultClient] has a timeout.
//
// ASVS v5.0.0-13.2.6: a connection to the identity provider has a timeout, unless HTTPClient is set without one.
var defaultSOAPTimeout = 30 * time.Second
