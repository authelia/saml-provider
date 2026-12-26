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

const (
	signatureRequired signatureRequirement = iota
	signatureNotRequired

	// signatureOfBinding is that the signature of the binding has verified, and covers the whole Response as one of its
	// own does.
	signatureOfBinding
)

// logoutResponseFormPolicy is the Content-Security-Policy of the page that posts a LogoutResponse. The hash is that of
// the script of the form that Provider.PostForm returns.
const logoutResponseFormPolicy = "default-src 'none'; script-src 'sha256-ae3F9sw3MnGNUqmT+7gdyojm/I6ukOUOr9mHRkJJvCU='"

// defaultSOAPTimeout is used if neither HTTPClient nor [http.DefaultClient] has a timeout.
var defaultSOAPTimeout = 30 * time.Second
