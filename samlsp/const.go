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

const (
	replayKindAssertion      = "assertion"
	replayKindLogoutResponse = "logoutresponse"
)

// minimumArtifactMemory is the shortest time that an artifact is remembered for after it was received.
const minimumArtifactMemory = 10 * time.Minute

// maxUnsignedQueryAssertions is the most assertions that the answer to a query may have if it isn't signed itself. Each
// has a signature to verify, and may have to be decrypted first.
const maxUnsignedQueryAssertions = 32

// logoutResponseFormPolicy is the Content-Security-Policy of the page that posts a LogoutResponse. The hash is that of
// the script of the form that Provider.PostForm returns.
const logoutResponseFormPolicy = "default-src 'none'; script-src 'sha256-ae3F9sw3MnGNUqmT+7gdyojm/I6ukOUOr9mHRkJJvCU='"

// maxIDPEntityIDLength is the most characters that the entity ID of an identity provider may have (SAMLMeta §2.2.1).
const maxIDPEntityIDLength = 1024

// assertionConsumerBindings are the bindings that ParseResponse supports. The index that the metadata gives the endpoint of
// each is its place here, from 1.
var assertionConsumerBindings = []string{saml.HTTPPostBinding, saml.HTTPArtifactBinding, saml.HTTPPostSimpleSignBinding}

// defaultSOAPTimeout is the timeout of the client that is used if there is no HTTPClient.
var defaultSOAPTimeout = 30 * time.Second
