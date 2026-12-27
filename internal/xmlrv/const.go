// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlrv

const (
	// MaxDepth is the deepest that Validate lets elements nest. The messages and metadata of the tests and of the
	// implementations they were taken from nest a dozen deep at most. The parsers and the canonicalization that a
	// document goes through before its signature is verified walk it recursively, and a document of a few
	// kilobytes could otherwise nest thousands deep.
	//
	// ASVS v5.0.0-15.2.2: what a document costs before it is authenticated has to be bounded.
	MaxDepth = 64

	// MaxNamespacesInScope is the most namespace declarations that Validate lets be in scope at an element,
	// counting a default namespace, and a prefix again each time an element within declares it again. The messages
	// and metadata of the tests and of the implementations they were taken from have ten at most.
	//
	// The namespace context of an element is copied, before the signature of the document is verified, for each
	// element that declares a namespace, so the cost of a document grows with its elements times the declarations
	// in scope at each. Declarations repeated on sibling elements, as on each AttributeValue, are never in scope
	// together, so they don't add up. internal/dsig refuses more than 64 distinct prefixes in scope, which this
	// keeps, so that a document over the limit is refused before it is parsed.
	//
	// ASVS v5.0.0-15.2.2: what a document costs before it is authenticated has to be bounded.
	MaxNamespacesInScope = 64
)

// The namespaces of the prefixes xml and xmlns, which are bound to them without being declared.
const (
	xmlNamespace   = "http://www.w3.org/XML/1998/namespace"
	xmlnsNamespace = "http://www.w3.org/2000/xmlns/"
)

// sentinel follows the encoding of CharData. The decoder reads CharData up to the next '<', and without one it would
// reach the end of its input, which it doesn't recover from. Every other token ends with a '>', past which the
// decoder reads nothing.
var sentinel = []byte("<_/>")
