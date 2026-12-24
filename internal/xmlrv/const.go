// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlrv

import (
	"errors"
	"fmt"
)

// ErrOverflow is a token whose encoding is read back as the token followed by more input.
var ErrOverflow = errors.New("roundtrip error: unexpected input after token")

const (
	// MaxDepth is the deepest that Validate lets elements nest. The messages and metadata of the tests and of the
	// implementations they were taken from nest a dozen deep at most. The parsers and the canonicalization that a
	// document goes through before its signature is verified walk it recursively, and a document of a few
	// kilobytes could otherwise nest thousands deep.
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
	MaxNamespacesInScope = 64
)

// The namespaces of the prefixes xml and xmlns, which are bound to them without being declared.
const (
	xmlNamespace   = "http://www.w3.org/XML/1998/namespace"
	xmlnsNamespace = "http://www.w3.org/2000/xmlns/"
)

var (
	// ErrTooDeep is an element nested deeper than MaxDepth.
	ErrTooDeep = fmt.Errorf("elements nested more than %d deep", MaxDepth)

	// ErrTooManyNamespaces is an element with more than MaxNamespacesInScope namespace declarations in scope.
	ErrTooManyNamespaces = fmt.Errorf("more than %d namespace declarations in scope", MaxNamespacesInScope)

	// ErrDirective is a document type declaration, or any other markup declaration. SAML2Int SDP-G03 has no
	// message contain one and SOAP 1.1 section 3 forbids it. The parsers here would ignore what it declares, while
	// others act on it.
	ErrDirective = errors.New("a markup declaration, such as a DOCTYPE, is not allowed")

	// ErrSecondRoot is an element after the root element, which a well-formed document can't have (XML 1.0
	// production 1). The parsers here read one of the elements and ignore the other.
	ErrSecondRoot = errors.New("more than one root element")

	// ErrNamespaceDeclaration is a namespace declaration that Namespaces in XML 1.0 doesn't allow: one that gives a
	// prefix no namespace (section 2.2), or that declares the prefix xmlns, or gives the prefix xml another
	// namespace, or gives the namespace of either to anything else (section 3). encoding/xml accepts them all, and
	// after xmlns:x="" reads x:ID as the unqualified ID, which another parser refuses or reads as something else.
	ErrNamespaceDeclaration = errors.New("a namespace declaration that Namespaces in XML does not allow")
)

// sentinel follows the encoding of CharData. The decoder reads CharData up to the next '<', and without one it would
// reach the end of its input, which it doesn't recover from. Every other token ends with a '>', past which the
// decoder reads nothing.
var sentinel = []byte("<_/>")
