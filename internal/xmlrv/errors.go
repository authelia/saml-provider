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
