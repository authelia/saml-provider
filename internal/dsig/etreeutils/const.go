// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package etreeutils

import (
	"errors"
	"fmt"
)

// defaultNamespaceToken is what a PrefixList has for the default namespace (Exclusive XML Canonicalization §4).
const defaultNamespaceToken = "#default"

const (
	defaultPrefix = ""
	xmlnsPrefix   = "xmlns"
	xmlPrefix     = "xml"

	XMLNamespace   = "http://www.w3.org/XML/1998/namespace"
	XMLNSNamespace = "http://www.w3.org/2000/xmlns/"

	// MaxPrefixes is the most namespace prefixes that may be in scope at an element, counting the default
	// namespace and the xml and xmlns prefixes. A context is copied for each element that declares a namespace,
	// so without a bound a document could make each of its elements copy every prefix that its root declares.
	MaxPrefixes = 64
)

var (
	EmptyNSContext = NSContext{}

	ErrReservedNamespace       = errors.New("disallowed declaration of reserved namespace")
	ErrInvalidDefaultNamespace = errors.New("invalid default namespace declaration")
	ErrTraversalHalted         = errors.New("traversal halted")
	ErrTraversalLimit          = errors.New("traversal limit reached")
	ErrTooManyPrefixes         = fmt.Errorf("more than %d namespace prefixes in scope", MaxPrefixes)
)
