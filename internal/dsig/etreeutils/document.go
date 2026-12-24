// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package etreeutils

import "github.com/beevik/etree"

// NewDocument returns an empty document that writes text and attribute values as Canonical XML does (§2.3), with a
// character reference for each carriage return, and for each tab and line feed of an attribute value.
//
// A parser turns a literal carriage return into a line feed (XML 1.0 §2.11), and each of the three in an attribute
// value into a space (§3.3.3), but leaves what a character reference stands for. The digest of a signature is of the
// canonical form, so an element written any other way has a different digest once it is parsed.
func NewDocument() *etree.Document {
	doc := etree.NewDocument()
	doc.WriteSettings.CanonicalText = true
	doc.WriteSettings.CanonicalAttrVal = true

	return doc
}

// NewDocumentWithRoot returns a document as NewDocument does, whose root is el. An element that has a parent is moved
// from it.
func NewDocumentWithRoot(el *etree.Element) *etree.Document {
	doc := NewDocument()
	doc.SetRoot(el)

	return doc
}
