// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package statuscheck

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"

	"github.com/beevik/etree"
)

// IsCodeURI reports whether value is an absolute URI with nothing in it that an anyURI can't hold.
func IsCodeURI(value string) bool {
	if strings.ContainsFunc(value, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }) {
		return false
	}

	u, err := url.Parse(value)

	return err == nil && u.IsAbs()
}

// DetailChild returns an error unless el and every element in it that has a prefix is in a
// namespace which is declared on el or within it, and el is in a namespace at all, and every attribute of
// them with a prefix other than xmlns and xml has one that is declared on el or within it.
func DetailChild(el *etree.Element) error {
	if el == nil {
		return errors.New("the StatusDetail has a nil child")
	}

	// A copy has no parent, so a namespace that it resolves is one that it declares.
	detached := el.Copy()

	if detached.NamespaceURI() == "" {
		return fmt.Errorf("the StatusDetail child %s is not in a namespace that it declares", el.FullTag())
	}

	for _, descendant := range detached.FindElements(".//*") {
		if descendant.Space != "" && descendant.NamespaceURI() == "" {
			return fmt.Errorf("the element %s in the StatusDetail child %s has a prefix that is not declared within it",
				descendant.FullTag(), el.FullTag())
		}
	}

	for _, e := range append([]*etree.Element{detached}, detached.FindElements(".//*")...) {
		for _, attr := range e.Attr {
			if attr.Space == "" || attr.Space == "xmlns" || attr.Space == "xml" {
				continue
			}

			if declaredNamespace(e, attr.Space) == "" {
				return fmt.Errorf("the attribute %s in the StatusDetail child %s has a prefix that is not declared within it",
					attr.FullKey(), el.FullTag())
			}
		}
	}

	return nil
}

// declaredNamespace returns the namespace that prefix is declared for on el or an ancestor of it, or "". It is
// not Attr.NamespaceURI, which resolves the prefix from the element that an attribute was copied from.
func declaredNamespace(el *etree.Element, prefix string) string {
	for e := el; e != nil; e = e.Parent() {
		for _, attr := range e.Attr {
			if attr.Space == "xmlns" && attr.Key == prefix {
				return attr.Value
			}
		}
	}

	return ""
}
