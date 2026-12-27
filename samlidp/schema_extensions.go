// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"errors"
	"fmt"
	"slices"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/xmlutil"
)

// checkProtocolExtensions returns an error if m can't be sent: SAMLCore §3.2.1 requires each element to be in a
// namespace that SAML doesn't define, and the schema requires there to be one.
func checkProtocolExtensions(m *saml.ProtocolExtensions) error {
	if m == nil {
		return nil
	}

	if len(m.Elements) == 0 {
		return errors.New("protocol extensions must have at least one element")
	}

	for _, extension := range m.Elements {
		switch extension.XMLName.Space {
		case "":
			return fmt.Errorf("protocol extension %q is in no namespace", extension.XMLName.Local)
		case xmlutil.SAMLAssertionNamespace, xmlutil.SAMLProtocolNS:
			return fmt.Errorf("protocol extension %q is in the SAML namespace %q", extension.XMLName.Local, extension.XMLName.Space)
		}

		if err := checkExtensionElementNames(extension); err != nil {
			return fmt.Errorf("protocol extension %q: %w", extension.XMLName.Local, err)
		}
	}

	return nil
}

// checkExtensionElementNames returns an error if the local name of m, of one of its attributes or of an element in it
// is not one that Element can write, which is an NCName, or if an attribute in no namespace is named xmlns, which
// Element declares itself.
//
// ASVS v5.0.0-1.2.1: what is put in an XML document must not change its structure. A name that is not an NCName, or
// that would declare a namespace, is refused.
func checkExtensionElementNames(m saml.ExtensionElement) error {
	if !xmlutil.IsNCName(m.XMLName.Local) {
		return fmt.Errorf("the element name %q is not a valid XML name", m.XMLName.Local)
	}

	for _, attr := range m.Attrs {
		if !xmlutil.IsNCName(attr.Name.Local) {
			return fmt.Errorf("the attribute name %q of the element %q is not a valid XML name", attr.Name.Local, m.XMLName.Local)
		}

		if attr.Name.Space == "" && attr.Name.Local == "xmlns" {
			return fmt.Errorf("the element %q has a namespace declaration as an attribute", m.XMLName.Local)
		}
	}

	for _, child := range m.Children {
		if err := checkExtensionElementNames(child); err != nil {
			return err
		}
	}

	return nil
}

// cloneProtocolExtensions returns a copy of m that shares nothing with it.
func cloneProtocolExtensions(m *saml.ProtocolExtensions) *saml.ProtocolExtensions {
	if m == nil {
		return nil
	}

	out := &saml.ProtocolExtensions{Elements: make([]saml.ExtensionElement, len(m.Elements))}
	for i, extension := range m.Elements {
		out.Elements[i] = cloneExtensionElement(extension)
	}

	return out
}

// cloneExtensionElement returns a copy of m that shares nothing with it.
func cloneExtensionElement(m saml.ExtensionElement) saml.ExtensionElement {
	out := m
	out.Attrs = slices.Clone(m.Attrs)

	if m.Children != nil {
		out.Children = make([]saml.ExtensionElement, len(m.Children))
		for i, child := range m.Children {
			out.Children[i] = cloneExtensionElement(child)
		}
	}

	return out
}
