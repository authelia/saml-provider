// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"encoding/xml"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/xmlutil"
)

// ProtocolExtensions represents the samlp:Extensions element of a request or a response, which holds extensions
// to the protocol that the parties have agreed on (SAMLCore §3.2.1, §3.2.2). The extensions are not modelled, and
// each is kept whole in Elements, so that one which isn't understood can be passed on or ignored. A party need not
// act on any of them.
//
// Every element must be in a namespace other than those of SAML assertions and protocols, and there must be at
// least one, for what the identity provider sends. What it receives is not checked, as its schema is processed
// laxly. The text of an element received is kept as it is, white space and all, but ExtensionElement describes
// what else is not preserved.
type ProtocolExtensions struct {
	// Elements are the extensions, in the order they appear in.
	Elements []ExtensionElement `xml:",any"`
}

// Find returns the first of the Elements with that namespace and local name, or nil if there is none or m is
// nil.
func (m *ProtocolExtensions) Find(space, local string) *ExtensionElement {
	if m == nil {
		return nil
	}

	for i := range m.Elements {
		if m.Elements[i].XMLName.Space == space && m.Elements[i].XMLName.Local == local {
			return &m.Elements[i]
		}
	}

	return nil
}

// Element returns the element of the extensions, or nil if m is nil, so that a message without extensions has
// no Extensions element.
func (m *ProtocolExtensions) Element() *etree.Element {
	if m == nil {
		return nil
	}

	el := etree.NewElement("samlp:Extensions")

	for _, extension := range m.Elements {
		el.AddChild(extension.Element())
	}

	return el
}

// checkProtocolExtensions returns an error if m can't be sent: SAMLCore §3.2.1 requires each element to be in a namespace that SAML
// doesn't define, and the schema requires there to be one.
func checkProtocolExtensions(m *ProtocolExtensions) error {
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

// checkExtensionElementNames returns an error if the local name of m, of one of its attributes or of an element in it is not one
// that Element can write, which is an NCName, or if an attribute in no namespace is named xmlns, which Element
// declares itself.
func checkExtensionElementNames(m ExtensionElement) error {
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

// UnmarshalXML implements [xml.Unmarshaler]. Unlike an element of metadata Extensions, the text of each extension
// is kept as it is, white space and all, as it is the text of a message which the application may pass on.
func (m *ProtocolExtensions) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	var aux struct {
		Elements []protocolExtensionElement `xml:",any"`
	}

	if err := d.DecodeElement(&aux, &start); err != nil {
		return err
	}

	m.Elements = nil
	for _, element := range aux.Elements {
		m.Elements = append(m.Elements, element.extensionElement())
	}

	return nil
}

// protocolExtensionElement is how an ExtensionElement of ProtocolExtensions is decoded: as ExtensionElement is, but
// with its text untrimmed.
type protocolExtensionElement struct {
	XMLName  xml.Name
	Attrs    []xml.Attr                 `xml:",any,attr"`
	Content  string                     `xml:",chardata"`
	Children []protocolExtensionElement `xml:",any"`
}

// extensionElement returns m as an ExtensionElement, without its namespace declarations.
func (m protocolExtensionElement) extensionElement() ExtensionElement {
	out := ExtensionElement{XMLName: m.XMLName, Attrs: withoutNamespaceDeclarations(m.Attrs), Content: m.Content}

	for _, child := range m.Children {
		out.Children = append(out.Children, child.extensionElement())
	}

	return out
}

// cloneProtocolExtensions returns a copy of m that shares nothing with it.
func cloneProtocolExtensions(m *ProtocolExtensions) *ProtocolExtensions {
	if m == nil {
		return nil
	}

	out := &ProtocolExtensions{Elements: make([]ExtensionElement, len(m.Elements))}
	for i, extension := range m.Elements {
		out.Elements[i] = cloneExtensionElement(extension)
	}

	return out
}

// cloneExtensionElement returns a copy of m that shares nothing with it.
func cloneExtensionElement(m ExtensionElement) ExtensionElement {
	out := m
	out.Attrs = slices.Clone(m.Attrs)

	if m.Children != nil {
		out.Children = make([]ExtensionElement, len(m.Children))
		for i, child := range m.Children {
			out.Children[i] = cloneExtensionElement(child)
		}
	}

	return out
}

// Element returns the element in XML form. It declares its namespace as the default one, as MarshalXML does, and a
// prefix for each attribute that is in a namespace.
func (m ExtensionElement) Element() *etree.Element {
	el := etree.NewElement(m.XMLName.Local)

	// An element in no namespace must say so, as its parent may have a default namespace.
	el.CreateAttr("xmlns", m.XMLName.Space)

	setNamespacedAttrs(el, m.Attrs)

	if m.Content != "" {
		el.SetText(m.Content)
	}

	for _, child := range m.Children {
		el.AddChild(child.Element())
	}

	return el
}

// setNamespacedAttrs sets attrs on el, which hold the namespace of each attribute and not its prefix. An attribute
// in the XML namespace has the prefix xml, which is never declared, and one in another namespace has a prefix that
// is declared on el. The prefix of X500AttributeNamespace is x500, and that of any other namespace is ns1, ns2 and
// so on in order of appearance.
func setNamespacedAttrs(el *etree.Element, attrs []xml.Attr) {
	prefixes := map[string]string{}
	generated := 0

	for _, attr := range attrs {
		switch attr.Name.Space {
		case "":
			el.CreateAttr(attr.Name.Local, attr.Value)
		case xmlutil.XMLNamespace:
			el.CreateAttr("xml:"+attr.Name.Local, attr.Value)
		default:
			prefix, ok := prefixes[attr.Name.Space]
			if !ok {
				if attr.Name.Space == X500AttributeNamespace {
					prefix = "x500"
				} else {
					generated++
					prefix = "ns" + strconv.Itoa(generated)
				}

				prefixes[attr.Name.Space] = prefix

				el.CreateAttr("xmlns:"+prefix, attr.Name.Space)
			}

			el.CreateAttr(prefix+":"+attr.Name.Local, attr.Value)
		}
	}
}

// attributeExtensionAttrs returns the XML attributes of the Attribute Extensions that a has, OriginalIssuer and
// LastModified, with the prefix ext, which they declare when declare is true.
func (a *Attribute) attributeExtensionAttrs(declare bool) []xml.Attr {
	if a.OriginalIssuer == "" && a.LastModified.IsZero() {
		return nil
	}

	var attrs []xml.Attr

	if declare {
		attrs = append(attrs, extAttr("xmlns:"+attributeExtPrefix, xmlutil.AttributeExtNamespace))
	}

	if a.OriginalIssuer != "" {
		attrs = append(attrs, extAttr(attributeExtPrefix+":OriginalIssuer", a.OriginalIssuer))
	}

	if !a.LastModified.IsZero() {
		attrs = append(attrs, extAttr(attributeExtPrefix+":LastModified", RelaxedTime{Time: a.LastModified}.String()))
	}

	return attrs
}

// MarshalXML implements [xml.Marshaler]. It marshals the attributes of the Attribute Extensions with the prefix
// ext, and every other XML attribute in Attrs with a prefix that the encoder declares.
func (a Attribute) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	return a.marshalXML(e, start, nil)
}

// marshalXML marshals a as the element start, with extra as further XML attributes of it.
func (a Attribute) marshalXML(e *xml.Encoder, start xml.StartElement, extra []xml.Attr) error {
	start.Attr = append(start.Attr,
		extAttr("FriendlyName", a.FriendlyName),
		extAttr("Name", a.Name),
		extAttr("NameFormat", a.NameFormat))
	start.Attr = append(start.Attr, a.attributeExtensionAttrs(true)...)
	start.Attr = append(start.Attr, a.Attrs...)
	start.Attr = append(start.Attr, extra...)

	aux := struct {
		Values []AttributeValue `xml:"urn:oasis:names:tc:SAML:2.0:assertion AttributeValue"`
	}{
		Values: a.Values,
	}

	return e.EncodeElement(aux, start)
}

// UnmarshalXML implements [xml.Unmarshaler]. Only an attribute in no namespace is a Name, NameFormat or FriendlyName:
// one of the same local name in another namespace is kept in Attrs. A LastModified that isn't a time is kept in Attrs
// too, as it is in an extension which is not critical, and an aggregate of metadata is not refused for it.
func (a *Attribute) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type alias Attribute

	return a.unmarshalXML(d, start, (*alias)(a))
}

// unmarshalXML decodes the content of the element into content, whose fields are those of a, and then the attributes of
// the element into a.
func (a *Attribute) unmarshalXML(d *xml.Decoder, start xml.StartElement, content any) error {
	if err := d.DecodeElement(content, &xml.StartElement{Name: start.Name}); err != nil {
		return err
	}

	a.OriginalIssuer = ""

	var invalid []xml.Attr

	for _, attr := range withoutNamespaceDeclarations(start.Attr) {
		switch attr.Name {
		case xml.Name{Local: "FriendlyName"}:
			a.FriendlyName = attr.Value
		case xml.Name{Local: "Name"}:
			a.Name = attr.Value
		case xml.Name{Local: "NameFormat"}:
			a.NameFormat = attr.Value
		case xml.Name{Space: xmlutil.AttributeExtNamespace, Local: "OriginalIssuer"}:
			a.OriginalIssuer = attr.Value
		case xml.Name{Space: xmlutil.AttributeExtNamespace, Local: "LastModified"}:
			lastModified := strings.TrimSpace(attr.Value)
			if lastModified == "" {
				continue
			}

			var t RelaxedTime
			if err := t.UnmarshalText([]byte(lastModified)); err != nil {
				invalid = append(invalid, attr)

				continue
			}

			a.LastModified = t.Time
		default:
			a.Attrs = append(a.Attrs, attr)
		}
	}

	a.Attrs = append(a.Attrs, invalid...)

	return nil
}

// MarshalXML implements [xml.Marshaler]. It is needed as Attribute, which is embedded, has its own.
func (m RequestedAttribute) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	var extra []xml.Attr
	if m.IsRequired != nil {
		extra = append(extra, extAttr("isRequired", strconv.FormatBool(*m.IsRequired)))
	}

	return m.marshalXML(e, start, extra)
}

// UnmarshalXML implements [xml.Unmarshaler]. It is needed as Attribute, which is embedded, has its own.
//
// The AttributeValue elements limit which values are requested (SAMLMeta §2.4.4.2), and the element may hold nothing else
// (SAMLCore §2.7.3.1), so any other element is refused. One that was only skipped, such as an AttributeValue in the
// namespace of the metadata, would leave a request for every value.
func (m *RequestedAttribute) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	m.IsRequired = nil

	attrs := make([]xml.Attr, 0, len(start.Attr))

	for _, attr := range start.Attr {
		if attr.Name.Space != "" || attr.Name.Local != "isRequired" {
			attrs = append(attrs, attr)

			continue
		}

		isRequired, err := strconv.ParseBool(strings.TrimSpace(attr.Value))
		if err != nil {
			return fmt.Errorf("invalid isRequired %q: %w", attr.Value, err)
		}

		m.IsRequired = &isRequired
	}

	start.Attr = attrs

	type alias Attribute

	content := struct {
		*alias
		Unknown []struct {
			XMLName xml.Name
		} `xml:",any"`
	}{
		alias: (*alias)(&m.Attribute),
	}

	if err := m.unmarshalXML(d, start, &content); err != nil {
		return err
	}

	if len(content.Unknown) != 0 {
		name := content.Unknown[0].XMLName

		return fmt.Errorf("the RequestedAttribute %q has an element %s of the namespace %q, and may only have an AttributeValue of the namespace %q",
			m.Name, name.Local, name.Space, xmlutil.SAMLAssertionNamespace)
	}

	return nil
}
