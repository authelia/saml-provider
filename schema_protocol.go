// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/xmlutil"
)

// RequestAbstractType is the content that every request of the protocol begins with (SAMLCore §3.2.1). Each request
// embeds it, so its fields are fields of the request.
type RequestAbstractType struct {
	ID           string         `xml:",attr"`
	Version      string         `xml:",attr"`
	IssueInstant RelaxedTime    `xml:",attr"`
	Destination  string         `xml:",attr,omitempty"`
	Consent      string         `xml:",attr,omitempty"`
	Issuer       *Issuer        `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	Signature    *etree.Element `xml:"http://www.w3.org/2000/09/xmldsig# Signature"`

	// Extensions are the protocol extensions of the message (SAMLCore §3.2.1, §3.2.2), or nil if there are none.
	Extensions *ProtocolExtensions `xml:"urn:oasis:names:tc:SAML:2.0:protocol Extensions"`
}

// StatusResponseType is the content that every response of the protocol begins with (SAMLCore §3.2.2). Each response
// embeds it, so its fields are fields of the response.
type StatusResponseType struct {
	ID           string         `xml:",attr"`
	InResponseTo string         `xml:",attr,omitempty"`
	Version      string         `xml:",attr"`
	IssueInstant RelaxedTime    `xml:",attr"`
	Destination  string         `xml:",attr,omitempty"`
	Consent      string         `xml:",attr,omitempty"`
	Issuer       *Issuer        `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	Signature    *etree.Element `xml:"http://www.w3.org/2000/09/xmldsig# Signature"`

	// Extensions are the protocol extensions of the message (SAMLCore §3.2.1, §3.2.2), or nil if there are none.
	Extensions *ProtocolExtensions `xml:"urn:oasis:names:tc:SAML:2.0:protocol Extensions"`
	Status     Status              `xml:"urn:oasis:names:tc:SAML:2.0:protocol Status"`
}

// setSignature sets the Signature of the request, for signMessageEnveloped.
func (h *RequestAbstractType) setSignature(signature *etree.Element) {
	h.Signature = signature
}

// setSignature sets the Signature of the response, for signMessageEnveloped.
func (h *StatusResponseType) setSignature(signature *etree.Element) {
	h.Signature = signature
}

// element returns the element tag of a request with the content of its RequestAbstractType, which the content of the
// request follows. It declares the prefixes of the protocol and of an assertion, and that of XML Schema if xmlSchema
// is set.
func (h *RequestAbstractType) element(tag string, xmlSchema bool) *etree.Element {
	el := newProtocolElement(tag, xmlSchema)
	el.CreateAttr("ID", h.ID)
	el.CreateAttr("Version", h.Version)
	el.CreateAttr("IssueInstant", h.IssueInstant.String())

	if h.Destination != "" {
		el.CreateAttr("Destination", h.Destination)
	}

	if h.Consent != "" {
		el.CreateAttr("Consent", h.Consent)
	}

	appendProtocolHeader(el, h.Issuer, h.Signature, h.Extensions)

	return el
}

// element returns the element tag of a response with the content of its StatusResponseType, which ends with its
// Status and which the content of the response follows. It declares the prefixes of the protocol and of an
// assertion, and that of XML Schema if xmlSchema is set.
func (h *StatusResponseType) element(tag string, xmlSchema bool) *etree.Element {
	el := newProtocolElement(tag, xmlSchema)
	el.CreateAttr("ID", h.ID)

	if h.InResponseTo != "" {
		el.CreateAttr("InResponseTo", h.InResponseTo)
	}

	el.CreateAttr("Version", h.Version)
	el.CreateAttr("IssueInstant", h.IssueInstant.String())

	if h.Destination != "" {
		el.CreateAttr("Destination", h.Destination)
	}

	if h.Consent != "" {
		el.CreateAttr("Consent", h.Consent)
	}

	appendProtocolHeader(el, h.Issuer, h.Signature, h.Extensions)
	el.AddChild(h.Status.Element())

	return el
}

// newProtocolElement returns the element tag of a message of the protocol, which declares the prefixes of the
// protocol and of an assertion, and that of XML Schema if xmlSchema is set.
func newProtocolElement(tag string, xmlSchema bool) *etree.Element {
	el := etree.NewElement(tag)
	el.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)
	el.CreateAttr("xmlns:samlp", xmlutil.SAMLProtocolNS)

	if xmlSchema {
		// The prefix isn't used by the name of any element or attribute, but by a value such as "xs:string" of the
		// xsi:type of an AttributeValue, which the canonicalizer would strip it from if it were declared there. Its
		// declaration here keeps the XML in canonical form without a prefix list, which some libraries don't
		// implement correctly.
		el.CreateAttr("xmlns:xs", xmlutil.XSNamespace)
	}

	return el
}

// appendProtocolHeader adds the Issuer, Signature and Extensions of a message of the protocol to its element, in the
// order of the schema, which puts the Signature before any content of the message (SAMLCore §3.2.1, §3.2.2).
func appendProtocolHeader(el *etree.Element, issuer *Issuer, signature *etree.Element, extensions *ProtocolExtensions) {
	if issuer != nil {
		el.AddChild(issuer.Element())
	}

	if canWriteSignature(signature) {
		el.AddChild(signature.Copy())
	}

	if extensions != nil {
		el.AddChild(extensions.Element())
	}
}

// canWriteSignature reports whether there is a signature to write. A message that [xml.Unmarshal] decoded only says that it
// was signed: its Signature isn't nil, but has no name or content, as an etree.Element isn't something that [xml.Unmarshal]
// can decode. The signature wouldn't be valid for what the message is written as anyway.
func canWriteSignature(signature *etree.Element) bool {
	return signature != nil && signature.Tag != ""
}
