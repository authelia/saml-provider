// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"encoding/xml"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/xmlutil"
)

// AttributeQuery represents the SAML object of the same name, a request from a service provider for
// the attributes of a subject.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §3.3.2.3.
type AttributeQuery struct {
	XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol AttributeQuery"`

	RequestAbstractType

	Subject *Subject

	// Attributes lists the attributes to return, and none means every attribute that policy allows. An
	// attribute with values asks for those values only.
	Attributes []Attribute `xml:"urn:oasis:names:tc:SAML:2.0:assertion Attribute"`
}

// Element returns an etree.Element representing the object in XML form.
func (r *AttributeQuery) Element() *etree.Element {
	el := r.element("samlp:AttributeQuery", false)

	if r.Subject != nil {
		el.AddChild(r.Subject.Element())
	}

	for i := range r.Attributes {
		el.AddChild(r.Attributes[i].Element())
	}

	return el
}

// SoapRequest returns a SOAP Envelope element with the request in its Body.
func (r *AttributeQuery) SoapRequest() *etree.Element {
	return xmlutil.NewSOAPMessage(nil, r.Element()).Root()
}

// AuthnQuery represents the SAML object of the same name, a request from a service provider for
// statements about the authentication of a subject that has already happened.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §3.3.2.2.
type AuthnQuery struct {
	XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol AuthnQuery"`

	RequestAbstractType

	Subject *Subject

	// SessionIndex limits the answer to the session with that index.
	SessionIndex string `xml:",attr"`

	// RequestedAuthnContext limits the answer to the authentications that satisfy it.
	RequestedAuthnContext *RequestedAuthnContext
}

// Element returns an etree.Element representing the object in XML form.
func (r *AuthnQuery) Element() *etree.Element {
	el := r.element("samlp:AuthnQuery", false)

	if r.SessionIndex != "" {
		el.CreateAttr("SessionIndex", r.SessionIndex)
	}

	if r.Subject != nil {
		el.AddChild(r.Subject.Element())
	}

	if r.RequestedAuthnContext != nil {
		el.AddChild(r.RequestedAuthnContext.Element())
	}

	return el
}

// SoapRequest returns a SOAP Envelope element with the request in its Body.
func (r *AuthnQuery) SoapRequest() *etree.Element {
	return xmlutil.NewSOAPMessage(nil, r.Element()).Root()
}

// AssertionIDRequest represents the SAML object of the same name, a request from a service provider
// for assertions that it knows the identifiers of.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §3.3.1.
type AssertionIDRequest struct {
	XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol AssertionIDRequest"`

	RequestAbstractType

	AssertionIDRefs []AssertionIDRef `xml:"urn:oasis:names:tc:SAML:2.0:assertion AssertionIDRef"`
}

// Element returns an etree.Element representing the object in XML form.
func (r *AssertionIDRequest) Element() *etree.Element {
	el := r.element("samlp:AssertionIDRequest", false)

	for i := range r.AssertionIDRefs {
		el.AddChild(r.AssertionIDRefs[i].Element())
	}

	return el
}

// SoapRequest returns a SOAP Envelope element with the request in its Body.
func (r *AssertionIDRequest) SoapRequest() *etree.Element {
	return xmlutil.NewSOAPMessage(nil, r.Element()).Root()
}

// AssertionIDRef represents the SAML element AssertionIDRef, a reference to an assertion by its ID.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.3.1.
type AssertionIDRef struct {
	Value string `xml:",chardata"`
}

// Element returns an etree.Element representing the object in XML form.
func (a *AssertionIDRef) Element() *etree.Element {
	el := etree.NewElement("saml:AssertionIDRef")
	el.SetText(a.Value)

	return el
}
