// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"encoding/xml"

	"github.com/beevik/etree"
)

// ManageNameIDRequest represents the SAML object of the same name, a request to change the identifier of a
// principal or to end its use (SAMLCore §3.6.1). Element is the way to serialize it, as the encrypted elements
// are not fields that [xml.Marshal] can write.
type ManageNameIDRequest struct {
	XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol ManageNameIDRequest"`

	RequestAbstractType

	// NameID is the identifier of the principal, as the two providers know it before the request.
	NameID *NameID `xml:"urn:oasis:names:tc:SAML:2.0:assertion NameID"`

	// EncryptedID is the EncryptedID element which identifies the principal in place of the NameID. Element
	// writes it and not the NameID when it is set. It isn't unmarshalled: the receiver decrypts it from the
	// element whose signature it verified.
	EncryptedID *etree.Element `xml:"-"`

	// NewID is the new identifier: the SPProvidedID when the requester is a service provider, and the value of
	// the NameID when it is the identity provider. It is written when the request has neither a
	// NewEncryptedID nor Terminate.
	NewID string `xml:"-"`

	// NewEncryptedID is the NewEncryptedID element which holds the new identifier in place of NewID. Element
	// writes it and not the NewID when it is set, and it isn't unmarshalled, like EncryptedID.
	NewEncryptedID *etree.Element `xml:"-"`

	// Terminate is whether the request ends the use of the identifier, with a Terminate element in place of
	// a new identifier.
	Terminate bool `xml:"-"`
}

// Element returns an etree.Element representing the object in XML form.
func (r *ManageNameIDRequest) Element() *etree.Element {
	el := r.element("samlp:ManageNameIDRequest", false)

	// The schema has one identifier, and a NameID must never be written beside its own ciphertext.
	//
	// ASVS v5.0.0-14.2.6: only the sensitive data that is required may be returned, so an identifier in plaintext is
	// not written beside its ciphertext.
	switch {
	case r.EncryptedID != nil:
		el.AddChild(r.EncryptedID.Copy())
	case r.NameID != nil:
		el.AddChild(r.NameID.Element())
	}

	// The schema has one of these three, and a NewID must never be written beside its own ciphertext.
	//
	// ASVS v5.0.0-14.2.6: only the sensitive data that is required may be returned, so an identifier in plaintext is
	// not written beside its ciphertext.
	switch {
	case r.NewEncryptedID != nil:
		el.AddChild(r.NewEncryptedID.Copy())
	case r.Terminate:
		el.CreateElement("samlp:Terminate")
	default:
		el.CreateElement("samlp:NewID").SetText(r.NewID)
	}

	return el
}

// UnmarshalXML implements [xml.Unmarshaler]. The EncryptedID and NewEncryptedID are not unmarshalled.
func (r *ManageNameIDRequest) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type Alias ManageNameIDRequest

	aux := &struct {
		NewID     *string   `xml:"urn:oasis:names:tc:SAML:2.0:protocol NewID"`
		Terminate *struct{} `xml:"urn:oasis:names:tc:SAML:2.0:protocol Terminate"`
		*Alias
	}{
		Alias: (*Alias)(r),
	}
	if err := d.DecodeElement(&aux, &start); err != nil {
		return err
	}

	r.Terminate = aux.Terminate != nil

	if aux.NewID != nil {
		r.NewID = *aux.NewID
	}

	return nil
}

// ManageNameIDResponse represents the SAML object of the same name, the answer to a ManageNameIDRequest
// (SAMLCore §3.6.2).
type ManageNameIDResponse struct {
	XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol ManageNameIDResponse"`

	StatusResponseType
}

// Element returns an etree.Element representing the object in XML form.
func (r *ManageNameIDResponse) Element() *etree.Element {
	el := r.element("samlp:ManageNameIDResponse", false)

	return el
}

// NameIDMappingRequest represents the SAML object of the same name, a request for the identifier of a principal
// in another format or in the namespace of another service provider (SAMLCore §3.8.1). Element is the way to
// serialize it, as the EncryptedID is not a field that [xml.Marshal] can write.
type NameIDMappingRequest struct {
	XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol NameIDMappingRequest"`

	RequestAbstractType

	// NameID is the identifier of the principal, as the requester and the identity provider know it.
	NameID *NameID `xml:"urn:oasis:names:tc:SAML:2.0:assertion NameID"`

	// EncryptedID is the EncryptedID element which identifies the principal in place of the NameID. Element
	// writes it and not the NameID when it is set. It isn't unmarshalled: the receiver decrypts it from the
	// element whose signature it verified.
	EncryptedID *etree.Element `xml:"-"`

	// NameIDPolicy states the format of the identifier to return and, as its SPNameQualifier, the service
	// provider whose identifier it is to be.
	NameIDPolicy *NameIDPolicy `xml:"urn:oasis:names:tc:SAML:2.0:protocol NameIDPolicy"`
}

// Element returns an etree.Element representing the object in XML form.
func (r *NameIDMappingRequest) Element() *etree.Element {
	el := r.element("samlp:NameIDMappingRequest", false)

	// The schema has one identifier, and a NameID must never be written beside its own ciphertext.
	//
	// ASVS v5.0.0-14.2.6: only the sensitive data that is required may be returned, so an identifier in plaintext is
	// not written beside its ciphertext.
	switch {
	case r.EncryptedID != nil:
		el.AddChild(r.EncryptedID.Copy())
	case r.NameID != nil:
		el.AddChild(r.NameID.Element())
	}

	if r.NameIDPolicy != nil {
		el.AddChild(r.NameIDPolicy.Element())
	}

	return el
}

// NameIDMappingResponse represents the SAML object of the same name, the answer to a NameIDMappingRequest
// (SAMLCore §3.8.2).
type NameIDMappingResponse struct {
	XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol NameIDMappingResponse"`

	StatusResponseType

	// NameID is the mapped identifier in plaintext.
	NameID *NameID `xml:"urn:oasis:names:tc:SAML:2.0:assertion NameID"`

	// EncryptedID is the EncryptedID element which holds the mapped identifier. Element writes it and not the NameID
	// when it is set, and it isn't unmarshalled: the entity it was encrypted to decrypts it, such as with
	// samlsp.Provider.DecryptNameID.
	EncryptedID *etree.Element `xml:"-"`
}

// Element returns an etree.Element representing the object in XML form. The schema of SAMLCore §3.8.2 requires
// an identifier whatever the status is, so a response with neither a NameID nor an EncryptedID, which is one
// with an error status, is written with an empty NameID.
func (r *NameIDMappingResponse) Element() *etree.Element {
	el := r.element("samlp:NameIDMappingResponse", false)

	// A NameID must never be written beside its own ciphertext.
	//
	// ASVS v5.0.0-14.2.6: only the sensitive data that is required may be returned, so an identifier in plaintext is
	// not written beside its ciphertext.
	switch {
	case r.EncryptedID != nil:
		el.AddChild(r.EncryptedID.Copy())
	case r.NameID != nil:
		el.AddChild(r.NameID.Element())
	default:
		el.AddChild((&NameID{}).Element())
	}

	return el
}
