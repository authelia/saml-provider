// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"fmt"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

// SignableMessage is a protocol message that is signed with an enveloped signature, which is each of those that
// signatureOf names.
type SignableMessage interface {
	Element() *etree.Element
}

// SignMessageEnveloped replaces the signature of message with an enveloped signature made with signingContext, and
// returns the element of the signed message, for a binding which carries the signature in the message.
func SignMessageEnveloped(signingContext *dsig.SigningContext, message SignableMessage) (*etree.Element, error) {
	field, err := signatureOf(message)
	if err != nil {
		return nil, err
	}

	// A signature that is there would be in what is signed, and no longer be there once it is replaced.
	*field = nil

	if *field, err = SignEnveloped(signingContext, message.Element()); err != nil {
		return nil, err
	}

	return message.Element(), nil
}

// signatureOf returns the field of message that holds its signature, or an error for a message that has none here.
func signatureOf(message SignableMessage) (**etree.Element, error) {
	switch m := message.(type) {
	case *saml.AuthnRequest:
		return &m.Signature, nil
	case *saml.LogoutRequest:
		return &m.Signature, nil
	case *saml.LogoutResponse:
		return &m.Signature, nil
	case *saml.ArtifactResolve:
		return &m.Signature, nil
	case *saml.ManageNameIDRequest:
		return &m.Signature, nil
	case *saml.ManageNameIDResponse:
		return &m.Signature, nil
	case *saml.NameIDMappingRequest:
		return &m.Signature, nil
	case *saml.NameIDMappingResponse:
		return &m.Signature, nil
	case *saml.AttributeQuery:
		return &m.Signature, nil
	case *saml.AuthnQuery:
		return &m.Signature, nil
	case *saml.AssertionIDRequest:
		return &m.Signature, nil
	default:
		return nil, fmt.Errorf("cannot sign a message of the type %T", message)
	}
}

// SignEnveloped returns an enveloped signature of el made with signingContext, which is not added to el. SignEnveloped
// appends it to a copy of el, but SAMLCore puts the signature of a message or an assertion after its Issuer, so the
// caller writes el again with the signature there, which the enveloped signature transform leaves the digest the same
// for. An element with a character that XML can't have is refused, as checkXMLCharacters describes.
func SignEnveloped(signingContext *dsig.SigningContext, el *etree.Element) (*etree.Element, error) {
	if err := CheckXMLCharacters(el); err != nil {
		return nil, err
	}

	signed, err := signingContext.SignEnveloped(el)
	if err != nil {
		return nil, err
	}

	children := signed.ChildElements()

	return children[len(children)-1], nil
}
