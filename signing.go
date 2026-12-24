// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig"
)

// signableMessage is a protocol message that is signed with an enveloped signature, which every message that embeds a
// RequestAbstractType or a StatusResponseType and whose Element can't fail is.
type signableMessage interface {
	Element() *etree.Element
	setSignature(signature *etree.Element)
}

// signMessageEnveloped replaces the signature of message with an enveloped signature made with signingContext, and
// returns the element of the signed message, for a binding which carries the signature in the message.
func signMessageEnveloped(signingContext *dsig.SigningContext, message signableMessage) (*etree.Element, error) {
	// A signature that is there would be in what is signed, and no longer be there once it is replaced.
	message.setSignature(nil)

	signature, err := signEnveloped(signingContext, message.Element())
	if err != nil {
		return nil, err
	}

	message.setSignature(signature)

	return message.Element(), nil
}

// signEnveloped returns an enveloped signature of el made with signingContext, which is not added to el. SignEnveloped
// appends it to a copy of el, but SAMLCore puts the signature of a message or an assertion after its Issuer, so the
// caller writes el again with the signature there, which the enveloped signature transform leaves the digest the same
// for. An element with a character that XML can't have is refused, as checkXMLCharacters describes.
func signEnveloped(signingContext *dsig.SigningContext, el *etree.Element) (*etree.Element, error) {
	if err := checkXMLCharacters(el); err != nil {
		return nil, err
	}

	signed, err := signingContext.SignEnveloped(el)
	if err != nil {
		return nil, err
	}

	children := signed.ChildElements()

	return children[len(children)-1], nil
}
