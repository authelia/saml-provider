// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/xmlutil"
)

// EncryptNewID returns the NewEncryptedID element of SAMLCore §3.6.1 for newID. It must take the place of the
// NewID before the request that contains it is signed (SAMLCore §6.2).
func (e *ElementEncrypter) EncryptNewID(newID string) (*etree.Element, error) {
	plaintext := etree.NewElement("samlp:NewID")
	plaintext.CreateAttr("xmlns:samlp", xmlutil.SAMLProtocolNS)
	plaintext.SetText(newID)

	el, err := e.Encrypt("NewEncryptedID", plaintext)
	if err != nil {
		return nil, err
	}

	// encrypt names its element in the assertion namespace, and this one is of the protocol namespace.
	el.Space = "samlp"
	el.RemoveAttr("xmlns:saml")
	el.CreateAttr("xmlns:samlp", xmlutil.SAMLProtocolNS)

	return el, nil
}
