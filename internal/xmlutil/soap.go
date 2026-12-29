// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlutil

import (
	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig/etreeutils"
)

// NewSOAPEnvelope returns a document with an empty SOAP 1.1 envelope, and the envelope.
func NewSOAPEnvelope() (*etree.Document, *etree.Element) {
	doc := etreeutils.NewDocument()

	envelope := doc.CreateElement("soapenv:Envelope")
	envelope.CreateAttr("xmlns:soapenv", SOAPEnvelopeNS)

	return doc, envelope
}

// NewSOAPMessage returns a SOAP envelope carrying the header blocks, if any, and a copy of the message.
//
// ASVS v5.0.0-1.2.1: output has to be encoded for the XML document that it goes in. The message is added as an element,
// which etree escapes, and not as text.
func NewSOAPMessage(headers []*etree.Element, message *etree.Element) *etree.Document {
	doc, envelope := NewSOAPEnvelope()

	if len(headers) != 0 {
		header := envelope.CreateElement("soapenv:Header")

		for _, h := range headers {
			header.AddChild(h.Copy())
		}
	}

	envelope.CreateElement("soapenv:Body").AddChild(message.Copy())

	return doc
}
