// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"encoding/xml"
	"net/http"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlutil"
)

// traceReceived shows the MessageObserver, if there is one, the message that r carried on the binding.
func (idp *Provider) traceReceived(r *http.Request, binding string, message []byte) {
	ctx := samlcore.RequestContext(r)

	observer := idp.Config.GetMessageObserver(ctx)
	if observer == nil || len(message) == 0 {
		return
	}

	trace := saml.MessageTrace{Direction: saml.MessageReceived, Binding: binding, XML: bytes.Clone(message)}
	trace.Name, trace.ID, trace.InResponseTo, trace.ServiceProvider = messageHeader(message)

	observer.ObserveMessage(ctx, trace)
}

// traceSent shows the MessageObserver, if there is one, the message el that is sent to the service provider on the
// binding during r, and the assertion that assertion returns if it is not nil. Nothing is serialized unless there is
// an observer, and el is not changed.
//
// ASVS v5.0.0-16.2.5: sensitive data must only be logged as its protection level allows; nothing is serialized unless
// there is a MessageObserver.
func (idp *Provider) traceSent(r *http.Request, binding, serviceProvider string, el *etree.Element, assertion func() []byte) {
	ctx := samlcore.RequestContext(r)

	observer := idp.Config.GetMessageObserver(ctx)
	if observer == nil || el == nil {
		return
	}

	message, err := etreeutils.NewDocumentWithRoot(el.Copy()).WriteToBytes()
	if err != nil {
		return
	}

	trace := saml.MessageTrace{Direction: saml.MessageSent, Binding: binding, ServiceProvider: serviceProvider, XML: message}
	trace.Name, trace.ID, trace.InResponseTo, _ = messageHeader(message)

	if assertion != nil {
		trace.Assertion = assertion()
	}

	observer.ObserveMessage(ctx, trace)
}

// traceResponse shows the MessageObserver, if there is one, the Response in ResponseEl that PublishResponse is about
// to send, with the assertion in plaintext if it carries one. The binding is SOAP for the Enhanced Client or Proxy
// profile, and otherwise that of ACSEndpoint.
func (req *AuthnRequest) traceResponse() {
	binding := req.binding
	if binding != saml.SOAPBinding && req.acsEndpoint != nil {
		binding = req.acsEndpoint.Binding
	}

	req.IDP.traceSent(req.HTTPRequest, binding, traceEntityID(req.serviceProviderMetadata), req.responseEl, req.plaintextAssertion)
}

// traceEntityID returns the entity ID of the metadata, or an empty string if it is nil, as it is for a requester that
// is not known.
func traceEntityID(metadata *saml.EntityDescriptor) string {
	if metadata == nil {
		return ""
	}

	return metadata.EntityID
}

// writeTracedSOAPResponse is writeSOAPResponse for an answer to the service provider, which the MessageObserver is
// shown, with the assertion that assertion returns if it is not nil.
func (idp *Provider) writeTracedSOAPResponse(w http.ResponseWriter, r *http.Request, serviceProvider string, el *etree.Element, assertion func() []byte) error {
	idp.traceSent(r, saml.SOAPBinding, serviceProvider, el, assertion)

	return samlcore.WriteSOAPResponse(w, nil, el)
}

// plaintextAssertion returns the assertion of the request without its signature, serialized, or nil if ResponseEl
// carries no assertion, as one that reports an error does not.
func (req *AuthnRequest) plaintextAssertion() []byte {
	if req.Assertion == nil || req.responseEl == nil {
		return nil
	}

	carries := false

	for _, child := range req.responseEl.ChildElements() {
		if child.NamespaceURI() == "urn:oasis:names:tc:SAML:2.0:assertion" && (child.Tag == "Assertion" || child.Tag == "EncryptedAssertion") {
			carries = true
		}
	}

	if !carries {
		return nil
	}

	return plaintextAssertion(req.Assertion)
}

// plaintextAssertion returns assertion without its signature, serialized, or nil if it can't be.
func plaintextAssertion(assertion *saml.Assertion) []byte {
	plaintext := *assertion
	plaintext.Signature = nil

	el, err := plaintext.Element()
	if err != nil {
		return nil
	}

	buf, err := etreeutils.NewDocumentWithRoot(el).WriteToBytes()
	if err != nil {
		return nil
	}

	return buf
}

// messageHeader returns the local name of the root element of the message, its ID and InResponseTo attributes, and
// the value of its Issuer, which a protocol message has as its first child (SAMLCore §3.2.1 and §3.2.2). It reads no
// further than that, and returns what it has read when the message is not XML.
func messageHeader(message []byte) (name, id, inResponseTo, issuer string) {
	//nolint:gosec // G709: only what is logged is read, no further than the Issuer, of a message the binding size limited.
	//
	// ASVS v5.0.0-1.5.1: an XML parser must not resolve external entities; encoding/xml has no support for them.
	decoder := xml.NewDecoder(bytes.NewReader(message))

	for depth := 0; ; {
		token, err := decoder.Token()
		if err != nil {
			return name, id, inResponseTo, issuer
		}

		start, ok := token.(xml.StartElement)
		if !ok {
			if _, end := token.(xml.EndElement); end {
				return name, id, inResponseTo, issuer
			}

			continue
		}

		depth++

		if depth == 1 {
			name = start.Name.Local

			for _, attr := range start.Attr {
				switch {
				case attr.Name.Space != "":
				case attr.Name.Local == "ID":
					id = attr.Value
				case attr.Name.Local == "InResponseTo":
					inResponseTo = attr.Value
				}
			}

			continue
		}

		if start.Name.Space == "urn:oasis:names:tc:SAML:2.0:assertion" && start.Name.Local == "Issuer" {
			var value struct {
				Text string `xml:",chardata"`
			}

			if decoder.DecodeElement(&value, &start) == nil {
				issuer = xmlutil.TrimXMLSpace(value.Text)
			}
		}

		return name, id, inResponseTo, issuer
	}
}
