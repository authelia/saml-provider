// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/xmlrv"
)

// postSOAP posts the SOAP envelope buf to location with client on the SOAP binding (SAMLBind §3.2), and returns the
// body of the answer and whether it came back over TLS. An answer whose status isn't 200, or that is larger than
// limit, is an error. The client must not follow redirects, which would send the message somewhere other than the
// location in the metadata.
func postSOAP(ctx context.Context, client *http.Client, location string, buf []byte, limit int64) ([]byte, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, location, bytes.NewReader(buf))
	if err != nil {
		return nil, false, err
	}

	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	// SOAP 1.1 §6.1.1 requires the header and makes its value a quoted string, which SAMLBind §3.2.3 gives.
	req.Header.Set("SOAPAction", `"`+soapActionSAML+`"`)
	// SAMLBind §3.2.3.2.
	req.Header.Set("Cache-Control", "no-cache, no-store")
	req.Header.Set("Pragma", "no-cache")

	res, err := client.Do(req) //nolint:gosec // G704: the URL is from metadata and redirects are not followed.
	if err != nil {
		return nil, false, err
	}

	// The body is only read, so a failure to close it says nothing of what was read.
	defer func() { _ = res.Body.Close() }()

	if res.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("HTTP status %d (%s)", res.StatusCode, res.Status)
	}

	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, false, err
	}

	if int64(len(body)) > limit {
		return nil, false, fmt.Errorf("the answer is larger than %d bytes", limit)
	}

	return body, res.TLS != nil, nil
}

// soapAnswerMessage returns the message in buf, the SOAP envelope of an answer, detached with its in-scope
// namespaces as parseSOAPEnvelope returns it. An envelope with a header block that is for this recipient and must
// be understood is an error, as none is, and the message must then not be processed (SOAP 1.1 §4.2.3), as is one
// that carries a Fault.
func soapAnswerMessage(buf []byte) (*etree.Element, error) {
	_, headers, message, err := parseSOAPEnvelope(buf)
	if err != nil {
		return nil, err
	}

	for _, header := range headers {
		if soapHeaderMustBeUnderstood(header, nil) {
			return nil, fmt.Errorf("%w: %s", errSOAPMustUnderstand, header.FullTag())
		}
	}

	if message.Tag == "Fault" && message.NamespaceURI() == soapEnvelopeNS {
		return nil, errSOAPFault
	}

	return message, nil
}

// parseSOAPEnvelope validates buf with xmlrv, parses it, checks the Envelope, and returns the envelope document, the
// header blocks, and the one child of the Body detached with its in-scope namespaces. The Envelope has a Header,
// which must be its first element, and then one Body (SOAP 1.1 §4), which must hold nothing but the message
// (SAMLBind §3.2.2.1).
func parseSOAPEnvelope(buf []byte) (*etree.Document, []*etree.Element, *etree.Element, error) {
	if err := xmlrv.Validate(buf); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %w", errSOAPNotXML, err)
	}

	doc := etree.NewDocument()

	if err := doc.ReadFromBytes(buf); err != nil {
		return nil, nil, nil, errSOAPNotXML
	}

	root := doc.Root()

	if root == nil || root.Tag != "Envelope" || root.NamespaceURI() != soapEnvelopeNS {
		return nil, nil, nil, errSOAPNotEnvelope
	}

	var header, body *etree.Element

	for i, child := range root.ChildElements() {
		if child.NamespaceURI() != soapEnvelopeNS {
			continue
		}

		switch child.Tag {
		case "Header":
			if i != 0 {
				return nil, nil, nil, errSOAPHeaderNotFirst
			}

			header = child
		case "Body":
			if body != nil {
				return nil, nil, nil, errSOAPBody
			}

			body = child
		}
	}

	if body == nil {
		return nil, nil, nil, errSOAPBody
	}

	children := body.ChildElements()

	if len(children) != 1 {
		return nil, nil, nil, errSOAPBodyChildren
	}

	var headers []*etree.Element

	if header != nil {
		headers = header.ChildElements()
	}

	return doc, headers, detachSOAPBodyChild(children[0]), nil
}

// detachSOAPBodyChild copies el and declares on the copy every namespace in scope for el that the copy does not
// already declare, the nearest declaration winning.
func detachSOAPBodyChild(el *etree.Element) *etree.Element {
	c := el.Copy()

	declared := make(map[string]bool)

	for _, attr := range c.Attr {
		if name, ok := soapNamespaceDeclaration(attr); ok {
			declared[name] = true
		}
	}

	for p := el.Parent(); p != nil; p = p.Parent() {
		for _, attr := range p.Attr {
			name, ok := soapNamespaceDeclaration(attr)
			if !ok || declared[name] {
				continue
			}

			declared[name] = true

			c.Attr = append(c.Attr, etree.Attr{Space: attr.Space, Key: attr.Key, Value: attr.Value})
		}
	}

	return c
}

// soapNamespaceDeclaration returns the declared prefix (empty for the default namespace) and true if attr is an
// xmlns or xmlns:p declaration.
func soapNamespaceDeclaration(attr etree.Attr) (string, bool) {
	switch {
	case attr.Space == "" && attr.Key == "xmlns":
		return "", true
	case attr.Space == "xmlns":
		return attr.Key, true
	default:
		return "", false
	}
}

// soapHeaderMustBeUnderstood returns true if the header block is addressed to this node, is marked
// mustUnderstand, and is not one of the understood names.
func soapHeaderMustBeUnderstood(header *etree.Element, understood []xml.Name) bool {
	if !soapHeaderAttrIsTrue(header, "mustUnderstand") {
		return false
	}

	if actor := soapHeaderAttr(header, "actor"); actor != "" && actor != soapActorNext {
		return false
	}

	name := xml.Name{Space: header.NamespaceURI(), Local: header.Tag}

	for _, u := range understood {
		if u == name {
			return false
		}
	}

	return true
}

func soapHeaderAttr(header *etree.Element, local string) string {
	for _, attr := range header.Attr {
		if attr.Key == local && attr.Space != "" && attr.Space != "xmlns" && attr.NamespaceURI() == soapEnvelopeNS {
			return attr.Value
		}
	}

	return ""
}

func soapHeaderAttrIsTrue(header *etree.Element, local string) bool {
	v := soapHeaderAttr(header, local)

	return v == "1" || v == "true"
}

func newSOAPEnvelope() (*etree.Document, *etree.Element) {
	doc := etreeutils.NewDocument()

	envelope := doc.CreateElement("soapenv:Envelope")
	envelope.CreateAttr("xmlns:soapenv", soapEnvelopeNS)

	return doc, envelope
}

// newSOAPMessage returns a SOAP envelope carrying the header blocks, if any, and a copy of the message.
func newSOAPMessage(headers []*etree.Element, message *etree.Element) *etree.Document {
	doc, envelope := newSOAPEnvelope()

	if len(headers) != 0 {
		header := envelope.CreateElement("soapenv:Header")

		for _, h := range headers {
			header.AddChild(h.Copy())
		}
	}

	envelope.CreateElement("soapenv:Body").AddChild(message.Copy())

	return doc
}
