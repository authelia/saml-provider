// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"slices"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/internal/xmlutil"
)

// PostSOAP posts the SOAP envelope buf to location with client on the SOAP binding (SAMLBind §3.2), and returns the
// body of the answer and whether it came back over TLS. An answer whose status isn't 200, or that is larger than
// limit, is an error. The client must not follow redirects, which would send the message somewhere other than the
// location in the metadata.
func PostSOAP(ctx context.Context, client *http.Client, location string, buf []byte, limit int64) ([]byte, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, location, bytes.NewReader(buf))
	if err != nil {
		return nil, false, err
	}

	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	// SOAP 1.1 §6.1.1 requires the header and makes its value a quoted string, which SAMLBind §3.2.3 gives.
	req.Header.Set("SOAPAction", `"`+SoapActionSAML+`"`)
	// SAMLBind §3.2.3.2.
	req.Header.Set("Cache-Control", "no-cache, no-store")
	req.Header.Set("Pragma", "no-cache")

	res, err := client.Do(req)
	if err != nil {
		return nil, false, err
	}

	// The body is only read, so a failure to close it says nothing of what was read.
	defer func() { _ = res.Body.Close() }()

	if res.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("HTTP status %d (%s)", res.StatusCode, res.Status)
	}

	// ASVS v5.0.0-15.2.2: what a peer can make the provider read has to be bounded.
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, false, err
	}

	if int64(len(body)) > limit {
		return nil, false, fmt.Errorf("the answer is larger than %d bytes", limit)
	}

	return body, res.TLS != nil, nil
}

// SoapAnswerMessage returns the message in buf, the SOAP envelope of an answer, detached with its in-scope
// namespaces as parseSOAPEnvelope returns it. An envelope with a header block that is for this recipient and must
// be understood is an error, as none is, and the message must then not be processed (SOAP 1.1 §4.2.3), as is one
// that carries a Fault.
func SoapAnswerMessage(buf []byte) (*etree.Element, error) {
	_, headers, message, err := ParseSOAPEnvelope(buf)
	if err != nil {
		return nil, err
	}

	for _, header := range headers {
		if SoapHeaderMustBeUnderstood(header, nil) {
			return nil, fmt.Errorf("%w: %s", errSOAPMustUnderstand, header.FullTag())
		}
	}

	if message.Tag == "Fault" && message.NamespaceURI() == xmlutil.SOAPEnvelopeNS {
		return nil, errSOAPFault
	}

	return message, nil
}

// ParseSOAPEnvelope validates buf with xmlrv, parses it, checks the Envelope, and returns the envelope document, the
// header blocks, and the one child of the Body detached with its in-scope namespaces. The Envelope has a Header,
// which must be its first element, and then one Body (SOAP 1.1 §4), which must hold nothing but the message
// (SAMLBind §3.2.2.1).
func ParseSOAPEnvelope(buf []byte) (*etree.Document, []*etree.Element, *etree.Element, error) {
	if err := xmlrv.Validate(buf); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %w", ErrSOAPNotXML, err)
	}

	doc := etree.NewDocument()

	if err := doc.ReadFromBytes(buf); err != nil {
		return nil, nil, nil, ErrSOAPNotXML
	}

	root := doc.Root()

	if root == nil || root.Tag != "Envelope" || root.NamespaceURI() != xmlutil.SOAPEnvelopeNS {
		return nil, nil, nil, errSOAPNotEnvelope
	}

	var header, body *etree.Element

	for i, child := range root.ChildElements() {
		if child.NamespaceURI() != xmlutil.SOAPEnvelopeNS {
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

	return doc, headers, DetachSOAPBodyChild(children[0]), nil
}

// DetachSOAPBodyChild copies el and declares on the copy every namespace in scope for el that the copy does not
// already declare, the nearest declaration winning.
func DetachSOAPBodyChild(el *etree.Element) *etree.Element {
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

// SoapHeaderMustBeUnderstood returns true if the header block is addressed to this node, is marked
// mustUnderstand, and is not one of the understood names.
func SoapHeaderMustBeUnderstood(header *etree.Element, understood []xml.Name) bool {
	if !soapHeaderAttrIsTrue(header, "mustUnderstand") {
		return false
	}

	if actor := SoapHeaderAttr(header, "actor"); actor != "" && actor != SoapActorNext {
		return false
	}

	name := xml.Name{Space: header.NamespaceURI(), Local: header.Tag}

	return !slices.Contains(understood, name)
}

// SoapHeaderAttr returns the value of the attribute of the SOAP envelope namespace named local of a header block.
func SoapHeaderAttr(header *etree.Element, local string) string {
	for _, attr := range header.Attr {
		if attr.Key == local && attr.Space != "" && attr.Space != "xmlns" && attr.NamespaceURI() == xmlutil.SOAPEnvelopeNS {
			return attr.Value
		}
	}

	return ""
}

func soapHeaderAttrIsTrue(header *etree.Element, local string) bool {
	v := SoapHeaderAttr(header, local)

	return v == "1" || v == "true"
}
