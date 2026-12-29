// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/xmlutil"
)

// SoapFault is a SOAP 1.1 Fault.
type SoapFault struct {
	// Code is the local name of the fault code: Client, Server or MustUnderstand. It is written as soapenv:<Code>.
	Code string

	// String is the faultstring. It is a fixed constant, never the text of a Go error.
	//
	// ASVS v5.0.0-16.5.1: an error must not expose internal data, so it is a generic message.
	String string
}

// SoapRequest is a parsed SOAP 1.1 request.
type SoapRequest struct {
	Envelope *etree.Document
	Headers  []*etree.Element // Children of Header.
	Body     []byte           // The single SAML message, serialized standalone with its in-scope namespaces.
	Message  *etree.Element   // Root of Body re-parsed.
}

// ReadSOAPRequest reads a POSTed SOAP request. The method is checked by the caller.
func ReadSOAPRequest(r *http.Request, understood ...xml.Name) (*SoapRequest, *SoapFault) {
	req, err := readSOAPRequestError(r, understood)
	if err == nil {
		return req, nil
	}

	if errors.Is(err, errSOAPMustUnderstand) {
		return nil, &SoapFault{Code: "MustUnderstand", String: soapFaultStringMustUnderstand}
	}

	return nil, &SoapFault{Code: "Client", String: SoapFaultStringEnvelope}
}

func readSOAPRequestError(r *http.Request, understood []xml.Name) (*SoapRequest, error) {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "text/xml" {
		return nil, errSOAPContentType
	}

	// ASVS v5.0.0-15.2.2: what a client can make the provider read has to be bounded.
	buf, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, SoapMaxMessageSize))
	if err != nil {
		return nil, errSOAPReadFailed
	}

	envelope, headers, message, err := ParseSOAPEnvelope(buf)
	if err != nil {
		return nil, err
	}

	for _, header := range headers {
		if SoapHeaderMustBeUnderstood(header, understood) {
			return nil, errSOAPMustUnderstand
		}
	}

	out := etreeutils.NewDocumentWithRoot(message)

	body, err := out.WriteToBytes()
	if err != nil {
		return nil, errSOAPSerialize
	}

	parsed := etree.NewDocument()

	if err = parsed.ReadFromBytes(body); err != nil || parsed.Root() == nil {
		return nil, ErrSOAPNotXML
	}

	return &SoapRequest{Envelope: envelope, Headers: headers, Body: body, Message: parsed.Root()}, nil
}

func writeSOAPDocument(w http.ResponseWriter, status int, doc *etree.Document) error {
	buf, err := doc.WriteToBytes()
	if err != nil {
		return fmt.Errorf("failed to serialize SOAP envelope: %w", err)
	}

	return WriteSOAPBytes(w, status, buf)
}

// WriteSOAPBytes writes a serialized SOAP envelope.
//
// ASVS v5.0.0-14.3.2: sensitive data must not be cached, so the response has a Cache-Control of no-store.
//
// ASVS v5.0.0-4.1.1: a response with a body needs a Content-Type that matches it and has the charset.
//
// MISS ASVS v5.0.0-3.4.1, v5.0.0-3.4.3, v5.0.0-3.4.4, v5.0.0-3.4.6: a response is to have the headers
// Strict-Transport-Security, Content-Security-Policy with frame-ancestors, and X-Content-Type-Options, which are not
// set. The application has to add them.
func WriteSOAPBytes(w http.ResponseWriter, status int, buf []byte) error {
	// SAMLBind §3.2.3.2 recommends more of a responder over SOAP than §3.4.5.1 and §3.5.5.1 do of the other bindings.
	SetNoCacheHeaders(w)
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate, private")
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(status)

	_, err := w.Write(buf)

	return err
}

// WriteSOAPResponse writes a 200 SOAP envelope carrying the header blocks, if any, and the message.
func WriteSOAPResponse(w http.ResponseWriter, headers []*etree.Element, message *etree.Element) error {
	return writeSOAPDocument(w, http.StatusOK, xmlutil.NewSOAPMessage(headers, message))
}

// WriteSOAPFault writes a 500 SOAP envelope carrying the fault.
func WriteSOAPFault(w http.ResponseWriter, fault *SoapFault) {
	doc, envelope := xmlutil.NewSOAPEnvelope()

	el := envelope.CreateElement("soapenv:Body").CreateElement("soapenv:Fault")
	el.CreateElement("faultcode").SetText("soapenv:" + fault.Code)
	el.CreateElement("faultstring").SetText(fault.String)

	if err := writeSOAPDocument(w, http.StatusInternalServerError, doc); err != nil {
		http.Error(w, SoapFaultStringProcessing, http.StatusInternalServerError)
	}
}
