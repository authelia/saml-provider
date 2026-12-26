// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"errors"
)

var (
	// ErrSOAPNotXML is the error of a message over SOAP that is not well-formed XML.
	ErrSOAPNotXML         = errors.New("the message is not well-formed XML")
	errSOAPNotEnvelope    = errors.New("the root element is not a SOAP 1.1 Envelope")
	errSOAPHeaderNotFirst = errors.New("the Header is not the first element of the envelope")
	errSOAPBody           = errors.New("the envelope does not have exactly one Body")
	errSOAPFault          = errors.New("the answer is a SOAP Fault")
	errSOAPBodyChildren   = errors.New("the Body does not have exactly one child element")
	errSOAPContentType    = errors.New("the content type is not text/xml")
	errSOAPReadFailed     = errors.New("the request body could not be read")
	errSOAPMustUnderstand = errors.New("a header block that must be understood is not")
	errSOAPSerialize      = errors.New("the message could not be serialized")
)

// ErrMetadataNotFound is returned when a server answers that there is nothing at the URL.
var ErrMetadataNotFound = errors.New("unexpected status 404 Not Found")
