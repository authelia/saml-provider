// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"bytes"
	"encoding/base64"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
)

// MessageForm is the content of the form that posts a message of the service provider.
type MessageForm struct {
	URL string

	// Parameter is SAMLRequest or SAMLResponse, and Message is the message in base64.
	Parameter  string
	Message    string
	RelayState string

	// Signature is that of the HTTP-POST-SimpleSign binding, and is empty on the HTTP-POST binding.
	Signature saml.SimpleSignature
	Nonce     string
}

// ExecuteMessageForm returns the page that posts form to its destination.
//
// ASVS v5.0.0-1.1.2: output has to be encoded as the last step before the interpreter that it is for, which the
// template does as it writes the page.
func ExecuteMessageForm(form MessageForm) ([]byte, error) {
	var buf bytes.Buffer
	if err := MessageFormTemplate.Execute(&buf, form); err != nil {
		return nil, err
	}

	return buf.Bytes(), nil
}

// PostMessageForm returns the form that posts el to the destination on the HTTP-POST binding.
func PostMessageForm(parameter, destination string, el *etree.Element, relayState, nonce string) []byte {
	message, err := etreeutils.NewDocumentWithRoot(el).WriteToBytes()
	if err != nil {
		panic(err)
	}

	form, err := ExecuteMessageForm(MessageForm{
		URL: destination, Parameter: parameter, Message: base64.StdEncoding.EncodeToString(message), RelayState: relayState, Nonce: nonce,
	})
	if err != nil {
		panic(err)
	}

	return form
}
