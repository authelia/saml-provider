// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"encoding/base64"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
)

// simpleSignForm returns the form that posts el to the destination on the HTTP-POST-SimpleSign binding, signed with
// signingContext unless it is nil.
func simpleSignForm(signingContext *dsig.SigningContext, parameter, destination string, el *etree.Element, relayState, nonce string) ([]byte, error) {
	binding := HTTPPostSimpleSignBinding
	if signingContext == nil {
		binding = HTTPPostBinding
	}

	message, signature, err := postBindingForm(signingContext, binding, parameter, el, relayState)
	if err != nil {
		return nil, err
	}

	return executeMessageForm(messageForm{
		URL: destination, Parameter: parameter, Message: message, RelayState: relayState, Signature: signature, Nonce: nonce,
	})
}

// messageForm is the content of the form that posts a message of the service provider.
type messageForm struct {
	URL string

	// Parameter is SAMLRequest or SAMLResponse, and Message is the message in base64.
	Parameter  string
	Message    string
	RelayState string

	// Signature is that of the HTTP-POST-SimpleSign binding, and is empty on the HTTP-POST binding.
	Signature SimpleSignature
	Nonce     string
}

func executeMessageForm(form messageForm) ([]byte, error) {
	var buf bytes.Buffer
	if err := messageFormTemplate.Execute(&buf, form); err != nil {
		return nil, err
	}

	return buf.Bytes(), nil
}

// postMessageForm returns the form that posts el to the destination on the HTTP-POST binding.
func postMessageForm(parameter, destination string, el *etree.Element, relayState, nonce string) []byte {
	message, err := etreeutils.NewDocumentWithRoot(el).WriteToBytes()
	if err != nil {
		panic(err)
	}

	form, err := executeMessageForm(messageForm{
		URL: destination, Parameter: parameter, Message: base64.StdEncoding.EncodeToString(message), RelayState: relayState, Nonce: nonce,
	})
	if err != nil {
		panic(err)
	}

	return form
}
