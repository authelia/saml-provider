// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
)

// simpleSignForm returns the form that posts el to the destination on the HTTP-POST-SimpleSign binding, signed with
// signingContext unless it is nil.
func simpleSignForm(signingContext *dsig.SigningContext, parameter, destination string, el *etree.Element, relayState, nonce string) ([]byte, error) {
	binding := saml.HTTPPostSimpleSignBinding
	if signingContext == nil {
		binding = saml.HTTPPostBinding
	}

	message, signature, err := samlcore.PostBindingForm(signingContext, binding, parameter, el, relayState)
	if err != nil {
		return nil, err
	}

	return samlcore.ExecuteMessageForm(samlcore.MessageForm{
		URL: destination, Parameter: parameter, Message: message, RelayState: relayState, Signature: signature, Nonce: nonce,
	})
}
