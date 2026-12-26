// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"context"
	"encoding/base64"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
)

// MakePostSimpleSignAuthenticationRequest is like MakePostAuthenticationRequest, for the HTTP-POST-SimpleSign binding.
func (sp *ServiceProvider) MakePostSimpleSignAuthenticationRequest(ctx context.Context, relayState string) ([]byte, error) {
	if err := sp.CheckRelayState(ctx, relayState); err != nil {
		return nil, err
	}

	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	location := sp.GetSSOBindingLocation(ctx, HTTPPostSimpleSignBinding)
	if location == "" {
		return nil, sp.noIDPEndpoint(ctx, "SingleSignOnService", HTTPPostSimpleSignBinding)
	}

	req, err := sp.MakeAuthenticationRequest(ctx, location, HTTPPostSimpleSignBinding, HTTPPostBinding)
	if err != nil {
		return nil, err
	}

	return req.PostSimpleSign(ctx, relayState, "", sp)
}

// PostSimpleSign returns an HTML form for the HTTP-POST-SimpleSign binding with the request, as PostWithNonce does for
// the HTTP-POST binding. The message is signed in the form together with relayState (SimpleSign §2.5), unless the
// service provider has no Key or sets SendUnsignedAuthnRequests, as it is optional (SimpleSign §2.4). A signature that the request
// has is kept, so that a receiver which takes the form for one of the HTTP-POST binding can verify that.
// It returns an error that matches ErrRelayStateTooLong for a relayState that CheckRelayState refuses.
func (r *AuthnRequest) PostSimpleSign(ctx context.Context, relayState, nonce string, sp *ServiceProvider) ([]byte, error) {
	if err := sp.CheckRelayState(ctx, relayState); err != nil {
		return nil, err
	}

	var signingContext *dsig.SigningContext

	if sp != nil && sp.signsAuthnRequests(ctx) {
		var err error
		if signingContext, err = sp.messageSigningContext(ctx, r.Destination); err != nil {
			return nil, err
		}
	}

	return simpleSignForm(signingContext, "SAMLRequest", r.Destination, r.Element(), relayState, nonce)
}

// MakePostSimpleSignLogoutRequest is like MakePostLogoutRequest, for the HTTP-POST-SimpleSign binding.
func (sp *ServiceProvider) MakePostSimpleSignLogoutRequest(ctx context.Context, nameID, relayState string) ([]byte, error) {
	if err := sp.CheckRelayState(ctx, relayState); err != nil {
		return nil, err
	}

	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	location := sp.GetSLOBindingLocation(ctx, HTTPPostSimpleSignBinding)
	if location == "" {
		return nil, sp.noIDPEndpoint(ctx, "SingleLogoutService", HTTPPostSimpleSignBinding)
	}

	req, err := sp.MakeLogoutRequest(ctx, location, nameID)
	if err != nil {
		return nil, err
	}

	return req.PostSimpleSign(ctx, relayState, "", sp)
}

// PostSimpleSign is like AuthnRequest.PostSimpleSign, and signs in the form if the service provider has a Key, with
// SignatureMethod or the default for the key.
func (r *LogoutRequest) PostSimpleSign(ctx context.Context, relayState, nonce string, sp *ServiceProvider) ([]byte, error) {
	if err := sp.CheckRelayState(ctx, relayState); err != nil {
		return nil, err
	}

	signingContext, err := sp.logoutSigningContext(ctx, r.Destination)
	if err != nil {
		return nil, err
	}

	return simpleSignForm(signingContext, "SAMLRequest", r.Destination, r.Element(), relayState, nonce)
}

// MakePostSimpleSignLogoutResponse is like MakePostLogoutResponse, for the HTTP-POST-SimpleSign binding.
func (sp *ServiceProvider) MakePostSimpleSignLogoutResponse(ctx context.Context, logoutRequestID, relayState string) ([]byte, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	_, location := sp.logoutResponseEndpoint(ctx, HTTPPostSimpleSignBinding)
	if location == "" {
		return nil, sp.noIDPEndpoint(ctx, "SingleLogoutService", HTTPPostSimpleSignBinding)
	}

	resp, err := sp.MakeLogoutResponse(ctx, location, logoutRequestID)
	if err != nil {
		return nil, err
	}

	return resp.PostSimpleSign(ctx, relayState, "", sp)
}

// PostSimpleSign is like LogoutRequest.PostSimpleSign. The relayState is that of the request, whatever its length.
func (r *LogoutResponse) PostSimpleSign(ctx context.Context, relayState, nonce string, sp *ServiceProvider) ([]byte, error) {
	signingContext, err := sp.logoutSigningContext(ctx, r.Destination)
	if err != nil {
		return nil, err
	}

	return simpleSignForm(signingContext, "SAMLResponse", r.Destination, r.Element(), relayState, nonce)
}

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
