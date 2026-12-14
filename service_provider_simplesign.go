package saml

import (
	"bytes"
	"encoding/base64"
	"html/template"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
)

// MakePostSimpleSignAuthenticationRequest is like MakePostAuthenticationRequest, for the HTTP-POST-SimpleSign binding.
func (sp *ServiceProvider) MakePostSimpleSignAuthenticationRequest(relayState string) ([]byte, error) {
	if err := sp.CheckRelayState(relayState); err != nil {
		return nil, err
	}

	sp, err := sp.withCurrentIDPMetadata()
	if err != nil {
		return nil, err
	}

	location := sp.GetSSOBindingLocation(HTTPPostSimpleSignBinding)
	if location == "" {
		return nil, errNoIDPEndpoint("SingleSignOnService", HTTPPostSimpleSignBinding)
	}

	req, err := sp.MakeAuthenticationRequest(location, HTTPPostSimpleSignBinding, HTTPPostBinding)
	if err != nil {
		return nil, err
	}

	return req.PostSimpleSign(relayState, "", sp)
}

// PostSimpleSign returns an HTML form for the HTTP-POST-SimpleSign binding with the request, as PostWithNonce does for
// the HTTP-POST binding. If the service provider has a SignatureMethod the message is signed in the form together with
// relayState (SimpleSign §2.5), and otherwise it isn't, as it is optional (SimpleSign §2.4). A signature that the request
// has is kept, so that a receiver which takes the form for one of the HTTP-POST binding can verify that.
// It returns an error that matches ErrRelayStateTooLong for a relayState that CheckRelayState refuses.
func (r *AuthnRequest) PostSimpleSign(relayState, nonce string, sp *ServiceProvider) ([]byte, error) {
	if err := sp.CheckRelayState(relayState); err != nil {
		return nil, err
	}

	var signingContext *dsig.SigningContext

	if sp != nil && sp.SignatureMethod != "" {
		var err error
		if signingContext, err = GetSigningContext(sp); err != nil {
			return nil, err
		}
	}

	return simpleSignForm(signingContext, "SAMLRequest", r.Destination, r.Element(), relayState, nonce)
}

// MakePostSimpleSignLogoutRequest is like MakePostLogoutRequest, for the HTTP-POST-SimpleSign binding.
func (sp *ServiceProvider) MakePostSimpleSignLogoutRequest(nameID, relayState string) ([]byte, error) {
	if err := sp.CheckRelayState(relayState); err != nil {
		return nil, err
	}

	sp, err := sp.withCurrentIDPMetadata()
	if err != nil {
		return nil, err
	}

	location := sp.GetSLOBindingLocation(HTTPPostSimpleSignBinding)
	if location == "" {
		return nil, errNoIDPEndpoint("SingleLogoutService", HTTPPostSimpleSignBinding)
	}

	req, err := sp.MakeLogoutRequest(location, nameID)
	if err != nil {
		return nil, err
	}

	return req.PostSimpleSign(relayState, "", sp)
}

// PostSimpleSign is like AuthnRequest.PostSimpleSign, and signs in the form if the service provider has a Key, with
// SignatureMethod or the default for the key.
func (r *LogoutRequest) PostSimpleSign(relayState, nonce string, sp *ServiceProvider) ([]byte, error) {
	if err := sp.CheckRelayState(relayState); err != nil {
		return nil, err
	}

	signingContext, err := sp.logoutSigningContext()
	if err != nil {
		return nil, err
	}

	return simpleSignForm(signingContext, "SAMLRequest", r.Destination, r.Element(), relayState, nonce)
}

// MakePostSimpleSignLogoutResponse is like MakePostLogoutResponse, for the HTTP-POST-SimpleSign binding.
func (sp *ServiceProvider) MakePostSimpleSignLogoutResponse(logoutRequestID, relayState string) ([]byte, error) {
	sp, err := sp.withCurrentIDPMetadata()
	if err != nil {
		return nil, err
	}

	_, location := sp.logoutResponseEndpoint(HTTPPostSimpleSignBinding)
	if location == "" {
		return nil, errNoIDPEndpoint("SingleLogoutService", HTTPPostSimpleSignBinding)
	}

	resp, err := sp.MakeLogoutResponse(location, logoutRequestID)
	if err != nil {
		return nil, err
	}

	return resp.PostSimpleSign(relayState, "", sp)
}

// PostSimpleSign is like LogoutRequest.PostSimpleSign. The relayState is that of the request, whatever its length.
func (r *LogoutResponse) PostSimpleSign(relayState, nonce string, sp *ServiceProvider) ([]byte, error) {
	signingContext, err := sp.logoutSigningContext()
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

// messageFormTemplate leaves an empty RelayState out of a form with a SimpleSignature, which covers the field if it is
// there. The policies of the pages that it is on have the hash of the script for each Parameter.
var messageFormTemplate = template.Must(template.New("saml-post-form").Parse(`` +
	`<form method="post" action="{{.URL}}" id="{{.Parameter}}Form"><div>` +
	`<input type="hidden" name="{{.Parameter}}" value="{{.Message}}" />` +
	`{{if or .RelayState (not .Signature.Signature)}}<input type="hidden" name="RelayState" value="{{.RelayState}}" />{{end}}` +
	`{{with .Signature}}{{if .Signature}}<input type="hidden" name="SigAlg" value="{{.SigAlg}}" />` +
	`<input type="hidden" name="Signature" value="{{.Signature}}" />{{end}}{{end}}` +
	`<input id="SAMLSubmitButton" type="submit" value="Submit" /></div>` +
	`</form>` +
	`<script type="text/javascript"{{if .Nonce}} nonce="{{.Nonce}}"{{end}}>document.getElementById('SAMLSubmitButton').style.visibility="hidden";` +
	`document.getElementById('{{.Parameter}}Form').submit();</script>`))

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
