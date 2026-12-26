// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

// SimpleSignature is the signature of a message on the HTTP-POST-SimpleSign binding, which is over the octets of the
// message and is in form fields of its own (SimpleSign §2.5), as it was received.
type SimpleSignature struct {
	// SigAlg is the identifier of the signature algorithm.
	SigAlg string

	// Signature is the signature, in base64.
	Signature string
}

// MessageForm is a message that the identity provider sends to a service provider through the browser, in a form that
// posts it on the HTTP-POST or HTTP-POST-SimpleSign binding: a LogoutRequest, a LogoutResponse or a
// ManageNameIDResponse. samlidp.Config.MessageFormWriter is given it to write the page.
//
// The page must be an XHTML document with a form whose action is URL and whose method is POST, and which has a hidden
// control named Parameter with the value Message, and one named RelayState with the value RelayState if a RelayState is
// to be sent (SAMLBind §3.5.4). On HTTP-POST-SimpleSign it must also have the controls SigAlg and Signature with the
// values of Signature (SimpleSign §2.5). The values must be escaped for XHTML. How the form is submitted is up to the
// page, as long as the service provider needs nothing else to process the message.
type MessageForm struct {
	// ServiceProviderEntityID is the entity ID of the service provider that the message is for. It is empty for a
	// LogoutResponse to a service provider that is no longer known, which is still answered.
	ServiceProviderEntityID string

	// Binding is HTTP-POST or HTTP-POST-SimpleSign.
	Binding string

	// URL is the endpoint of the service provider that the form posts to.
	URL string

	// Parameter is the name of the control of the message: SAMLRequest for a request and SAMLResponse for a response
	// (SAMLBind §3.5.4).
	Parameter string

	// Message is the signed message in base64.
	Message string

	// RelayState is the RelayState to post with the message. When Signature is set and RelayState is empty the form
	// must not have the control, as the signature covers it if it is there.
	RelayState string

	// Signature is the SimpleSignature of a message on the HTTP-POST-SimpleSign binding, and is empty on HTTP-POST.
	Signature SimpleSignature
}
