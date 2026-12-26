// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/xmlutil"
)

// SimpleSignature is the signature of a message on the HTTP-POST-SimpleSign binding, which is over the octets of the
// message and is in form fields of its own (SimpleSign §2.5), as it was received.
type SimpleSignature struct {
	// SigAlg is the identifier of the signature algorithm.
	SigAlg string

	// Signature is the signature, in base64.
	Signature string
}

// readSimpleSignature returns the signature in the form, or nil if it has none. A message with a Signature field must be
// processed as one of the HTTP-POST-SimpleSign binding, and is otherwise one of the HTTP-POST binding (SimpleSign §2.10).
// One with a SigAlg alone has lost its signature, and is not taken for one that never had any.
func readSimpleSignature(form url.Values) *SimpleSignature {
	if !form.Has(signatureFormField) && !form.Has(sigAlgFormField) {
		return nil
	}

	return &SimpleSignature{SigAlg: form.Get(sigAlgFormField), Signature: form.Get(signatureFormField)}
}

// postedMessage is a message that was received in a form.
type postedMessage struct {
	buf        []byte
	relayState string
	signature  *SimpleSignature
}

// binding returns the binding that the message was received on.
func (m postedMessage) binding() string {
	if m.signature != nil {
		return HTTPPostSimpleSignBinding
	}

	return HTTPPostBinding
}

// parsePostedForm parses the form that r posts.
func parsePostedForm(r *http.Request) error {
	// Limit what ParseForm reads, which is otherwise up to 10MB before any size check applies.
	if r.Body != nil {
		r.Body = http.MaxBytesReader(nil, r.Body, maxAuthnRequestBodySize)
	}

	return r.ParseForm()
}

// readPostedMessage returns the message in the field of the form that r posts.
func readPostedMessage(r *http.Request, field string) (postedMessage, error) {
	if err := parsePostedForm(r); err != nil {
		return postedMessage{}, err
	}

	buf, err := base64.StdEncoding.DecodeString(r.PostForm.Get(field))
	if err != nil {
		return postedMessage{}, err
	}

	return postedMessage{buf: buf, relayState: r.PostForm.Get("RelayState"), signature: readSimpleSignature(r.PostForm)}, nil
}

// simpleSignedString returns what the signature of a message on the HTTP-POST-SimpleSign binding is over: the XML as it
// is, and not its base64 or any encoding for a URL, with the RelayState if there is one (SimpleSign §2.5).
func simpleSignedString(parameter string, message []byte, relayState, sigAlg string) string {
	signed := parameter + "=" + string(message)
	if relayState != "" {
		signed += "&RelayState=" + relayState
	}

	return signed + "&SigAlg=" + sigAlg
}

// signSimple returns the signature of the message for the HTTP-POST-SimpleSign binding.
func signSimple(signingContext *dsig.SigningContext, parameter string, message []byte, relayState string) (*SimpleSignature, error) {
	sigAlg := signingContext.GetSignatureMethodIdentifier()

	signature, err := signingContext.SignString(simpleSignedString(parameter, message, relayState, sigAlg))
	if err != nil {
		return nil, err
	}

	return &SimpleSignature{SigAlg: sigAlg, Signature: base64.StdEncoding.EncodeToString(signature)}, nil
}

// verifySimpleSignature verifies the signature of a message on the HTTP-POST-SimpleSign binding, with the RelayState that
// came with it, as sigverify.VerifyRedirect does for the HTTP-Redirect binding.
func verifySimpleSignature(signature *SimpleSignature, parameter string, message []byte, relayState string, keys []sigverify.Key, policy *sigverify.Policy) error {
	if signature.SigAlg == "" || signature.Signature == "" {
		return errors.New("missing SigAlg or Signature")
	}

	if err := checkNothingAroundRoot(message); err != nil {
		return err
	}

	signed := simpleSignedString(parameter, message, relayState, signature.SigAlg)

	err := sigverify.VerifyDetached(signed, signature.SigAlg, signature.Signature, keys, policy)
	if err != nil && relayState == "" {
		// The RelayState is signed if it is present. A field that is there and empty can't be told from one that a
		// login form added to a request that had none, and both mean that there is no RelayState.
		signed = parameter + "=" + string(message) + "&RelayState=&SigAlg=" + signature.SigAlg

		return sigverify.VerifyDetached(signed, signature.SigAlg, signature.Signature, keys, policy)
	}

	return err
}

// checkNothingAroundRoot returns an error if the document has anything but white space, comments, processing
// instructions and its declaration around a single root element.
//
// The parts of the string that a SimpleSignature is over are not escaped, so nothing in it says where the message ends.
// If text after the root were ignored, as a parser may do, whoever relays a message could move the RelayState into the
// end of it, and the signature would still verify for the message without its RelayState.
func checkNothingAroundRoot(message []byte) error {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(message); err != nil {
		return err
	}

	roots := 0

	for _, token := range doc.Child {
		switch token := token.(type) {
		case *etree.Element:
			roots++
		case *etree.CharData:
			if strings.Trim(token.Data, xmlutil.XMLWhiteSpace) != "" {
				return errors.New("the message has text outside its root element")
			}
		}
	}

	if roots != 1 {
		return errors.New("the message does not have a single root element")
	}

	return nil
}

// detachedSignature is the signature of a message that is not in the message: in the query of the HTTP-Redirect binding
// or in the form of the HTTP-POST-SimpleSign binding. It covers the whole of the message.
type detachedSignature struct {
	// redirectQuery is the query if the message is signed in it, and otherwise empty.
	redirectQuery string

	// simple is the signature in the form, or nil, and is over message and relayState.
	simple     *SimpleSignature
	message    []byte
	relayState string
}

// present reports whether there is a signature.
func (s detachedSignature) present() bool {
	return s.redirectQuery != "" || s.simple != nil
}

// verify returns an error if there is a signature and it isn't valid. The parameter is that of the message.
func (s detachedSignature) verify(parameter string, keys []sigverify.Key, policy *sigverify.Policy) error {
	if s.redirectQuery != "" {
		return sigverify.VerifyRedirect(s.redirectQuery, parameter, keys, policy)
	}

	if s.simple != nil {
		return verifySimpleSignature(s.simple, parameter, s.message, s.relayState, keys, policy)
	}

	return nil
}

// postBindingForm returns the fields of a form that sends the message el to a service provider: its XML in base64, and
// its SimpleSignature, whose fields are empty unless binding is HTTP-POST-SimpleSign.
func postBindingForm(signingContext *dsig.SigningContext, binding, parameter string, el *etree.Element, relayState string) (string, SimpleSignature, error) {
	if err := checkXMLCharacters(el); err != nil {
		return "", SimpleSignature{}, err
	}

	doc := etreeutils.NewDocumentWithRoot(el)

	var buf bytes.Buffer
	if _, err := doc.WriteTo(&buf); err != nil {
		return "", SimpleSignature{}, err
	}

	message := base64.StdEncoding.EncodeToString(buf.Bytes())

	if binding != HTTPPostSimpleSignBinding {
		return message, SimpleSignature{}, nil
	}

	signature, err := signSimple(signingContext, parameter, buf.Bytes(), relayState)
	if err != nil {
		return "", SimpleSignature{}, err
	}

	return message, *signature, nil
}

// MessageForm is a message that the identity provider sends to a service provider through the browser, in a form that
// posts it on the HTTP-POST or HTTP-POST-SimpleSign binding: a LogoutRequest, a LogoutResponse or a
// ManageNameIDResponse. IdentityProviderConfig.MessageFormWriter is given it to write the page.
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

// newMessageForm returns the form that posts the signed message el to the destination of the service provider, in the
// control named parameter on binding, which is HTTP-POST or HTTP-POST-SimpleSign.
func newMessageForm(signingContext *dsig.SigningContext, serviceProvider, binding, parameter, destination, relayState string, el *etree.Element) (MessageForm, error) {
	message, signature, err := postBindingForm(signingContext, binding, parameter, el, relayState)
	if err != nil {
		return MessageForm{}, err
	}

	return MessageForm{
		ServiceProviderEntityID: serviceProvider,
		Binding:                 binding,
		URL:                     destination,
		Parameter:               parameter,
		Message:                 message,
		RelayState:              relayState,
		Signature:               signature,
	}, nil
}

// messageFormWriter returns the function that writes the page of form: the MessageFormWriter, or else the page that
// LogoutRequestFormTemplate renders for a request and ResponseFormTemplate for a response. A template is rendered now,
// so that its failure is an error before anything is written or saved.
func (idp *IdentityProvider) messageFormWriter(r *http.Request, form MessageForm) (func(w http.ResponseWriter) error, error) {
	ctx := requestContext(r)

	if write := idp.Config.GetMessageFormWriter(ctx); write != nil {
		return func(w http.ResponseWriter) error {
			return write(w, r, form)
		}, nil
	}

	var (
		page bytes.Buffer
		err  error
	)

	if form.Parameter == "SAMLRequest" {
		tmpl := idp.Config.GetLogoutRequestFormTemplate(ctx)
		if tmpl == nil {
			tmpl = defaultLogoutRequestFormTemplate
		}

		err = tmpl.Execute(&page, IdpLogoutRequestForm{
			URL:         form.URL,
			SAMLRequest: form.Message,
			RelayState:  form.RelayState,
			SigAlg:      form.Signature.SigAlg,
			Signature:   form.Signature.Signature,
		})
	} else {
		tmpl := idp.Config.GetResponseFormTemplate(ctx)
		if tmpl == nil {
			tmpl = defaultResponseFormTemplate
		}

		err = tmpl.Execute(&page, IdpAuthnRequestForm{
			URL:          form.URL,
			SAMLResponse: form.Message,
			RelayState:   form.RelayState,
			SigAlg:       form.Signature.SigAlg,
			Signature:    form.Signature.Signature,
		})
	}

	if err != nil {
		return nil, err
	}

	return func(w http.ResponseWriter) error {
		_, err := w.Write(page.Bytes())

		return err
	}, nil
}

// sendMessageForm writes the page of form, which carries el, with write, which messageFormWriter returned, after the
// headers that stop it from being cached (SAMLBind §3.5.5.1). The MessageObserver is shown el unless write wrote
// nothing, which its error then wraps ErrResponseNotBuilt to say.
func (idp *IdentityProvider) sendMessageForm(w http.ResponseWriter, r *http.Request, form MessageForm, el *etree.Element, write func(w http.ResponseWriter) error) error {
	setNoCacheHeaders(w)

	err := write(w)
	if !errors.Is(err, ErrResponseNotBuilt) {
		idp.traceSent(r, form.Binding, form.ServiceProviderEntityID, el, nil)
	}

	return err
}

// writeResponseForm writes the form that posts the signed message el to the destination of the service provider, as a
// SAMLResponse on binding, which is HTTP-POST or HTTP-POST-SimpleSign, with the MessageFormWriter or
// ResponseFormTemplate. The error wraps ErrResponseNotBuilt if nothing was written.
func (idp *IdentityProvider) writeResponseForm(w http.ResponseWriter, r *http.Request, serviceProvider string, signingContext *dsig.SigningContext, binding, destination, relayState string, el *etree.Element) error {
	form, err := newMessageForm(signingContext, serviceProvider, binding, "SAMLResponse", destination, relayState, el)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrResponseNotBuilt, err)
	}

	write, err := idp.messageFormWriter(r, form)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrResponseNotBuilt, err)
	}

	return idp.sendMessageForm(w, r, form, el, write)
}
