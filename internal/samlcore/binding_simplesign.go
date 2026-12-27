// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/xmlutil"
)

// ReadSimpleSignature returns the signature in the form, or nil if it has none. A message with a Signature field must
// be processed as one of the HTTP-POST-SimpleSign binding, and is otherwise one of the HTTP-POST binding (SimpleSign
// §2.10). One with a SigAlg alone has lost its signature, and is not taken for one that never had any.
func ReadSimpleSignature(form url.Values) *saml.SimpleSignature {
	if !form.Has(SignatureFormField) && !form.Has(SigAlgFormField) {
		return nil
	}

	return &saml.SimpleSignature{SigAlg: form.Get(SigAlgFormField), Signature: form.Get(SignatureFormField)}
}

// postedMessage is a message that was received in a form.
type postedMessage struct {
	Buf        []byte
	RelayState string
	Signature  *saml.SimpleSignature
}

// binding returns the binding that the message was received on.
func (m postedMessage) Binding() string {
	if m.Signature != nil {
		return saml.HTTPPostSimpleSignBinding
	}

	return saml.HTTPPostBinding
}

// ParsePostedForm parses the form that r posts.
//
// ASVS v5.0.0-15.2.2: what an anonymous client can make the provider read has to be bounded, which it is before the
// form is parsed.
func ParsePostedForm(r *http.Request) error {
	// Limit what ParseForm reads, which is otherwise up to 10MB before any size check applies.
	if r.Body != nil {
		r.Body = http.MaxBytesReader(nil, r.Body, MaxAuthnRequestBodySize)
	}

	return r.ParseForm()
}

// ReadPostedMessage returns the message in the field of the form that r posts.
//
// ASVS v5.0.0-15.3.7: parameters of different sources must not be mixed up, so only those in the body are read and not
// those of the query.
func ReadPostedMessage(r *http.Request, field string) (postedMessage, error) {
	if err := ParsePostedForm(r); err != nil {
		return postedMessage{}, err
	}

	buf, err := base64.StdEncoding.DecodeString(r.PostForm.Get(field))
	if err != nil {
		return postedMessage{}, err
	}

	return postedMessage{Buf: buf, RelayState: r.PostForm.Get("RelayState"), Signature: ReadSimpleSignature(r.PostForm)}, nil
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

// SignSimple returns the signature of the message for the HTTP-POST-SimpleSign binding.
func SignSimple(signingContext *dsig.SigningContext, parameter string, message []byte, relayState string) (*saml.SimpleSignature, error) {
	sigAlg := signingContext.GetSignatureMethodIdentifier()

	signature, err := signingContext.SignString(simpleSignedString(parameter, message, relayState, sigAlg))
	if err != nil {
		return nil, err
	}

	return &saml.SimpleSignature{SigAlg: sigAlg, Signature: base64.StdEncoding.EncodeToString(signature)}, nil
}

// VerifySimpleSignature verifies the signature of a message on the HTTP-POST-SimpleSign binding, with the RelayState
// that came with it, as sigverify.VerifyRedirect does for the HTTP-Redirect binding.
//
// ASVS v5.0.0-6.8.2, v5.0.0-9.1.1: the signature has to be valid before what it covers is used. It is verified over the
// message as it was received, before the content is accepted.
func VerifySimpleSignature(signature *saml.SimpleSignature, parameter string, message []byte, relayState string, keys []sigverify.Key, policy *sigverify.Policy) error {
	if signature.SigAlg == "" || signature.Signature == "" {
		return errors.New("missing SigAlg or Signature")
	}

	if err := CheckNothingAroundRoot(message); err != nil {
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

// CheckNothingAroundRoot returns an error if the document has anything but white space, comments, processing
// instructions and its declaration around a single root element.
//
// The parts of the string that a SimpleSignature is over are not escaped, so nothing in it says where the message ends.
// If text after the root were ignored, as a parser may do, whoever relays a message could move the RelayState into the
// end of it, and the signature would still verify for the message without its RelayState.
//
// ASVS v5.0.0-1.5.3: parsers of the same data have to read it the same way, so what one of them might ignore around the
// root element is refused.
func CheckNothingAroundRoot(message []byte) error {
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

// DetachedSignature is the signature of a message that is not in the message: in the query of the HTTP-Redirect binding
// or in the form of the HTTP-POST-SimpleSign binding. It covers the whole of the message.
type DetachedSignature struct {
	// redirectQuery is the query if the message is signed in it, and otherwise empty.
	RedirectQuery string

	// simple is the signature in the form, or nil, and is over message and relayState.
	Simple     *saml.SimpleSignature
	Message    []byte
	RelayState string
}

// Present reports whether there is a signature.
func (s DetachedSignature) Present() bool {
	return s.RedirectQuery != "" || s.Simple != nil
}

// Verify returns an error if there is a signature and it isn't valid. The parameter is that of the message.
func (s DetachedSignature) Verify(parameter string, keys []sigverify.Key, policy *sigverify.Policy) error {
	if s.RedirectQuery != "" {
		return sigverify.VerifyRedirect(s.RedirectQuery, parameter, keys, policy)
	}

	if s.Simple != nil {
		return VerifySimpleSignature(s.Simple, parameter, s.Message, s.RelayState, keys, policy)
	}

	return nil
}

// PostBindingForm returns the fields of a form that sends the message el to a service provider: its XML in base64, and
// its SimpleSignature, whose fields are empty unless binding is HTTP-POST-SimpleSign.
func PostBindingForm(signingContext *dsig.SigningContext, binding, parameter string, el *etree.Element, relayState string) (string, saml.SimpleSignature, error) {
	if err := CheckXMLCharacters(el); err != nil {
		return "", saml.SimpleSignature{}, err
	}

	doc := etreeutils.NewDocumentWithRoot(el)

	var buf bytes.Buffer
	if _, err := doc.WriteTo(&buf); err != nil {
		return "", saml.SimpleSignature{}, err
	}

	message := base64.StdEncoding.EncodeToString(buf.Bytes())

	if binding != saml.HTTPPostSimpleSignBinding {
		return message, saml.SimpleSignature{}, nil
	}

	signature, err := SignSimple(signingContext, parameter, buf.Bytes(), relayState)
	if err != nil {
		return "", saml.SimpleSignature{}, err
	}

	return message, *signature, nil
}
