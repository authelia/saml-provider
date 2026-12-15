package saml

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
)

// SimpleSignature is the signature of a message on the HTTP-POST-SimpleSign binding, which is over the octets of the
// message and is in form fields of its own (SimpleSign §2.5), as it was received.
type SimpleSignature struct {
	// SigAlg is the identifier of the signature algorithm.
	SigAlg string

	// Signature is the signature, in base64.
	Signature string
}

// The form fields of a SimpleSignature, which are also the query parameters of the HTTP-Redirect binding.
const (
	sigAlgFormField    = "SigAlg"
	signatureFormField = "Signature"
)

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
// came with it, as verifyRedirectSignature does for the HTTP-Redirect binding.
func verifySimpleSignature(signature *SimpleSignature, parameter string, message []byte, relayState string, keys []signatureVerificationKey, policy *signaturePolicy) error {
	if signature.SigAlg == "" || signature.Signature == "" {
		return errors.New("missing SigAlg or Signature")
	}

	if err := checkNothingAroundRoot(message); err != nil {
		return err
	}

	signed := simpleSignedString(parameter, message, relayState, signature.SigAlg)

	err := verifyDetachedSignature(signed, signature.SigAlg, signature.Signature, keys, policy)
	if err != nil && relayState == "" {
		// The RelayState is signed if it is present. A field that is there and empty can't be told from one that a
		// login form added to a request that had none, and both mean that there is no RelayState.
		signed = parameter + "=" + string(message) + "&RelayState=&SigAlg=" + signature.SigAlg

		return verifyDetachedSignature(signed, signature.SigAlg, signature.Signature, keys, policy)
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
			if strings.Trim(token.Data, xmlWhiteSpace) != "" {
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
func (s detachedSignature) verify(parameter string, keys []signatureVerificationKey, policy *signaturePolicy) error {
	if s.redirectQuery != "" {
		return verifyRedirectSignature(s.redirectQuery, parameter, keys, policy)
	}

	if s.simple != nil {
		return verifySimpleSignature(s.simple, parameter, s.message, s.relayState, keys, policy)
	}

	return nil
}

// postBindingForm returns the fields of a form that sends the message el to a service provider: its XML in base64, and
// its SimpleSignature, whose fields are empty unless binding is HTTP-POST-SimpleSign.
func postBindingForm(signingContext *dsig.SigningContext, binding, parameter string, el *etree.Element, relayState string) (string, SimpleSignature, error) {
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

// writeResponseForm writes the form that posts the signed message el to the destination of the service provider, as a
// SAMLResponse on binding, which is HTTP-POST or HTTP-POST-SimpleSign. Nothing is written if it returns an error from
// making the form.
func (idp *IdentityProvider) writeResponseForm(w http.ResponseWriter, r *http.Request, serviceProvider string, signingContext *dsig.SigningContext, binding, destination, relayState string, el *etree.Element) error {
	ctx := requestContext(r)

	message, signature, err := postBindingForm(signingContext, binding, "SAMLResponse", el, relayState)
	if err != nil {
		return err
	}

	tmpl := idp.Config.GetResponseFormTemplate(ctx)
	if tmpl == nil {
		tmpl = defaultResponseFormTemplate
	}

	var body bytes.Buffer
	if err = tmpl.Execute(&body, IdpAuthnRequestForm{
		URL:          destination,
		SAMLResponse: message,
		RelayState:   relayState,
		SigAlg:       signature.SigAlg,
		Signature:    signature.Signature,
	}); err != nil {
		return err
	}

	idp.traceSent(r, binding, serviceProvider, el, nil)

	setNoCacheHeaders(w)

	_, err = w.Write(body.Bytes())

	return err
}
