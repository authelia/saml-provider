package saml

import (
	"bytes"
	"context"
	"encoding/xml"
	"net/http"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig/etreeutils"
)

// MessageObserver is shown each SAML message that the identity provider receives from or sends to a service provider,
// as XML, for an administrator who must find out why a service provider and the identity provider don't agree. It is
// what the browser or the other party carries, which the Observer never shows, so it holds the personal data of the
// user: attributes, name identifiers and session indexes. It is for troubleshooting, and the messages should not be
// kept longer than that needs.
//
// ObserveMessage is called before the message is acted on or sent, so it must not block for long. It is called on the
// goroutine that serves the request, except for the messages of a logout on the back channel, which are sent and
// received on goroutines of their own, with a context that is not cancelled with the request. A panic there is not
// recovered, so ObserveMessage must not panic. It may be called concurrently, and the calls for different service
// providers don't arrive in a fixed order. It must not change the MessageTrace, whose XML is its own copy.
type MessageObserver interface {
	// ObserveMessage is shown the message. The ctx is that of the HTTP request that it belongs to, as for
	// Observer.Observe, so that it can be related to the Event of the operation.
	ObserveMessage(ctx context.Context, trace MessageTrace)
}

// MessageObserverFunc is a function that is a MessageObserver.
type MessageObserverFunc func(ctx context.Context, trace MessageTrace)

// ObserveMessage implements MessageObserver.
func (f MessageObserverFunc) ObserveMessage(ctx context.Context, trace MessageTrace) {
	f(ctx, trace)
}

// MessageDirection is whether a MessageTrace is of a message that the identity provider received or sent.
type MessageDirection string

const (
	// MessageReceived is a message that a service provider sent to the identity provider.
	MessageReceived MessageDirection = "received"

	// MessageSent is a message that the identity provider sent to a service provider.
	MessageSent MessageDirection = "sent"
)

// MessageTrace is a SAML message that a MessageObserver is shown.
type MessageTrace struct {
	// Direction is whether the message was received or sent.
	Direction MessageDirection

	// Binding is the URI of the SAML binding that carried the message, such as HTTPRedirectBinding. A message of
	// the SOAP binding is the content of the SOAP Body, without the envelope; a Response that is sent on the
	// HTTP-Artifact binding is traced when its artifact is sent, and again in the ArtifactResponse that delivers it.
	Binding string

	// ServiceProvider is the entity ID of the service provider. For a received message it is the Issuer of the
	// message as it was read, before anything was verified, so it is untrusted text, and empty if the message has
	// none. For a sent message it is the service provider that it was sent to.
	ServiceProvider string

	// Name is the local name of the root element of the message, such as AuthnRequest or LogoutResponse, and ID
	// and InResponseTo are its attributes of those names, by which a response is matched to its request. They are
	// empty if the message has none, or a received message is not XML that can be read so far.
	Name         string
	ID           string
	InResponseTo string

	// XML is the message: a received one as it was decoded from the binding, before it was parsed or verified, and a
	// sent one as it was signed, before it was encoded for the binding. A signature of the HTTP-Redirect or
	// HTTP-POST-SimpleSign binding is not in it, as it is over the encoded message.
	XML []byte

	// Assertion is set for a sent Response of single sign-on, or of an AttributeQuery or AuthnQuery, that carries an
	// assertion. It is the assertion with each part in plaintext, as it was made, without its signature, which is
	// over the assertion as it was sent: the XML has that, in which the assertion, its NameID or attributes may be
	// encrypted to the service provider. It is not set for the answer to an AssertionIDRequest, whose assertions
	// were kept as they were sent, or for an ArtifactResponse.
	Assertion []byte
}

// traceReceived shows the MessageObserver, if there is one, the message that r carried on the binding.
func (idp *IdentityProvider) traceReceived(r *http.Request, binding string, message []byte) {
	ctx := requestContext(r)

	observer := idp.Config.GetMessageObserver(ctx)
	if observer == nil || len(message) == 0 {
		return
	}

	trace := MessageTrace{Direction: MessageReceived, Binding: binding, XML: bytes.Clone(message)}
	trace.Name, trace.ID, trace.InResponseTo, trace.ServiceProvider = messageHeader(message)

	observer.ObserveMessage(ctx, trace)
}

// traceSent shows the MessageObserver, if there is one, the message el that is sent to the service provider on the
// binding during r, and the assertion that assertion returns if it is not nil. Nothing is serialized unless there is
// an observer, and el is not changed.
func (idp *IdentityProvider) traceSent(r *http.Request, binding, serviceProvider string, el *etree.Element, assertion func() []byte) {
	ctx := requestContext(r)

	observer := idp.Config.GetMessageObserver(ctx)
	if observer == nil || el == nil {
		return
	}

	message, err := etreeutils.NewDocumentWithRoot(el.Copy()).WriteToBytes()
	if err != nil {
		return
	}

	trace := MessageTrace{Direction: MessageSent, Binding: binding, ServiceProvider: serviceProvider, XML: message}
	trace.Name, trace.ID, trace.InResponseTo, _ = messageHeader(message)

	if assertion != nil {
		trace.Assertion = assertion()
	}

	observer.ObserveMessage(ctx, trace)
}

// traceResponse shows the MessageObserver, if there is one, the Response in ResponseEl that PublishResponse is about
// to send, with the assertion in plaintext if it carries one. The binding is SOAP for the Enhanced Client or Proxy
// profile, and otherwise that of ACSEndpoint.
func (req *IdpAuthnRequest) traceResponse() {
	binding := req.binding
	if binding != SOAPBinding && req.ACSEndpoint != nil {
		binding = req.ACSEndpoint.Binding
	}

	req.IDP.traceSent(req.HTTPRequest, binding, traceEntityID(req.ServiceProviderMetadata), req.ResponseEl, req.plaintextAssertion)
}

// traceEntityID returns the entity ID of the metadata, or an empty string if it is nil, as it is for a requester that
// is not known.
func traceEntityID(metadata *EntityDescriptor) string {
	if metadata == nil {
		return ""
	}

	return metadata.EntityID
}

// writeTracedSOAPResponse is writeSOAPResponse for an answer to the service provider, which the MessageObserver is
// shown, with the assertion that assertion returns if it is not nil.
func (idp *IdentityProvider) writeTracedSOAPResponse(w http.ResponseWriter, r *http.Request, serviceProvider string, el *etree.Element, assertion func() []byte) error {
	idp.traceSent(r, SOAPBinding, serviceProvider, el, assertion)

	return writeSOAPResponse(w, nil, el)
}

// plaintextAssertion returns the assertion of the request without its signature, serialized, or nil if ResponseEl
// carries no assertion, as one that reports an error does not.
func (req *IdpAuthnRequest) plaintextAssertion() []byte {
	if req.Assertion == nil || req.ResponseEl == nil {
		return nil
	}

	carries := false

	for _, child := range req.ResponseEl.ChildElements() {
		if child.NamespaceURI() == "urn:oasis:names:tc:SAML:2.0:assertion" && (child.Tag == "Assertion" || child.Tag == "EncryptedAssertion") {
			carries = true
		}
	}

	if !carries {
		return nil
	}

	return plaintextAssertion(req.Assertion)
}

// plaintextAssertion returns assertion without its signature, serialized, or nil if it can't be.
func plaintextAssertion(assertion *Assertion) []byte {
	plaintext := *assertion
	plaintext.Signature = nil

	el, err := plaintext.Element()
	if err != nil {
		return nil
	}

	buf, err := etreeutils.NewDocumentWithRoot(el).WriteToBytes()
	if err != nil {
		return nil
	}

	return buf
}

// messageHeader returns the local name of the root element of the message, its ID and InResponseTo attributes, and
// the value of its Issuer, which a protocol message has as its first child (SAMLCore §3.2.1 and §3.2.2). It reads no
// further than that, and returns what it has read when the message is not XML.
func messageHeader(message []byte) (name, id, inResponseTo, issuer string) {
	//nolint:gosec // G709: only what is logged is read, no further than the Issuer, of a message the binding size limited.
	decoder := xml.NewDecoder(bytes.NewReader(message))

	for depth := 0; ; {
		token, err := decoder.Token()
		if err != nil {
			return name, id, inResponseTo, issuer
		}

		start, ok := token.(xml.StartElement)
		if !ok {
			if _, end := token.(xml.EndElement); end {
				return name, id, inResponseTo, issuer
			}

			continue
		}

		depth++

		if depth == 1 {
			name = start.Name.Local

			for _, attr := range start.Attr {
				switch {
				case attr.Name.Space != "":
				case attr.Name.Local == "ID":
					id = attr.Value
				case attr.Name.Local == "InResponseTo":
					inResponseTo = attr.Value
				}
			}

			continue
		}

		if start.Name.Space == "urn:oasis:names:tc:SAML:2.0:assertion" && start.Name.Local == "Issuer" {
			var value struct {
				Text string `xml:",chardata"`
			}

			if decoder.DecodeElement(&value, &start) == nil {
				issuer = trimXMLSpace(value.Text)
			}
		}

		return name, id, inResponseTo, issuer
	}
}
