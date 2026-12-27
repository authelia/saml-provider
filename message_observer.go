// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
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
//
// ASVS v5.0.0-16.2.5: sensitive data may only be logged as its protection level allows. No message is shown to anything
// unless the application sets a MessageObserver, and what that keeps is up to it.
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

	// samlsp.Provider is the entity ID of the service provider. For a received message it is the Issuer of the message
	// as it was read, before anything was verified, so it is untrusted text, and empty if the message has none. For a
	// sent message it is the service provider that it was sent to.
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
