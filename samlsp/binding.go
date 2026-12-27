// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"fmt"
	"net/url"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
)

// BrowserMessage is a message that a Provider sends to the identity provider through the browser of the user: an
// *AuthnRequest, a *LogoutRequest or a *LogoutResponse. It is made by one of the Make functions of the Provider, and is
// given to RedirectURL, PostForm or PostSimpleSignForm for the binding of the endpoint that it was made for.
type BrowserMessage interface {
	Element() *etree.Element
}

// browserMessage is what the bindings need of a BrowserMessage.
type browserMessage struct {
	// parameter is the field that carries the message, SAMLRequest or SAMLResponse.
	parameter string

	destination string

	// request is whether the RelayState is one that the service provider chose, and so one that it checks. That of a
	// response is the one of the request, which SAMLBind §3.4.3 requires to be returned as it was received.
	request bool

	// signs is whether the service provider signs the message outside of its XML.
	signs bool

	// element returns the message, and unsigned returns it without its signature.
	element, unsigned func() *etree.Element
}

// MakeAuthenticationRequestForBinding is MakeAuthenticationRequest for the single sign-on service that the identity
// provider has for binding. It returns an error if there is none, which wraps ErrInsecureEndpoint if there is one that
// AllowInsecureIdentityProviderEndpoints doesn't allow.
func (sp *Provider) MakeAuthenticationRequestForBinding(ctx context.Context, binding, resultBinding string) (*saml.AuthnRequest, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	location := sp.GetSSOBindingLocation(ctx, binding)
	if location == "" {
		return nil, sp.noIDPEndpoint(ctx, "SingleSignOnService", binding)
	}

	return sp.MakeAuthenticationRequest(ctx, location, binding, resultBinding)
}

// MakeLogoutRequestForBinding is MakeLogoutRequest for the single logout service that the identity provider has for
// binding. It returns an error if there is none, which wraps ErrInsecureEndpoint if there is one that
// AllowInsecureIdentityProviderEndpoints doesn't allow.
func (sp *Provider) MakeLogoutRequestForBinding(ctx context.Context, binding, nameID string) (*saml.LogoutRequest, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	location := sp.GetSLOBindingLocation(ctx, binding)
	if location == "" {
		return nil, sp.noIDPEndpoint(ctx, "SingleLogoutService", binding)
	}

	return sp.MakeLogoutRequest(ctx, location, nameID)
}

// MakeLogoutResponseForBinding is MakeLogoutResponse for the single logout service that the identity provider has for
// binding, at its ResponseLocation if it has one (SAMLMeta §2.2.2). It returns an error if there is none, which wraps
// ErrInsecureEndpoint if there is one that AllowInsecureIdentityProviderEndpoints doesn't allow.
func (sp *Provider) MakeLogoutResponseForBinding(ctx context.Context, binding, logoutRequestID string) (*saml.LogoutResponse, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	_, location := sp.logoutResponseEndpoint(ctx, binding)
	if location == "" {
		return nil, sp.noIDPEndpoint(ctx, "SingleLogoutService", binding)
	}

	return sp.MakeLogoutResponse(ctx, location, logoutRequestID)
}

// RedirectURL returns the URL that delivers message with the HTTP-Redirect binding, which the user is redirected to.
// The message is signed in the query if the service provider signs messages of its kind, and a signature in the
// message is left out, as SAMLBind §3.4.4.1 requires.
//
// It returns an error that matches ErrRelayStateTooLong for the relayState of a request that CheckRelayState refuses.
// The relayState of a response is that of the request it answers, and is sent as it is.
//
// ASVS v5.0.0-4.1.5: the message is signed on top of TLS, together with the RelayState.
//
// DEFAULT MISS ASVS v5.0.0-14.2.1: a URL must not have sensitive data in it, but the query has the NameID of a
// LogoutRequest, unless EncryptNameID is set.
func (sp *Provider) RedirectURL(ctx context.Context, message BrowserMessage, relayState string) (*url.URL, error) {
	m, err := sp.browserMessage(ctx, message, relayState)
	if err != nil {
		return nil, err
	}

	signingContext, err := sp.browserSigningContext(ctx, m)
	if err != nil {
		return nil, err
	}

	return samlcore.RedirectURLWithContext(m.destination, m.parameter, m.unsigned(), relayState, signingContext)
}

// PostForm returns the HTML form that delivers message with the HTTP-POST binding, and the script that submits it,
// which has nonce if that is not empty, for a page with a Content-Security-Policy that allows scripts by nonce. It is
// for the body of a page, which SAMLBind §3.5.4 requires to be XHTML. The message is sent as it is, with the signature
// that the function which made it gave it.
//
// It returns an error that matches ErrRelayStateTooLong for the relayState of a request that CheckRelayState refuses.
func (sp *Provider) PostForm(ctx context.Context, message BrowserMessage, relayState, nonce string) ([]byte, error) {
	m, err := sp.browserMessage(ctx, message, relayState)
	if err != nil {
		return nil, err
	}

	return samlcore.PostMessageForm(m.parameter, m.destination, m.element(), relayState, nonce), nil
}

// PostSimpleSignForm returns the HTML form that delivers message with the HTTP-POST-SimpleSign binding, as PostForm
// does for the HTTP-POST binding. The message is signed in the form together with relayState (SimpleSign §2.5) if the
// service provider signs messages of its kind, as that is optional (SimpleSign §2.4). A signature in the message is
// kept, so that a receiver which takes the form for one of the HTTP-POST binding can verify that.
//
// It returns an error that matches ErrRelayStateTooLong for the relayState of a request that CheckRelayState refuses.
func (sp *Provider) PostSimpleSignForm(ctx context.Context, message BrowserMessage, relayState, nonce string) ([]byte, error) {
	m, err := sp.browserMessage(ctx, message, relayState)
	if err != nil {
		return nil, err
	}

	signingContext, err := sp.browserSigningContext(ctx, m)
	if err != nil {
		return nil, err
	}

	return simpleSignForm(signingContext, m.parameter, m.destination, m.element(), relayState, nonce)
}

// browserMessage returns what the bindings need of message, or an error if it is not one that the service provider
// sends through the browser, or it is a request and CheckRelayState refuses relayState.
//
// ASVS v5.0.0-4.2.5: a RelayState that is longer than a receiver has to accept isn't sent with a request, unless
// AllowLongRelayState is set.
func (sp *Provider) browserMessage(ctx context.Context, message BrowserMessage, relayState string) (m browserMessage, err error) {
	switch message := message.(type) {
	case *saml.AuthnRequest:
		if message == nil {
			return m, errNoBrowserMessage(message)
		}

		unsigned := *message
		unsigned.Signature = nil

		m = browserMessage{"SAMLRequest", message.Destination, true, sp.signsAuthnRequests(ctx), message.Element, unsigned.Element}
	case *saml.LogoutRequest:
		if message == nil {
			return m, errNoBrowserMessage(message)
		}

		unsigned := *message
		unsigned.Signature = nil

		m = browserMessage{"SAMLRequest", message.Destination, true, sp.signsLogoutMessages(ctx), message.Element, unsigned.Element}
	case *saml.LogoutResponse:
		if message == nil {
			return m, errNoBrowserMessage(message)
		}

		unsigned := *message
		unsigned.Signature = nil

		m = browserMessage{"SAMLResponse", message.Destination, false, sp.signsLogoutMessages(ctx), message.Element, unsigned.Element}
	default:
		return m, errNoBrowserMessage(message)
	}

	if m.request {
		if err = sp.CheckRelayState(ctx, relayState); err != nil {
			return m, err
		}
	}

	return m, nil
}

// browserSigningContext returns the context that signs m outside of its XML, or nil if the service provider doesn't
// sign it.
func (sp *Provider) browserSigningContext(ctx context.Context, m browserMessage) (*dsig.SigningContext, error) {
	if !m.signs {
		return nil, nil
	}

	return sp.messageSigningContext(ctx, m.destination)
}

func errNoBrowserMessage(message BrowserMessage) error {
	return fmt.Errorf("cannot send a %T through the browser: it is not an AuthnRequest, a LogoutRequest or a LogoutResponse that was made", message)
}
