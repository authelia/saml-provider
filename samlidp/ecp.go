// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"fmt"
	"net/http"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlutil"
)

// ServeECP handles a SAML AuthnRequest of the Enhanced Client or Proxy profile, at ECPURL. The client, which is
// not a browser, received the request from a service provider and relays it here in a SOAP envelope; it is answered
// on the same connection with a signed Response in a SOAP envelope, which the client delivers to the
// AssertionConsumerService of the service provider on the PAOS binding (SAMLProf §4.2, ECP v2.0 §2.3.4 to §2.3.6).
// The identity provider itself only uses the SOAP binding.
//
// The principal is authenticated by the SessionProvider, which must implement ECPSessionProvider, typically with
// HTTP Basic credentials. A request with IsPassive set gets a NoPassive status, as that always takes credentials.
// The assertion is the one that ServeSSO would make, with bearer confirmation at the PAOS endpoint (SAMLProf
// §4.1.4.2), and the service provider is recorded as a participant of the session in the same way. It is saved in
// the AssertionStore, if there is one. As for ServeSSO, the request is used up once the principal is authenticated:
// its ID is recorded in the ReplayStore, and the same request sent again, with whatever credentials, gets Requester
// with RequestDenied (SAMLSec §6.1.2). A request that the client sends again after a 401 is not a replay.
//
// The envelope of every Response has an ecp:Response header block which names the endpoint the Response is for,
// which the client compares with the one the service provider gave it (SAMLProf §4.2.4.4). That endpoint is always
// an AssertionConsumerService with the PAOS binding in the metadata of the service provider: the one that the
// request names by URL or index, or the default one. A request is signed if WantAuthnRequestsSigned or the
// metadata of the service provider requires it, as for ServeSSO, and when its signature was verified the envelope
// also has an ecp:RequestAuthenticated header block (ECP v2.0 §2.3.6.1). A signed request needs no Destination.
//
// A request that is not a POST gets StatusMethodNotAllowed. One that is not a SOAP 1.1 envelope holding an
// AuthnRequest, or that fails before the endpoint is established, such as one from an unknown service provider, with
// a missing or invalid signature, or naming an endpoint that the metadata doesn't list, gets a Client fault, as a
// Response can't be addressed (ECP v2.0 §2.3.6). A header block that must be understood gets a MustUnderstand
// fault; the client must have removed those of the service provider (SAMLProf §4.2.3.4). Any later failure is a
// Response with an error status, as for ServeSSO. A request with channel bindings, which are not verified, gets
// Requester with RequestUnsupported (ECP v2.0 §2.3.6.2), and holder-of-key confirmation is not supported. A Response
// that can't be signed gets a Server fault, and so does a request for which the service provider could not be
// looked up. Each request that is answered is reported to the Observer as one EventECP.
func (idp *Provider) ServeECP(w http.ResponseWriter, r *http.Request) {
	idp.serve(w, r, saml.EventECP, idp.serveECP)
}

func (idp *Provider) serveECP(w http.ResponseWriter, r *http.Request) {
	soap, ok := idp.receiveSOAPRequest(w, r, saml.EventECP, ecpUnderstoodHeaders...)
	if !ok {
		return
	}

	req := &AuthnRequest{
		IDP:           idp,
		HTTPRequest:   r,
		RequestBuffer: soap.Body,
		Now:           idp.now(samlcore.RequestContext(r)),
		binding:       saml.SOAPBinding,
	}

	if err := req.validateECP(soap); err != nil {
		req.fail(w, saml.EventECP, err)

		return
	}

	provider, ok := idp.Config.GetSessionProvider(samlcore.RequestContext(r)).(ECPSessionProvider)
	if !ok {
		req.fail(w, saml.EventECP, saml.ErrNotImplemented.WithDebug("cannot serve ECP request: the session provider does not implement ECPSessionProvider"))

		return
	}

	// The principal is authenticated with credentials, which a passive request rules out. This comes before
	// ForceAuthn, as for the browser (SAMLCore §3.4.1).
	if req.Request.IsPassive != nil && *req.Request.IsPassive {
		req.fail(w, saml.EventECP, saml.ErrNoPassive)

		return
	}

	session, err := provider.GetECPSession(samlcore.RequestContext(r), w, r, req)
	if err != nil {
		req.fail(w, saml.EventECP, sessionFailure(err))

		return
	}

	if session == nil {
		return
	}

	req.respond(w, session, saml.EventECP)
}

// validateECP is Validate for the message of a SOAP request, with the checks that only apply to the Enhanced Client
// or Proxy profile. As for Validate, an error of a request that is not Respondable means that it must not be
// answered with a Response.
//
// ASVS v5.0.0-16.5.3: an error must not fail open. Channel bindings can't be verified here, so a request that has any
// is refused rather than answered as if they matched.
func (req *AuthnRequest) validateECP(soap *samlcore.SoapRequest) error {
	// ASVS v5.0.0-9.2.2: a message must be of the right type for its purpose. Only an AuthnRequest of the SAML protocol
	// namespace is accepted.
	if soap.Message.Tag != "AuthnRequest" || soap.Message.NamespaceURI() != xmlutil.SAMLProtocolNS {
		return saml.ErrMalformedRequest.WithDebug("the message is not an AuthnRequest")
	}

	if err := req.Validate(); err != nil {
		return err
	}

	// ECP v2.0 §2.3.6.2: the channel bindings of the client and the service provider must be compared, and the
	// assertion must state the result. That isn't done here, so the request is refused whichever of them sent
	// some. Those of the service provider are in the Extensions of the request.
	if hasChannelBindings(soap.Headers) {
		return saml.ErrRequestUnsupported.WithDebug("the client sent channel bindings, which are not supported")
	}

	if req.Request.Extensions.Find(channelBindingNS, "ChannelBindings") != nil {
		return saml.ErrRequestUnsupported.WithDebug("the request has channel bindings, which are not supported")
	}

	return nil
}

// hasChannelBindings reports whether any of the elements is a cb:ChannelBindings.
func hasChannelBindings(elements []*etree.Element) bool {
	for _, el := range elements {
		if el.Tag == "ChannelBindings" && el.NamespaceURI() == channelBindingNS {
			return true
		}
	}

	return false
}

// ecpHeaders returns the header blocks of the envelope of a Response (ECP v2.0 §2.3.6). They are addressed to the
// client, which is the next actor, and use the soapenv prefix that NewSOAPEnvelope declares.
func (req *AuthnRequest) ecpHeaders() []*etree.Element {
	// SAMLProf §4.2.4.4: the client refuses to deliver the Response unless this is the endpoint that the service
	// provider gave it.
	response := etree.NewElement("ecp:Response")
	response.CreateAttr("xmlns:ecp", ecpNS)
	response.CreateAttr("soapenv:mustUnderstand", "1")
	response.CreateAttr("soapenv:actor", samlcore.SoapActorNext)
	response.CreateAttr("AssertionConsumerServiceURL", req.acsEndpoint.Location)

	headers := []*etree.Element{response}

	// ECP v2.0 §2.3.6.1.
	if req.requestAuthenticated {
		authenticated := etree.NewElement("ecp:RequestAuthenticated")
		authenticated.CreateAttr("xmlns:ecp", ecpNS)
		authenticated.CreateAttr("soapenv:actor", samlcore.SoapActorNext)

		headers = append(headers, authenticated)
	}

	return headers
}

// writeECPResponse is WriteResponse for a request of the Enhanced Client or Proxy profile: it writes ResponseEl,
// which MakeResponse makes if it is not set, in a SOAP envelope with the header blocks of the profile. The endpoint
// in them is checked like the one of PostBinding.
func (req *AuthnRequest) writeECPResponse(w http.ResponseWriter) error {
	if req.acsEndpoint == nil {
		return fmt.Errorf("%w: no validated assertion consumer service", saml.ErrResponseNotBuilt)
	}

	// ASVS v5.0.0-1.2.2, v5.0.0-12.2.1: only a safe URL scheme and an encrypted connection may be used. The endpoint is
	// checked again before the client is told to deliver the assertion there.
	if err := req.IDP.CheckServiceProviderEndpoint(samlcore.RequestContext(req.HTTPRequest), req.acsEndpoint.Location); err != nil {
		req.responseEl, req.responseParticipant = nil, nil

		return fmt.Errorf("%w: %w", saml.ErrResponseNotBuilt, err)
	}

	if req.acsEndpoint.Binding != saml.PAOSBinding {
		return fmt.Errorf("%w: unsupported binding %s", saml.ErrResponseNotBuilt, req.acsEndpoint.Binding)
	}

	if req.responseEl == nil {
		if err := req.MakeResponse(); err != nil {
			return fmt.Errorf("%w: %w", saml.ErrResponseNotBuilt, err)
		}
	}

	buf, err := xmlutil.NewSOAPMessage(req.ecpHeaders(), req.responseEl).WriteToBytes()
	if err != nil {
		return fmt.Errorf("%w: %w", saml.ErrResponseNotBuilt, err)
	}

	published := false

	err = req.PublishResponse(func() error {
		published = true

		return samlcore.WriteSOAPBytes(w, http.StatusOK, buf)
	})

	// The participant couldn't be recorded, so nothing was written.
	if err != nil && !published {
		return fmt.Errorf("%w: %w", saml.ErrResponseNotBuilt, err)
	}

	return err
}
