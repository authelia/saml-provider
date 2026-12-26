// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/xhtml"
	"authelia.com/provider/saml/internal/xmlrv"
)

// receivedLogoutRequest is a LogoutRequest that the service provider received.
type receivedLogoutRequest struct {
	// sp is the service provider with the metadata of the identity provider that the whole exchange uses.
	sp *ServiceProvider

	// binding is HTTPRedirectBinding, HTTPPostBinding, HTTPPostSimpleSignBinding or SOAPBinding.
	binding    string
	relayState string

	// detached is the signature in the query of the HTTP-Redirect binding or the form of the HTTP-POST-SimpleSign binding,
	// if there is one.
	detached detachedSignature

	message []byte
	request LogoutRequest

	// verified is the content of the message that its signature covers, or nil until it is verified that the identity
	// provider signed it.
	verified *etree.Element
}

// HandleLogoutRequest handles a LogoutRequest that the identity provider sent to SloURL, on the HTTP-Redirect,
// HTTP-POST, HTTP-POST-SimpleSign or SOAP binding, and answers it with a signed LogoutResponse (SAMLProf §4.4.3.3, §4.4.3.4).
//
// The request must be signed by the identity provider (SAMLCore §3.7.3.1, SAMLProf §4.4.3.3), also over SOAP, where
// nothing else authenticates it. It must be for SloURL, current, and not a replay, and must identify the principal with
// a NameID, or an EncryptedID that the service provider can decrypt. Then endSessions is called with it, with the
// EncryptedID decrypted into NameID. It must end every session of that principal which has one of the SessionIndexes,
// or every one if there are none, in whichever browser they are, and return an error if it could not. It may set headers
// on w, such as to remove a cookie, but must not write to it.
//
// The answer is Success if endSessions returned nil, and otherwise Responder, as sessions may remain. A request from
// the identity provider that is refused is answered with the status of the error. On SOAP one which isn't known to be
// from it is too, with nothing but the status codes, and what isn't a SOAP message gets a SOAP fault.
//
// It returns whether it wrote a response to w, and the error that the request was refused with or that endSessions
// returned. If it wrote none, the caller must: that is for a request on the front channel that can't be trusted, so
// there is nowhere to send a LogoutResponse, or if one couldn't be made.
func (sp *ServiceProvider) HandleLogoutRequest(w http.ResponseWriter, r *http.Request, endSessions func(*LogoutRequest) error) (answered bool, err error) {
	ctx := r.Context()

	current, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return false, err
	}

	var received *receivedLogoutRequest

	if isSOAPRequest(r) {
		soap, fault := readSOAPRequest(r)
		if fault != nil {
			writeSOAPFault(w, fault)

			return true, ErrMalformedRequest.WithDebug("failed to read SOAP request: " + fault.String)
		}

		received = &receivedLogoutRequest{sp: current, binding: SOAPBinding, message: soap.Body}
	} else if received, err = current.readLogoutRequest(r); err != nil {
		return false, ErrMalformedRequest.WithDebugf("failed to parse logout request: %s", err).WithWrap(err)
	}

	if err = received.validate(requestContext(r)); err == nil {
		if err = endSessions(&received.request); err != nil {
			err = ErrServerError.WithDebugf("cannot end the sessions: %s", err).WithWrap(err)
		}
	}

	if received.verified == nil && received.binding != SOAPBinding {
		return false, err
	}

	status := Status{StatusCode: StatusCode{Value: StatusSuccess}}
	if err != nil {
		status, _ = ToStatusError(err).status(received.verified != nil, false)
	}

	if writeErr := received.writeResponse(w, r, status); writeErr != nil {
		if received.binding == SOAPBinding {
			writeSOAPFault(w, &soapFault{Code: "Server", String: soapFaultStringProcessing})
		}

		return received.binding == SOAPBinding, ErrServerError.WithDebugf("failed to write logout response: %s", writeErr).WithWrap(errors.Join(writeErr, err))
	}

	return true, err
}

// readLogoutRequest reads the LogoutRequest of r, which is on the HTTP-Redirect, HTTP-POST or HTTP-POST-SimpleSign
// binding.
func (sp *ServiceProvider) readLogoutRequest(r *http.Request) (*receivedLogoutRequest, error) {
	switch r.Method {
	case http.MethodGet:
		message, relayState, redirectQuery, err := readRedirectRequest(r.URL.RawQuery)
		if err != nil {
			return nil, err
		}

		return &receivedLogoutRequest{sp: sp, binding: HTTPRedirectBinding, relayState: relayState, detached: detachedSignature{redirectQuery: redirectQuery}, message: message}, nil
	case http.MethodPost:
		posted, err := readPostedMessage(r, "SAMLRequest")
		if err != nil {
			return nil, err
		}

		detached := detachedSignature{simple: posted.signature, message: posted.buf, relayState: posted.relayState}

		return &receivedLogoutRequest{sp: sp, binding: posted.binding(), relayState: posted.relayState, detached: detached, message: posted.buf}, nil
	default:
		return nil, errors.New("method not allowed")
	}
}

// validate checks the request, and assigns request and verified. The error is a StatusError.
func (req *receivedLogoutRequest) validate(ctx context.Context) error {
	if err := checkAuthnRequestSize(req.message); err != nil {
		return ErrMalformedRequest.WithDebugError(err)
	}

	if err := xmlrv.Validate(req.message); err != nil {
		return ErrMalformedRequest.WithDebugError(err)
	}

	root, err := rootElement(req.message)
	if err != nil {
		return ErrMalformedRequest.WithDebugError(err)
	}

	if root.Tag != "LogoutRequest" || root.NamespaceURI() != samlProtocolNS {
		req.request.ID = root.SelectAttrValue("ID", "")

		return ErrRequestUnsupported.WithDebug("the message is not a LogoutRequest")
	}

	verified, err := req.verify(ctx, root)
	if err != nil {
		return err
	}

	// Nothing that the signature doesn't cover is used from here on.
	req.request = LogoutRequest{}
	if err = unmarshalElement(verified, &req.request); err != nil {
		return ErrMalformedRequest.WithDebugError(err)
	}

	if err = req.checkSender(); err != nil {
		return ErrMalformedRequest.WithDebugError(err)
	}

	req.verified = verified

	if err = req.checkContent(ctx); err != nil {
		return err
	}

	if err = req.identifyPrincipal(ctx); err != nil {
		return err
	}

	return req.checkReplay(ctx)
}

// verify returns the content of the message at root that is signed by the identity provider. On the HTTP-Redirect binding
// the signature is in the query (SAMLBind §3.4.4.1), or else in the message as some identity providers send it. On the
// HTTP-POST-SimpleSign binding it is in the form (SimpleSign §2.5). If there is one in the message as well, both must be
// valid.
func (req *receivedLogoutRequest) verify(ctx context.Context, root *etree.Element) (*etree.Element, error) {
	// The ID is only used as the InResponseTo of an answer to a request that isn't verified.
	req.request.ID = root.SelectAttrValue("ID", "")

	signatureEl, err := findChild(root, "http://www.w3.org/2000/09/xmldsig#", "Signature")
	if err != nil {
		return nil, ErrInvalidSignature.WithDebugError(err)
	}

	if signatureEl == nil && !req.detached.present() {
		return nil, ErrSignatureRequired.WithDebug("the logout request is not signed")
	}

	if req.detached.present() {
		if err = req.sp.verifyDetachedSignature(ctx, req.detached, "SAMLRequest"); err != nil {
			return nil, ToStatusError(err)
		}
	}

	if signatureEl == nil {
		return root, nil
	}

	verified, err := req.sp.verifySignature(ctx, root)
	if err != nil {
		return nil, ErrInvalidSignature.WithDebugError(err)
	}

	return verified, nil
}

// checkSender returns an error unless the Issuer of the request is the identity provider (SAMLProf §4.4.4.1).
func (req *receivedLogoutRequest) checkSender() error {
	if !isValidAuthnRequestID(req.request.ID) {
		return errors.New("invalid request ID")
	}

	if req.request.Issuer == nil || req.request.Issuer.Value != req.sp.metadata.EntityID {
		return fmt.Errorf("the issuer of the logout request is not the identity provider %q", req.sp.metadata.EntityID)
	}

	return checkIssuerFormat("request", req.request.Issuer)
}

// checkContent checks the version and the age of the request, and that it is for SloURL. A Destination is required on the
// front channel (SAMLBind §3.4.5.2, §3.5.5.2, SimpleSign §2.4), and over SOAP it must be right if it is there (SAMLCore §3.2.1).
func (req *receivedLogoutRequest) checkContent(ctx context.Context) error {
	if err := versionError(req.request.Version); err != nil {
		return err
	}

	now := req.sp.now(ctx)

	if err := req.sp.clockSkew(ctx).checkIssueInstant("request", req.request.IssueInstant.Time, now, req.sp.maxIssueDelay(ctx)); err != nil {
		return ErrRequestNotCurrent.WithDebugError(err)
	}

	if notOnOrAfter := req.request.NotOnOrAfter; notOnOrAfter != nil && req.sp.clockSkew(ctx).pastValidity(notOnOrAfter.Time, now) {
		return ErrRequestNotCurrent.WithDebugf("request expired at %s", *notOnOrAfter)
	}

	if req.request.Destination == "" && req.binding == SOAPBinding {
		return nil
	}

	// An empty Destination would match a SloURL that isn't set.
	if destination := urlString(req.sp.Config.GetSloURL(ctx)); req.request.Destination == "" || req.request.Destination != destination {
		return ErrDestinationMismatch.WithDebugf("expected destination to be %q, not %q", destination, untrustedValue(req.request.Destination))
	}

	return nil
}

// identifyPrincipal checks that the request has one identifier of the principal, which isn't a BaseID, and decrypts an
// EncryptedID into NameID. One that can't be decrypted is an error, as the sessions that are to be ended aren't known.
func (req *receivedLogoutRequest) identifyPrincipal(ctx context.Context) error {
	if err := checkIdentifier(req.verified); err != nil {
		return ErrRequestDenied.WithDebugError(err)
	}

	encryptedID, err := findChild(req.verified, samlAssertionNamespace, "EncryptedID")
	if err != nil {
		return ErrRequestDenied.WithDebugError(err)
	}

	if encryptedID != nil {
		if req.request.NameID, err = req.sp.DecryptNameID(ctx, encryptedID); err != nil {
			return ErrUnknownPrincipal.WithDebugf("cannot decrypt the EncryptedID of the logout request: %s", err).WithWrap(err)
		}
	}

	if req.request.NameID == nil || req.request.NameID.Value == "" {
		return ErrRequestDenied.WithDebug("request has no NameID")
	}

	return nil
}

// checkReplay records the ID of the request in the ReplayStore of the service provider, as
// IdpLogoutRequest.checkReplay does in that of the identity provider.
func (req *receivedLogoutRequest) checkReplay(ctx context.Context) error {
	expires := req.request.IssueInstant.Add(req.sp.maxIssueDelay(ctx))
	if notOnOrAfter := req.request.NotOnOrAfter; notOnOrAfter != nil && notOnOrAfter.Before(expires) {
		expires = notOnOrAfter.Time
	}

	return consumeMessage(ctx, req.sp.replayStore(ctx), req.sp.Config.GetClock(ctx), req.sp.clockSkew(ctx), replayKindLogoutRequest,
		firstSet(req.sp.Config.GetEntityID(ctx), urlString(req.sp.Config.GetMetadataURL(ctx))), req.request.Issuer.Value, req.request.ID, expires)
}

// writeResponse answers the request with status. The LogoutResponse must be signed (SAMLProf §4.4.3.4).
func (req *receivedLogoutRequest) writeResponse(w http.ResponseWriter, r *http.Request, status Status) error {
	ctx := r.Context()

	var requestID string
	if isValidAuthnRequestID(req.request.ID) {
		requestID = req.request.ID
	}

	if req.binding == SOAPBinding {
		signingContext, err := req.sp.messageSigningContext(ctx, "")
		if err != nil {
			return err
		}

		el, err := signMessageEnveloped(signingContext, req.sp.newLogoutResponse(ctx, "", requestID, status))
		if err != nil {
			return err
		}

		return writeSOAPResponse(w, nil, el)
	}

	bindings := []string{req.binding, HTTPRedirectBinding, HTTPPostBinding, HTTPPostSimpleSignBinding}

	binding, location := req.sp.logoutResponseEndpoint(ctx, bindings...)
	if location == "" {
		for _, binding = range bindings {
			if err := req.sp.noIDPEndpoint(ctx, "SingleLogoutService", binding); errors.Is(err, ErrInsecureEndpoint) {
				return err
			}
		}

		return errors.New("the metadata of the identity provider has no SingleLogoutService that a LogoutResponse can be sent to")
	}

	signingContext, err := req.sp.messageSigningContext(ctx, location)
	if err != nil {
		return err
	}

	response := req.sp.newLogoutResponse(ctx, location, requestID, status)

	if binding == HTTPRedirectBinding {
		u, err := redirectURLWithContext(location, "SAMLResponse", response.Element(), req.relayState, signingContext)
		if err != nil {
			return err
		}

		setNoCacheHeaders(w)
		http.Redirect(w, r, u.String(), http.StatusFound) //nolint:gosec // G710: the location is from the identity provider metadata, not the request.

		return nil
	}

	if _, err = signMessageEnveloped(signingContext, response); err != nil {
		return err
	}

	form := response.PostWithNonce(req.relayState, req.sp.scriptNonce(r))

	if binding == HTTPPostSimpleSignBinding {
		if form, err = response.PostSimpleSign(ctx, req.relayState, req.sp.scriptNonce(r), req.sp); err != nil {
			return err
		}
	}

	setNoCacheHeaders(w)
	w.Header().Set("Content-Security-Policy", logoutResponseFormPolicy)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	_, err = w.Write(xhtml.Page(form)) //nolint:gosec // G705: the form is from a template that escapes its values.

	return err
}

// logoutResponseEndpoint returns the first of bindings that the identity provider has a SingleLogoutService for, and the
// location there that receives responses, which is the ResponseLocation if there is one (SAMLMeta §2.2.2). They are
// empty if there is none that AllowInsecureIdentityProviderEndpoints allows.
func (sp *ServiceProvider) logoutResponseEndpoint(ctx context.Context, bindings ...string) (binding, location string) {
	metadata, err := sp.CurrentIDPMetadata(ctx)
	if err != nil {
		return "", ""
	}

	for _, binding = range bindings {
		for _, descriptor := range metadata.IDPSSODescriptors {
			for _, endpoint := range descriptor.SingleLogoutServices {
				location = endpointResponseLocation(endpoint)
				if endpoint.Binding == binding && sp.checkIDPEndpoint(ctx, location) == nil {
					return binding, location
				}
			}
		}
	}

	return "", ""
}

// newLogoutResponse returns an unsigned LogoutResponse with status.
func (sp *ServiceProvider) newLogoutResponse(ctx context.Context, location, logoutRequestID string, status Status) *LogoutResponse {
	return &LogoutResponse{
		ID:           fmt.Sprintf("id-%x", randomBytes(20)),
		InResponseTo: logoutRequestID,
		Version:      "2.0",
		IssueInstant: RelaxedTime{Time: sp.now(ctx)},
		Destination:  location,
		Issuer: &Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  firstSet(sp.Config.GetEntityID(ctx), urlString(sp.Config.GetMetadataURL(ctx))),
		},
		Status: status,
	}
}

// signsLogoutMessages returns whether the service provider signs a LogoutRequest or a LogoutResponse, which it does
// whenever it can: SAMLProf §4.4.3.1 and §4.4.3.4 require it on the HTTP-Redirect and HTTP-POST bindings.
func (sp *ServiceProvider) signsLogoutMessages(ctx context.Context) bool {
	return sp.Config.GetSignatureMethod(ctx) != "" || !isNilPrivateKey(sp.Config.GetKey(ctx))
}

// logoutRedirectURL is redirectURL for a logout message, which is signed as signsLogoutMessages describes.
func logoutRedirectURL(ctx context.Context, destination, parameter string, message *etree.Element, relayState string, sp *ServiceProvider) (*url.URL, error) {
	signingContext, err := sp.logoutSigningContext(ctx, destination)
	if err != nil {
		return nil, err
	}

	return redirectURLWithContext(destination, parameter, message, relayState, signingContext)
}

// logoutSigningContext returns the context that signs logout messages outside of their XML, or nil if the service provider
// doesn't sign them, as signsLogoutMessages describes. The message is sent to destination.
func (sp *ServiceProvider) logoutSigningContext(ctx context.Context, destination string) (*dsig.SigningContext, error) {
	if sp == nil || !sp.signsLogoutMessages(ctx) {
		return nil, nil
	}

	return sp.messageSigningContext(ctx, destination)
}
