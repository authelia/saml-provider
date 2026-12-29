// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xhtml"
	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/internal/xmlutil"
)

// receivedLogoutRequest is a LogoutRequest that the service provider received.
type receivedLogoutRequest struct {
	// sp is the service provider with the metadata of the identity provider that the whole exchange uses.
	sp *Provider

	// binding is HTTPRedirectBinding, HTTPPostBinding, HTTPPostSimpleSignBinding or SOAPBinding.
	binding    string
	relayState string

	// detached is the signature in the query of the HTTP-Redirect binding or the form of the HTTP-POST-SimpleSign
	// binding, if there is one.
	detached samlcore.DetachedSignature

	message []byte
	request saml.LogoutRequest

	// verified is the content of the message that its signature covers, or nil until it is verified that the identity
	// provider signed it.
	verified *etree.Element
}

// HandleLogoutRequest handles a LogoutRequest that the identity provider sent to SloURL, on the HTTP-Redirect,
// HTTP-POST, HTTP-POST-SimpleSign or SOAP binding, and answers it with a signed LogoutResponse (SAMLProf §4.4.3.3,
// §4.4.3.4).
//
// The request must be signed by the identity provider (SAMLCore §3.7.3.1, SAMLProf §4.4.3.3), also over SOAP, where
// nothing else authenticates it. It must be for SloURL, current, and not a replay, and must identify the principal with
// a NameID, or an EncryptedID that the service provider can decrypt. Then endSessions is called with it, with the
// EncryptedID decrypted into NameID. It must end every session of that principal which has one of the SessionIndexes,
// or every one if there are none, in whichever browser they are, and return an error if it could not. It may set
// headers on w, such as to remove a cookie, but must not write to it.
//
// The answer is Success if endSessions returned nil, and otherwise Responder, as sessions may remain. A request from
// the identity provider that is refused is answered with the status of the error. On SOAP one which isn't known to be
// from it is too, with nothing but the status codes, and what isn't a SOAP message gets a SOAP fault.
//
// It returns whether it wrote a response to w, and the error that the request was refused with or that endSessions
// returned. If it wrote none, the caller must: that is for a request on the front channel that can't be trusted, so
// there is nowhere to send a LogoutResponse, or if one couldn't be made.
func (sp *Provider) HandleLogoutRequest(w http.ResponseWriter, r *http.Request, endSessions func(*saml.LogoutRequest) error) (answered bool, err error) {
	ctx := r.Context()

	current, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return false, err
	}

	var received *receivedLogoutRequest

	if samlcore.IsSOAPRequest(r) {
		soap, fault := samlcore.ReadSOAPRequest(r)
		if fault != nil {
			samlcore.WriteSOAPFault(w, fault)

			return true, saml.ErrMalformedRequest.WithDebug("failed to read SOAP request: " + fault.String)
		}

		received = &receivedLogoutRequest{sp: current, binding: saml.SOAPBinding, message: soap.Body}
	} else if received, err = current.readLogoutRequest(r); err != nil {
		return false, saml.ErrMalformedRequest.WithDebugf("failed to parse logout request: %s", err).WithWrap(err)
	}

	if err = received.validate(samlcore.RequestContext(r)); err == nil {
		if err = endSessions(&received.request); err != nil {
			err = saml.ErrServerError.WithDebugf("cannot end the sessions: %s", err).WithWrap(err)
		}
	}

	if received.verified == nil && received.binding != saml.SOAPBinding {
		return false, err
	}

	status := saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}

	switch {
	case err == nil:
	case received.verified == nil:
		// ASVS v5.0.0-16.5.1: a sender that isn't authenticated is only told the status codes.
		status = samlcore.ErrorStatusCodes(saml.ToStatusError(err))
	default:
		status, _ = samlcore.ErrorStatus(saml.ToStatusError(err), false)
	}

	if writeErr := received.writeResponse(w, r, status); writeErr != nil {
		if received.binding == saml.SOAPBinding {
			samlcore.WriteSOAPFault(w, &samlcore.SoapFault{Code: "Server", String: samlcore.SoapFaultStringProcessing})
		}

		return received.binding == saml.SOAPBinding, saml.ErrServerError.WithDebugf("failed to write logout response: %s", writeErr).WithWrap(errors.Join(writeErr, err))
	}

	return true, err
}

// readLogoutRequest reads the LogoutRequest of r, which is on the HTTP-Redirect, HTTP-POST or HTTP-POST-SimpleSign
// binding.
//
// ASVS v5.0.0-4.1.4: only the methods of the bindings, GET and POST, are accepted.
func (sp *Provider) readLogoutRequest(r *http.Request) (*receivedLogoutRequest, error) {
	switch r.Method {
	case http.MethodGet:
		message, relayState, redirectQuery, err := samlcore.ReadRedirectRequest(r.URL.RawQuery)
		if err != nil {
			return nil, err
		}

		return &receivedLogoutRequest{sp: sp, binding: saml.HTTPRedirectBinding, relayState: relayState, detached: samlcore.DetachedSignature{RedirectQuery: redirectQuery}, message: message}, nil
	case http.MethodPost:
		posted, err := samlcore.ReadPostedMessage(r, "SAMLRequest")
		if err != nil {
			return nil, err
		}

		detached := samlcore.DetachedSignature{Simple: posted.Signature, Message: posted.Buf, RelayState: posted.RelayState}

		return &receivedLogoutRequest{sp: sp, binding: posted.Binding(), relayState: posted.RelayState, detached: detached, message: posted.Buf}, nil
	default:
		return nil, errors.New("method not allowed")
	}
}

// validate checks the request, and assigns request and verified. The error is a StatusError.
func (req *receivedLogoutRequest) validate(ctx context.Context) error {
	// ASVS v5.0.0-15.2.2: the size of the message is limited before it is parsed.
	if err := samlcore.CheckAuthnRequestSize(req.message); err != nil {
		return saml.ErrMalformedRequest.WithDebugError(err)
	}

	// ASVS v5.0.0-1.5.1, v5.0.0-1.5.3: a DTD is refused, as is a document that two parsers may read differently.
	if err := xmlrv.Validate(req.message); err != nil {
		return saml.ErrMalformedRequest.WithDebugError(err)
	}

	root, err := samlcore.RootElement(req.message)
	if err != nil {
		return saml.ErrMalformedRequest.WithDebugError(err)
	}

	if root.Tag != "LogoutRequest" || root.NamespaceURI() != xmlutil.SAMLProtocolNS {
		req.request.ID = root.SelectAttrValue("ID", "")

		return saml.ErrRequestUnsupported.WithDebug("the message is not a LogoutRequest")
	}

	verified, err := req.verify(ctx, root)
	if err != nil {
		return err
	}

	// Nothing that the signature doesn't cover is used from here on.
	req.request = saml.LogoutRequest{}
	if err = samlcore.UnmarshalElement(verified, &req.request); err != nil {
		return saml.ErrMalformedRequest.WithDebugError(err)
	}

	if err = req.checkSender(); err != nil {
		return saml.ErrMalformedRequest.WithDebugError(err)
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

// verify returns the content of the message at root that is signed by the identity provider. On the HTTP-Redirect
// binding the signature is in the query (SAMLBind §3.4.4.1), or else in the message as some identity providers send it.
// On the HTTP-POST-SimpleSign binding it is in the form (SimpleSign §2.5). If there is one in the message as well, both
// must be valid.
//
// ASVS v5.0.0-9.1.1: the signature is required, and is verified before any of the content is accepted.
//
// ASVS v5.0.0-3.5.1: it is also what tells a request of the identity provider from a forged one of another site.
func (req *receivedLogoutRequest) verify(ctx context.Context, root *etree.Element) (*etree.Element, error) {
	// The ID is only used as the InResponseTo of an answer to a request that isn't verified.
	req.request.ID = root.SelectAttrValue("ID", "")

	signatureEl, err := samlcore.FindChild(root, "http://www.w3.org/2000/09/xmldsig#", "Signature")
	if err != nil {
		return nil, saml.ErrInvalidSignature.WithDebugError(err)
	}

	if signatureEl == nil && !req.detached.Present() {
		return nil, saml.ErrSignatureRequired.WithDebug("the logout request is not signed")
	}

	if req.detached.Present() {
		if err = req.sp.verifyDetachedSignature(ctx, req.detached, "SAMLRequest"); err != nil {
			return nil, saml.ToStatusError(err)
		}
	}

	if signatureEl == nil {
		return root, nil
	}

	verified, err := req.sp.verifySignature(ctx, root)
	if err != nil {
		return nil, saml.ErrInvalidSignature.WithDebugError(err)
	}

	return verified, nil
}

// checkSender returns an error unless the Issuer of the request is the identity provider (SAMLProf §4.4.4.1).
func (req *receivedLogoutRequest) checkSender() error {
	if !samlcore.IsValidAuthnRequestID(req.request.ID) {
		return errors.New("invalid request ID")
	}

	if req.request.Issuer == nil || req.request.Issuer.Value != req.sp.metadata.EntityID {
		return fmt.Errorf("the issuer of the logout request is not the identity provider %q", req.sp.metadata.EntityID)
	}

	return samlcore.CheckIssuerFormat("request", req.request.Issuer)
}

// checkContent checks the version and the age of the request, and that it is for SloURL. A Destination is required on
// the front channel (SAMLBind §3.4.5.2, §3.5.5.2, SimpleSign §2.4), and over SOAP it must be right if it is there
// (SAMLCore §3.2.1).
//
// ASVS v5.0.0-9.2.1, v5.0.0-9.2.2: the request must be recent, not expired, and for this endpoint.
func (req *receivedLogoutRequest) checkContent(ctx context.Context) error {
	if err := samlcore.VersionError(req.request.Version); err != nil {
		return err
	}

	now := req.sp.now(ctx)

	if err := req.sp.clockSkew(ctx).CheckIssueInstant("request", req.request.IssueInstant.Time, now, req.sp.maxIssueDelay(ctx)); err != nil {
		return saml.ErrRequestNotCurrent.WithDebugError(err)
	}

	if notOnOrAfter := req.request.NotOnOrAfter; notOnOrAfter != nil && req.sp.clockSkew(ctx).PastValidity(notOnOrAfter.Time, now) {
		return saml.ErrRequestNotCurrent.WithDebugf("request expired at %s", *notOnOrAfter)
	}

	if req.request.Destination == "" && req.binding == saml.SOAPBinding {
		return nil
	}

	// An empty Destination would match a SloURL that isn't set.
	if destination := samlcore.UrlString(req.sp.Config.GetSloURL(ctx)); req.request.Destination == "" || req.request.Destination != destination {
		return saml.ErrDestinationMismatch.WithDebugf("expected destination to be %q, not %q", destination, samlcore.UntrustedValue(req.request.Destination))
	}

	return nil
}

// identifyPrincipal checks that the request has one identifier of the principal, which isn't a BaseID, and decrypts an
// EncryptedID into NameID. One that can't be decrypted is an error, as the sessions that are to be ended aren't known.
func (req *receivedLogoutRequest) identifyPrincipal(ctx context.Context) error {
	if err := checkIdentifier(req.verified); err != nil {
		return saml.ErrRequestDenied.WithDebugError(err)
	}

	encryptedID, err := samlcore.FindChild(req.verified, xmlutil.SAMLAssertionNamespace, "EncryptedID")
	if err != nil {
		return saml.ErrRequestDenied.WithDebugError(err)
	}

	if encryptedID != nil {
		if req.request.NameID, err = req.sp.DecryptNameID(ctx, encryptedID); err != nil {
			return saml.ErrUnknownPrincipal.WithDebugf("cannot decrypt the EncryptedID of the logout request: %s", err).WithWrap(err)
		}
	}

	if req.request.NameID == nil || req.request.NameID.Value == "" {
		return saml.ErrRequestDenied.WithDebug("request has no NameID")
	}

	return nil
}

// checkReplay records the ID of the request in the ReplayStore of the service provider, as
// samlidp.LogoutRequest.checkReplay does in that of the identity provider.
func (req *receivedLogoutRequest) checkReplay(ctx context.Context) error {
	expires := req.request.IssueInstant.Add(req.sp.maxIssueDelay(ctx))
	if notOnOrAfter := req.request.NotOnOrAfter; notOnOrAfter != nil && notOnOrAfter.Before(expires) {
		expires = notOnOrAfter.Time
	}

	return samlcore.ConsumeMessage(ctx, req.sp.replayStore(ctx), req.sp.Config.GetClock(ctx), req.sp.clockSkew(ctx), samlcore.ReplayKindLogoutRequest,
		samlcore.FirstSet(req.sp.Config.GetEntityID(ctx), samlcore.UrlString(req.sp.Config.GetMetadataURL(ctx))), req.request.Issuer.Value, req.request.ID, expires)
}

// writeResponse answers the request with status. The LogoutResponse must be signed (SAMLProf §4.4.3.4).
//
// ASVS v5.0.0-4.1.5: the response is signed on top of TLS.
//
// MISS ASVS v5.0.0-3.4.1, v5.0.0-3.4.4, v5.0.0-3.4.5, v5.0.0-3.4.8: the response needs Strict-Transport-Security,
// X-Content-Type-Options, a Referrer-Policy and, for the page, Cross-Origin-Opener-Policy. The application has to add
// them.
func (req *receivedLogoutRequest) writeResponse(w http.ResponseWriter, r *http.Request, status saml.Status) error {
	ctx := r.Context()

	var requestID string
	if samlcore.IsValidAuthnRequestID(req.request.ID) {
		requestID = req.request.ID
	}

	if req.binding == saml.SOAPBinding {
		signingContext, err := req.sp.messageSigningContext(ctx, "")
		if err != nil {
			return err
		}

		el, err := samlcore.SignMessageEnveloped(signingContext, req.sp.newLogoutResponse(ctx, "", requestID, status))
		if err != nil {
			return err
		}

		return samlcore.WriteSOAPResponse(w, nil, el)
	}

	bindings := []string{req.binding, saml.HTTPRedirectBinding, saml.HTTPPostBinding, saml.HTTPPostSimpleSignBinding}

	binding, location := req.sp.logoutResponseEndpoint(ctx, bindings...)
	if location == "" {
		for _, binding = range bindings {
			if err := req.sp.noIDPEndpoint(ctx, "SingleLogoutService", binding); errors.Is(err, saml.ErrInsecureEndpoint) {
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

	if binding == saml.HTTPRedirectBinding {
		u, err := samlcore.RedirectURLWithContext(location, "SAMLResponse", response.Element(), req.relayState, signingContext)
		if err != nil {
			return err
		}

		// ASVS v5.0.0-14.3.2: the message must not be cached by the browser.
		samlcore.SetNoCacheHeaders(w)
		http.Redirect(w, r, u.String(), http.StatusFound)

		return nil
	}

	if _, err = samlcore.SignMessageEnveloped(signingContext, response); err != nil {
		return err
	}

	send := req.sp.PostForm
	if binding == saml.HTTPPostSimpleSignBinding {
		send = req.sp.PostSimpleSignForm
	}

	form, err := send(ctx, response, req.relayState, req.sp.scriptNonce(r))
	if err != nil {
		return err
	}

	// ASVS v5.0.0-14.3.2: the message must not be cached by the browser.
	samlcore.SetNoCacheHeaders(w)
	w.Header().Set("Content-Security-Policy", logoutResponseFormPolicy)
	// ASVS v5.0.0-4.1.1: the type and the charset are those of the page.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	_, err = w.Write(xhtml.Page(form))

	return err
}

// logoutResponseEndpoint returns the first of bindings that the identity provider has a SingleLogoutService for, and
// the location there that receives responses, which is the ResponseLocation if there is one (SAMLMeta §2.2.2). They are
// empty if there is none that AllowInsecureIdentityProviderEndpoints allows.
func (sp *Provider) logoutResponseEndpoint(ctx context.Context, bindings ...string) (binding, location string) {
	metadata, err := sp.CurrentIDPMetadata(ctx)
	if err != nil {
		return "", ""
	}

	for _, binding = range bindings {
		for _, descriptor := range metadata.IDPSSODescriptors {
			for _, endpoint := range descriptor.SingleLogoutServices {
				location = samlcore.EndpointResponseLocation(endpoint)
				if endpoint.Binding == binding && sp.checkIDPEndpoint(ctx, location) == nil {
					return binding, location
				}
			}
		}
	}

	return "", ""
}

// newLogoutResponse returns an unsigned LogoutResponse with status.
func (sp *Provider) newLogoutResponse(ctx context.Context, location, logoutRequestID string, status saml.Status) *saml.LogoutResponse {
	return &saml.LogoutResponse{
		// ASVS v5.0.0-11.5.1: an ID that must not be guessable has 160 bits of a CSPRNG.
		ID:           fmt.Sprintf("id-%x", samlcore.RandomBytes(20)),
		InResponseTo: logoutRequestID,
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: sp.now(ctx)},
		Destination:  location,
		Issuer: &saml.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  samlcore.FirstSet(sp.Config.GetEntityID(ctx), samlcore.UrlString(sp.Config.GetMetadataURL(ctx))),
		},
		Status: status,
	}
}

// signsLogoutMessages returns whether the service provider signs a LogoutRequest or a LogoutResponse, which it does
// whenever it can: SAMLProf §4.4.3.1 and §4.4.3.4 require it on the HTTP-Redirect and HTTP-POST bindings.
//
// ASVS v5.0.0-4.1.5: a logout message has a signature of its own on top of TLS, whenever there is a Key.
func (sp *Provider) signsLogoutMessages(ctx context.Context) bool {
	return sp.Config.GetSignatureMethod(ctx) != "" || !samlcore.IsNilPrivateKey(sp.Config.GetKey(ctx))
}
