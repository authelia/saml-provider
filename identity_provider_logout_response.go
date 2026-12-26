// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/xmlrv"
)

// IdpLogoutResponse is a LogoutResponse that a service provider sent back during a logout.
type IdpLogoutResponse struct {
	IDP            *IdentityProvider
	HTTPRequest    *http.Request
	RelayState     string
	ResponseBuffer []byte
	Response       LogoutResponse
	Now            time.Time

	// RedirectQuery is the raw query string of a response on the HTTP-Redirect binding which is signed
	// in the query.
	RedirectQuery string

	// SimpleSignature is the signature of a response on the HTTP-POST-SimpleSign binding, or nil.
	SimpleSignature *SimpleSignature

	// participant is the index of the participant of the state that the response answers, once Validate has
	// correlated it.
	participant int

	// binding is the binding the response arrived on. On SOAP it is the answer on the connection the identity
	// provider opened to the service provider, so it has no Destination to check.
	binding string

	// overTLS is set when a SOAP response came back over TLS, which authenticates the service provider, so that it
	// need not be signed.
	overTLS bool
}

// newSOAPLogoutResponse returns the LogoutResponse in buf, which a service provider answered over SOAP to a
// LogoutRequest sent during r.
// overTLS reports whether it came back over TLS.
func newSOAPLogoutResponse(idp *IdentityProvider, r *http.Request, buf []byte, overTLS bool) *IdpLogoutResponse {
	return &IdpLogoutResponse{
		overTLS:        overTLS,
		IDP:            idp,
		HTTPRequest:    r,
		ResponseBuffer: buf,
		Now:            idp.now(requestContext(r)),
		binding:        SOAPBinding,
	}
}

// NewIdpLogoutResponse reads SAMLResponse and RelayState from a GET query or POST form.
func NewIdpLogoutResponse(idp *IdentityProvider, r *http.Request) (*IdpLogoutResponse, error) {
	resp := &IdpLogoutResponse{
		IDP:         idp,
		HTTPRequest: r,
		Now:         idp.now(requestContext(r)),
	}

	var err error

	switch r.Method {
	case http.MethodGet:
		resp.ResponseBuffer, resp.RelayState, resp.RedirectQuery, err = readRedirectMessage(r.URL.RawQuery, "SAMLResponse")
		if err != nil {
			return nil, err
		}

		idp.traceReceived(r, HTTPRedirectBinding, resp.ResponseBuffer)
	case http.MethodPost:
		posted, err := readPostedMessage(r, "SAMLResponse")
		if err != nil {
			return nil, err
		}

		resp.ResponseBuffer, resp.RelayState, resp.SimpleSignature = posted.buf, posted.relayState, posted.signature

		idp.traceReceived(r, posted.binding(), resp.ResponseBuffer)
	default:
		return nil, fmt.Errorf("method not allowed")
	}

	return resp, nil
}

// Validate checks the response against the outstanding requests of state and returns nil only if it is a valid,
// signed answer from the participant whose outstanding request it answers, by its InResponseTo, checked in the
// context that IdentityProviderConfig.LogoutContext derives for that participant. A response on the SOAP binding may be unsigned when it comes back over TLS
// on the connection to the service provider (see verifySignature). Its status is not checked here. On the front channel an
// error that wraps ErrLogoutResponseUncorrelated is not attributable to any participant.
func (resp *IdpLogoutResponse) Validate(state *LogoutState) error {
	resp.participant = -1

	if !state.outstanding() {
		return fmt.Errorf("%w: there is no outstanding logout request", ErrLogoutResponseUncorrelated)
	}

	// This code runs before any authentication, and the cost of the XML parsing below is
	// proportional to the size of the response.
	if err := checkAuthnRequestSize(resp.ResponseBuffer); err != nil {
		return fmt.Errorf("%w: %w", ErrLogoutResponseUncorrelated, err)
	}

	if err := xmlrv.Validate(resp.ResponseBuffer); err != nil {
		return fmt.Errorf("%w: %w", ErrLogoutResponseUncorrelated, err)
	}

	//nolint:gosec // G709: the size is limited and the XML validated above, as for a LogoutRequest, into a fixed type.
	if err := xml.Unmarshal(resp.ResponseBuffer, &resp.Response); err != nil {
		return fmt.Errorf("%w: %w", ErrLogoutResponseUncorrelated, err)
	}

	resp.participant = state.awaiting(resp.Response.InResponseTo)
	if resp.participant < 0 {
		return ErrLogoutResponseUncorrelated
	}

	participant := &state.Participants[resp.participant]
	entityID := participant.ServiceProviderEntityID

	// The response is checked in the context that the request it answers was sent in, whose LogoutURL it was sent
	// to and whose identity provider it answers.
	peer, err := resp.IDP.logoutPeerRequest(resp.HTTPRequest, entityID, participant.IdentityProviderEntityID)
	if err != nil {
		return err
	}

	if err := resp.checkResponse(requestContext(peer), state, entityID); err != nil {
		return err
	}

	metadata, err := resp.IDP.serviceProvider(peer, entityID)
	if err != nil {
		return fmt.Errorf("cannot find service provider %s: %w", entityID, err)
	}

	return resp.verifySignature(requestContext(peer), state, entityID, metadata)
}

// checkResponse makes the checks that depend only on the content of Response, the state and the identity provider in
// ctx, which is that of the participant. The response is correlated with the outstanding request first, so that no
// other check can fail a participant on account of a response that is not its own.
func (resp *IdpLogoutResponse) checkResponse(ctx context.Context, state *LogoutState, entityID string) error {
	// The response that a signature covers must answer the same participant as the one that was read.
	if i := state.awaiting(resp.Response.InResponseTo); i < 0 || i != resp.participant {
		return ErrLogoutResponseUncorrelated
	}

	if resp.Response.Issuer == nil || resp.Response.Issuer.Value != entityID {
		return fmt.Errorf("%w: response is not from the service provider that was sent the logout request", ErrLogoutResponseUncorrelated)
	}

	// SAMLProfiles §4.4.4.2.
	if err := checkIssuerFormat("response", resp.Response.Issuer); err != nil {
		return err
	}

	if resp.Response.Version != "2.0" {
		return fmt.Errorf("expected SAML response version 2.0 got %v", resp.Response.Version)
	}

	if resp.binding != SOAPBinding && resp.Response.Destination != "" && resp.Response.Destination != urlString(resp.IDP.Config.GetLogoutURL(ctx)) {
		return fmt.Errorf("expected destination to be %q, not %q", urlString(resp.IDP.Config.GetLogoutURL(ctx)), untrustedValue(resp.Response.Destination))
	}

	return resp.IDP.clockSkew(ctx).CheckIssueInstant("response", resp.Response.IssueInstant.Time, resp.Now, resp.IDP.maxIssueDelay(ctx))
}

// verifySignature verifies the signature of the response, which is required except on SOAP when the response comes
// back over TLS on the connection to the service provider, which authenticates it (SAMLBind §3.2.4). Over plain http,
// allowed by AllowInsecureServiceProviderEndpoints, nothing else authenticates it, so it must be signed. A signature embedded in the message replaces Response with
// the content that it covers, for the reason given at IdpAuthnRequest.useVerifiedRequest. The algorithms that are
// accepted are those of ctx, the context of the participant, for the service provider with that metadata.
func (resp *IdpLogoutResponse) verifySignature(ctx context.Context, state *LogoutState, entityID string, metadata *EntityDescriptor) error {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(resp.ResponseBuffer); err != nil {
		return err
	}

	if doc.Root() == nil {
		return errors.New("response has no root element")
	}

	signatureEl, err := findChild(doc.Root(), "http://www.w3.org/2000/09/xmldsig#", "Signature")
	if err != nil {
		return err
	}

	detached := detachedSignature{redirectQuery: resp.RedirectQuery, simple: resp.SimpleSignature, message: resp.ResponseBuffer, relayState: resp.RelayState}

	if !detached.present() && signatureEl == nil {
		return resp.checkUnsigned()
	}

	keys, err := serviceProviderSigningKeys(metadata)
	if err != nil {
		return err
	}

	if len(keys) == 0 {
		return errors.New("response is signed but the service provider has no signing key")
	}

	policy, err := resp.IDP.signaturePolicy(ctx, metadata)
	if err != nil {
		return err
	}

	if err := detached.verify("SAMLResponse", keys, policy); err != nil {
		return fmt.Errorf("invalid response signature: %w", err)
	}

	if signatureEl != nil {
		verified, err := sigverify.VerifyEnveloped(doc.Root(), keys, policy)
		if err != nil {
			return fmt.Errorf("invalid response signature: %w", err)
		}

		resp.Response = LogoutResponse{}
		if err := unmarshalElement(verified, &resp.Response); err != nil {
			return err
		}

		if err := resp.checkResponse(ctx, state, entityID); err != nil {
			return err
		}
	}

	return nil
}

// outcome records the result of resp on participant, which it answers: Success for a Success top-level status,
// otherwise Failed with the status code as Reason. A Success with a PartialLogout second-level status is Failed with
// StatusPartialLogout as Reason, as the participant reports that it left something logged in (SAMLCore §3.7.3.2).
func (resp *IdpLogoutResponse) outcome(participant *LogoutParticipant) {
	code := resp.Response.Status.StatusCode

	switch {
	case code.Value != StatusSuccess:
		participant.Outcome, participant.Reason = LogoutOutcomeFailed, code.Value
	case code.StatusCode != nil && code.StatusCode.Value == StatusPartialLogout:
		participant.Outcome, participant.Reason = LogoutOutcomeFailed, StatusPartialLogout
	default:
		participant.Outcome, participant.Reason = LogoutOutcomeSuccess, ""
	}

	participant.RequestID = ""
}

// statusError returns nil if the status of the response is a plain success, and otherwise the error for the status
// that the participant answered with, as StatusErrorFromStatus makes it, which includes a partial logout.
func (resp *IdpLogoutResponse) statusError() *StatusError {
	code := resp.Response.Status.StatusCode

	if code.Value == StatusSuccess && (code.StatusCode == nil || code.StatusCode.Value != StatusPartialLogout) {
		return nil
	}

	return StatusErrorFromStatus(resp.Response.Status)
}

// checkUnsigned returns nil if the response may be unsigned, which is only on SOAP over TLS.
func (resp *IdpLogoutResponse) checkUnsigned() error {
	if resp.binding == SOAPBinding && resp.overTLS {
		return nil
	}

	return errors.New("response is not signed")
}
