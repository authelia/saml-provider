// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/xmlrv"
)

// LogoutResponse is a LogoutResponse that a service provider sent back during a logout.
type LogoutResponse struct {
	IDP            *Provider
	HTTPRequest    *http.Request
	RelayState     string
	ResponseBuffer []byte
	Response       saml.LogoutResponse
	Now            time.Time

	// RedirectQuery is the raw query string of a response on the HTTP-Redirect binding which is signed
	// in the query.
	RedirectQuery string

	// SimpleSignature is the signature of a response on the HTTP-POST-SimpleSign binding, or nil.
	SimpleSignature *saml.SimpleSignature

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
func newSOAPLogoutResponse(idp *Provider, r *http.Request, buf []byte, overTLS bool) *LogoutResponse {
	return &LogoutResponse{
		overTLS:        overTLS,
		IDP:            idp,
		HTTPRequest:    r,
		ResponseBuffer: buf,
		Now:            idp.now(samlcore.RequestContext(r)),
		binding:        saml.SOAPBinding,
	}
}

// NewLogoutResponse reads SAMLResponse and RelayState from a GET query or POST form.
func NewLogoutResponse(idp *Provider, r *http.Request) (*LogoutResponse, error) {
	resp := &LogoutResponse{
		IDP:         idp,
		HTTPRequest: r,
		Now:         idp.now(samlcore.RequestContext(r)),
	}

	var err error

	// ASVS v5.0.0-4.1.4: only GET and POST, the methods of the bindings, are accepted.
	switch r.Method {
	case http.MethodGet:
		resp.ResponseBuffer, resp.RelayState, resp.RedirectQuery, err = samlcore.ReadRedirectMessage(r.URL.RawQuery, "SAMLResponse")
		if err != nil {
			return nil, err
		}

		idp.traceReceived(r, saml.HTTPRedirectBinding, resp.ResponseBuffer)
	case http.MethodPost:
		posted, err := samlcore.ReadPostedMessage(r, "SAMLResponse")
		if err != nil {
			return nil, err
		}

		resp.ResponseBuffer, resp.RelayState, resp.SimpleSignature = posted.Buf, posted.RelayState, posted.Signature

		idp.traceReceived(r, posted.Binding(), resp.ResponseBuffer)
	default:
		return nil, fmt.Errorf("method not allowed")
	}

	return resp, nil
}

// Validate checks the response against the outstanding requests of state and returns nil only if it is a valid, signed
// answer from the participant whose outstanding request it answers, by its InResponseTo, checked in the context that
// Config.LogoutContext derives for that participant. A response on the SOAP binding may be unsigned when it comes back
// over TLS on the connection to the service provider (see verifySignature). Its status is not checked here. On the
// front channel an error that wraps ErrLogoutResponseUncorrelated is not attributable to any participant.
func (resp *LogoutResponse) Validate(state *LogoutState) error {
	resp.participant = -1

	if !state.outstanding() {
		return fmt.Errorf("%w: there is no outstanding logout request", saml.ErrLogoutResponseUncorrelated)
	}

	// This code runs before any authentication, and the cost of the XML parsing below is
	// proportional to the size of the response.
	//
	// ASVS v5.0.0-15.2.2: what is parsed before the sender is authenticated is limited in size, so that it can't
	// exhaust the server.
	if err := samlcore.CheckAuthnRequestSize(resp.ResponseBuffer); err != nil {
		return fmt.Errorf("%w: %w", saml.ErrLogoutResponseUncorrelated, err)
	}

	// ASVS v5.0.0-1.5.1, v5.0.0-1.5.3: a DTD, which entities would be declared in, is refused, and so is XML that the
	// parsers used below would not read alike.
	if err := xmlrv.Validate(resp.ResponseBuffer); err != nil {
		return fmt.Errorf("%w: %w", saml.ErrLogoutResponseUncorrelated, err)
	}

	// ASVS v5.0.0-1.5.2: untrusted XML is only deserialized into a fixed type, which it can't choose.
	//nolint:gosec // G709: the size is limited and the XML validated above, as for a LogoutRequest, into a fixed type.
	if err := xml.Unmarshal(resp.ResponseBuffer, &resp.Response); err != nil {
		return fmt.Errorf("%w: %w", saml.ErrLogoutResponseUncorrelated, err)
	}

	// ASVS v5.0.0-2.3.1: a response only counts if it answers a request that is outstanding, so a stale or repeated one
	// changes nothing.
	resp.participant = state.awaiting(resp.Response.InResponseTo)
	if resp.participant < 0 {
		return saml.ErrLogoutResponseUncorrelated
	}

	participant := &state.Participants[resp.participant]
	entityID := participant.ServiceProviderEntityID

	// The response is checked in the context that the request it answers was sent in, whose LogoutURL it was sent
	// to and whose identity provider it answers.
	peer, err := resp.IDP.logoutPeerRequest(resp.HTTPRequest, entityID, participant.IdentityProviderEntityID)
	if err != nil {
		return err
	}

	if err := resp.checkResponse(samlcore.RequestContext(peer), state, entityID); err != nil {
		return err
	}

	metadata, err := resp.IDP.serviceProvider(peer, entityID)
	if err != nil {
		return fmt.Errorf("cannot find service provider %s: %w", entityID, err)
	}

	return resp.verifySignature(samlcore.RequestContext(peer), state, entityID, metadata)
}

// checkResponse makes the checks that depend only on the content of Response, the state and the identity provider in
// ctx, which is that of the participant. The response is correlated with the outstanding request first, so that no
// other check can fail a participant on account of a response that is not its own.
func (resp *LogoutResponse) checkResponse(ctx context.Context, state *LogoutState, entityID string) error {
	// The response that a signature covers must answer the same participant as the one that was read.
	//
	// ASVS v5.0.0-2.3.1: the content that is signed must answer the same outstanding request as the content that was
	// read first.
	if i := state.awaiting(resp.Response.InResponseTo); i < 0 || i != resp.participant {
		return saml.ErrLogoutResponseUncorrelated
	}

	if resp.Response.Issuer == nil || resp.Response.Issuer.Value != entityID {
		return fmt.Errorf("%w: response is not from the service provider that was sent the logout request", saml.ErrLogoutResponseUncorrelated)
	}

	// SAMLProfiles §4.4.4.2.
	if err := samlcore.CheckIssuerFormat("response", resp.Response.Issuer); err != nil {
		return err
	}

	if resp.Response.Version != "2.0" {
		return fmt.Errorf("expected SAML response version 2.0 got %v", resp.Response.Version)
	}

	// ASVS v5.0.0-9.2.3: a response that was made for another endpoint than this one is refused.
	if resp.binding != saml.SOAPBinding && resp.Response.Destination != "" && resp.Response.Destination != samlcore.UrlString(resp.IDP.Config.GetLogoutURL(ctx)) {
		return fmt.Errorf("expected destination to be %q, not %q", samlcore.UrlString(resp.IDP.Config.GetLogoutURL(ctx)), samlcore.UntrustedValue(resp.Response.Destination))
	}

	// ASVS v5.0.0-9.2.1: a response is only accepted within the time after its IssueInstant that MaxIssueDelay allows.
	return resp.IDP.clockSkew(ctx).CheckIssueInstant("response", resp.Response.IssueInstant.Time, resp.Now, resp.IDP.maxIssueDelay(ctx))
}

// verifySignature verifies the signature of the response, which is required except on SOAP when the response comes back
// over TLS on the connection to the service provider, which authenticates it (SAMLBind §3.2.4). Over plain http,
// allowed by AllowInsecureServiceProviderEndpoints, nothing else authenticates it, so it must be signed. A signature
// embedded in the message replaces Response with the content that it covers, for the reason given at
// AuthnRequest.useVerifiedRequest. The algorithms that are accepted are those of ctx, the context of the participant,
// for the service provider with that metadata.
func (resp *LogoutResponse) verifySignature(ctx context.Context, state *LogoutState, entityID string, metadata *saml.EntityDescriptor) error {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(resp.ResponseBuffer); err != nil {
		return err
	}

	if doc.Root() == nil {
		return errors.New("response has no root element")
	}

	signatureEl, err := samlcore.FindChild(doc.Root(), "http://www.w3.org/2000/09/xmldsig#", "Signature")
	if err != nil {
		return err
	}

	detached := samlcore.DetachedSignature{RedirectQuery: resp.RedirectQuery, Simple: resp.SimpleSignature, Message: resp.ResponseBuffer, RelayState: resp.RelayState}

	// ASVS v5.0.0-9.1.1, v5.0.0-4.1.5: a response without a signature is refused, unless it came back over the TLS
	// connection to the service provider.
	if !detached.Present() && signatureEl == nil {
		return resp.checkUnsigned()
	}

	keys, err := serviceProviderSigningKeys(metadata)
	if err != nil {
		return err
	}

	if len(keys) == 0 {
		return errors.New("response is signed but the service provider has no signing key")
	}

	// ASVS v5.0.0-9.1.2, v5.0.0-9.1.3: a signature is only accepted with an allowed algorithm, and with a key of the
	// metadata, never one that the message brings.
	policy, err := resp.IDP.signaturePolicy(ctx, metadata)
	if err != nil {
		return err
	}

	if err := detached.Verify("SAMLResponse", keys, policy); err != nil {
		return fmt.Errorf("invalid response signature: %w", err)
	}

	if signatureEl != nil {
		verified, err := sigverify.VerifyEnveloped(doc.Root(), keys, policy)
		if err != nil {
			return fmt.Errorf("invalid response signature: %w", err)
		}

		// ASVS v5.0.0-9.1.1: only the content that the signature covers is used, so what was read before it was
		// verified is replaced.
		resp.Response = saml.LogoutResponse{}
		if err := samlcore.UnmarshalElement(verified, &resp.Response); err != nil {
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
func (resp *LogoutResponse) outcome(participant *LogoutParticipant) {
	code := resp.Response.Status.StatusCode

	switch {
	case code.Value != saml.StatusSuccess:
		participant.Outcome, participant.Reason = saml.LogoutOutcomeFailed, code.Value
	case code.StatusCode != nil && code.StatusCode.Value == saml.StatusPartialLogout:
		participant.Outcome, participant.Reason = saml.LogoutOutcomeFailed, saml.StatusPartialLogout
	default:
		participant.Outcome, participant.Reason = saml.LogoutOutcomeSuccess, ""
	}

	participant.RequestID = ""
}

// statusError returns nil if the status of the response is a plain success, and otherwise the error for the status
// that the participant answered with, as StatusErrorFromStatus makes it, which includes a partial logout.
func (resp *LogoutResponse) statusError() *saml.StatusError {
	code := resp.Response.Status.StatusCode

	if code.Value == saml.StatusSuccess && (code.StatusCode == nil || code.StatusCode.Value != saml.StatusPartialLogout) {
		return nil
	}

	return saml.StatusErrorFromStatus(resp.Response.Status)
}

// checkUnsigned returns nil if the response may be unsigned, which is only on SOAP over TLS.
//
// ASVS v5.0.0-12.3.2: a response may only be unsigned if the TLS client validated the certificate of the service
// provider that it was read from.
func (resp *LogoutResponse) checkUnsigned() error {
	if resp.binding == saml.SOAPBinding && resp.overTLS {
		return nil
	}

	return errors.New("response is not signed")
}
