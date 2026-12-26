// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/internal/xmlutil"
)

// sessionMatchError is an error of MatchesSession that wraps ErrCannotMatchSession, and unwraps to its cause alone,
// so that the cause is still the one error that [errors.Unwrap] returns.
type sessionMatchError struct {
	message string
	err     error
}

func (e *sessionMatchError) Error() string { return e.message + ": " + e.err.Error() }

func (e *sessionMatchError) Unwrap() error { return e.err }

func (e *sessionMatchError) Is(target error) bool { return target == ErrCannotMatchSession }

// LogoutSessionProvider is set in IdentityProviderStore.LogoutSessionProvider, and is required to serve a
// LogoutRequest. Without it those requests receive a Responder status.
type LogoutSessionProvider interface {
	// GetLogoutSessions returns every session that req names, using req.MatchesSession(r, session). Without session
	// indexes in the request that is every session of the principal with that NameID (SAMLCore §3.7.3.2).
	// It must not rely on the session cookie alone, which a browser doesn't send with a cross-site POST, and r
	// may be a request from the service provider's server, as on the SOAP binding, with no browser cookies at
	// all. It returns an empty slice and no error when no session matches. A session for which MatchesSession
	// returns ErrNotSessionParticipant is left out, and is not a reason to return an error. The request has been
	// verified to come from the service provider in req.ServiceProviderMetadata.
	//
	// An error sends a Responder status, and is not sent to the service provider.
	GetLogoutSessions(ctx context.Context, r *http.Request, req *IdpLogoutRequest) ([]*Session, error)

	// TerminateSession ends the session at the identity provider. It may set headers on w, such as to
	// remove a cookie, but must not write the status or body, which are the LogoutResponse. On the SOAP
	// binding r may be a request from the service provider's server, with no browser cookies, and headers
	// set on w are discarded, so the session must be ended where it is stored. An error other than
	// ErrPartialLogout sends a Responder status, and is not sent to the service provider.
	TerminateSession(ctx context.Context, w http.ResponseWriter, r *http.Request, session *Session) error
}

// BrowserLogoutSessionProvider is an optional interface of a LogoutSessionProvider, which is required to accept a
// LogoutRequest that is not signed, as an UnsignedLogoutPolicy allows. Without it such a request is refused as one
// that must be signed.
type BrowserLogoutSessionProvider interface {
	// GetBrowserLogoutSession returns the session of the browser that sent r, found by its session cookie alone, or
	// nil if it has none. It is only called for a request on the front channel. The request is not authenticated,
	// so the session is ended only if req.MatchesSession(r, session) returns nil for it.
	GetBrowserLogoutSession(ctx context.Context, r *http.Request, req *IdpLogoutRequest) (*Session, error)
}

// UnsignedLogoutPolicy decides which service providers may send a LogoutRequest that is not signed, on the
// HTTP-Redirect or HTTP-POST binding. SAMLProf §4.4.3.1 requires such a request to be signed, and §4.4.4.1 requires
// its requester to be authenticated, so accepting one departs from the profile. It is for service providers that
// can't sign it, and only for those that the policy names. In place of the signature, the identity provider makes
// sure the request is for the principal of the browser, which is the countermeasure that SAMLSec §7.1.4 gives for an
// unsigned LogoutRequest.
//
// Anyone can make such a request, and have any browser send it, so one that is accepted is not trusted with more
// than the browser's own session: the session is found with BrowserLogoutSessionProvider, and is ended only if the
// request names it, as IdpLogoutRequest.MatchesSession decides. The other participants of the session are not
// logged out, so the answer is a PartialLogout if any are known. The answer goes to the SingleLogoutService of the
// metadata, as for a signed request. The ReplayStore is not used, so that a request which anyone can make doesn't
// add to it, and the request may have no Destination, which SAMLBind §3.4.5.2 and §3.5.5.2 only require of a
// signed message. An EncryptedID is not decrypted, as errata E93 requires integrity protection first, so the
// principal must be named by a NameID.
type UnsignedLogoutPolicy interface {
	// AcceptUnsignedLogoutRequest reports whether the service provider may send a LogoutRequest that is not
	// signed.
	AcceptUnsignedLogoutRequest(ctx context.Context, serviceProvider *EntityDescriptor) bool
}

// UnsignedLogoutServiceProviders is an UnsignedLogoutPolicy that accepts an unsigned LogoutRequest from each of the
// service providers whose entity ID it lists, and from no other.
type UnsignedLogoutServiceProviders []string

// AcceptUnsignedLogoutRequest implements UnsignedLogoutPolicy.
func (s UnsignedLogoutServiceProviders) AcceptUnsignedLogoutRequest(_ context.Context, serviceProvider *EntityDescriptor) bool {
	return serviceProvider != nil && slices.Contains(s, serviceProvider.EntityID)
}

// IdpLogoutRequest is used by IdentityProvider to handle a single logout request from a service
// provider.
type IdpLogoutRequest struct {
	IDP           *IdentityProvider
	HTTPRequest   *http.Request
	RelayState    string
	RequestBuffer []byte
	Request       LogoutRequest

	// serviceProviderMetadata and sloEndpoint are what Validate establishes of the requester: its metadata, and the
	// SingleLogoutService that the response is sent to on the front channel. Nothing else sets them, so that a response
	// can only be sent where the metadata of a service provider that was found says.
	serviceProviderMetadata *EntityDescriptor
	sloEndpoint             *Endpoint

	Now time.Time

	// RedirectQuery is the raw query string of a request on the HTTP-Redirect binding which is signed
	// in the query.
	RedirectQuery string

	// SimpleSignature is the signature of a request on the HTTP-POST-SimpleSign binding, or nil.
	SimpleSignature *SimpleSignature

	// NameIDEncrypted is whether the request identified the principal with an EncryptedID (SAMLCore §3.7.1),
	// which Validate decrypted into Request.NameID.
	NameIDEncrypted bool

	// Unidentified is whether the request has an EncryptedID that Validate couldn't decrypt. Such a request is
	// valid and names no session: Request.NameID is then a random identifier that was never asserted, and
	// MatchesSession never matches. It is answered exactly as a request for a principal with no session is,
	// because an answer which tells the requester that decryption failed would let it use the identity provider
	// to learn about a ciphertext that it didn't make (errata E93). GetLogoutSessions is still called, so that
	// the time taken doesn't tell either, and whatever it returns is ignored.
	Unidentified bool
	// Unsigned is whether the request was accepted without a signature, as an UnsignedLogoutPolicy allows. It
	// then ends no more than the session of the browser that sent it.
	Unsigned bool

	// binding is the binding that the request was received on. On SOAP the response goes back on the same
	// connection, so SLOEndpoint is not assigned and the response has no Destination.
	binding string

	// verifiedEl is the element of the request that its signature covers, which the EncryptedID is taken from.
	verifiedEl *etree.Element

	// signing holds the keys that the answer is signed with. See signingExchange.
	signing *signingExchange
}

// ServiceProviderMetadata returns the metadata of the service provider that the request is from, which is nil until
// Validate has found it. It is what the storage returned and not a copy, so it must not be changed.
func (req *IdpLogoutRequest) ServiceProviderMetadata() *EntityDescriptor {
	return req.serviceProviderMetadata
}

// SLOEndpoint returns the SingleLogoutService of the service provider that the response is sent to on the front
// channel, which is nil until Validate has chosen it, and on the SOAP binding, where the response goes back on the
// connection of the request. It is a copy, so changing it doesn't change where the response is sent.
func (req *IdpLogoutRequest) SLOEndpoint() *Endpoint {
	if req.sloEndpoint == nil {
		return nil
	}

	return new(*req.sloEndpoint)
}

// MatchesSession returns an error unless the request is for the session. The NameID of the request must be
// the complete identifier the identity provider asserted for the session (SAMLCore §3.7.3.2, §8.3): the
// same value, Format, NameQualifier and SPNameQualifier, and the same SPProvidedID, which is none unless
// one was asserted and recorded in a SessionParticipant, or the service provider has since registered it with
// a ManageNameIDRequest: the alias that NameIDManagementProvider.SPProvidedID returns is then part of the
// identifier (SAMLCore §3.6.3, §8.3.7), so a request which carries it matches the sessions that were
// established before it was registered. An omitted or unspecified
// Format, or an omitted qualifier, doesn't match. This is compared with what DefaultAssertionMaker
// asserts, so an identity provider with a custom AssertionMaker that asserts another identifier needs
// IdentityProviderConfig.LogoutNameIDValueOnly, which compares only the value, or its own check. If the request
// lists session indexes, the index of the session must be one of them. A NameID that the request
// held as an EncryptedID is compared in the same way, and a request which is Unidentified matches no session.
//
// Session.NameID is only compared when Session.NameIDFormat is set, because a session without a format
// has no NameID of its own that the identity provider asserts. The NameID asserted to a service provider
// can also differ from that of the session, such as a transient identifier or one that carries an
// affiliation. So if there is a SessionParticipantProvider, the request also matches when it
// carries the NameID that was asserted to the requesting service provider for the session, as recorded in
// its SessionParticipant: exactly, or only its value with LogoutNameIDValueOnly. An error loading the
// participants, or the SPProvidedID that the service provider registered, wraps ErrCannotMatchSession.
//
// The session authority processes a LogoutRequest from a participant of the session (SAMLProf §4.4.4.1, SAMLCore
// §3.7.3.2). If there is a SessionParticipantProvider, a request from a service provider that has no
// SessionParticipant in the session matches neither way, whatever its NameID and session indexes, so it doesn't
// end the session or the logout of the other participants. The error is then ErrNotSessionParticipant, for which
// GetLogoutSessions leaves out the session, so that the request is answered as one for a principal with no session
// is. Without a SessionParticipantProvider the identity provider can't tell who took part in a session, and the
// NameID alone decides: a NameID that is the same for every service provider, such as an email
// address or one of the entity format, or any NameID with LogoutNameIDValueOnly, then lets any trusted service
// provider that knows it end the session of the principal. Identity providers that assert such identifiers should
// track the participants.
func (req *IdpLogoutRequest) MatchesSession(r *http.Request, session *Session) error {
	if session == nil {
		return errors.New("there is no session")
	}

	if req.Unidentified {
		return errors.New("the EncryptedID of the request could not be decrypted")
	}

	nameID := req.Request.NameID
	if nameID == nil {
		return errors.New("the request has no NameID")
	}

	if err := req.matchesSessionNameID(r, session, nameID); err != nil {
		return err
	}

	if len(req.Request.SessionIndexes) != 0 && !slices.ContainsFunc(req.Request.SessionIndexes, func(i SessionIndex) bool { return i.Value == session.Index }) {
		return errors.New("the session index is not one the request lists")
	}

	return nil
}

// matchesSessionNameID returns an error unless nameID is that of the session or that asserted to the requesting
// service provider for it. When the participants of the session are tracked, the requesting service provider must
// be one of them for either to match.
func (req *IdpLogoutRequest) matchesSessionNameID(r *http.Request, session *Session, nameID *NameID) error {
	provider := req.IDP.Store.GetSessionParticipantProvider(requestContext(r))
	tracked := provider != nil

	var participants []SessionParticipant

	if tracked {
		if req.serviceProviderMetadata == nil {
			return errors.New("the request has no service provider metadata, so it can't be found among the session participants")
		}

		var err error

		if participants, err = provider.SessionParticipants(requestContext(r), session); err != nil {
			return &sessionMatchError{message: "cannot load the participants of the session", err: err}
		}

		// SAMLProf §4.4.4.1 and SAMLCore §3.7.3.2 have the session authority process a LogoutRequest from a
		// session participant. A NameID that isn't bound to the requester, such as an email address, is otherwise
		// enough for any trusted service provider to end the session of anyone, and the logout of every other
		// participant with it.
		if !slices.ContainsFunc(participants, func(p SessionParticipant) bool {
			return p.ServiceProviderEntityID == req.serviceProviderMetadata.EntityID
		}) {
			return fmt.Errorf("%w: %q", ErrNotSessionParticipant, req.serviceProviderMetadata.EntityID)
		}
	}

	err := errors.New("the session has no NameIDFormat, so only a NameID asserted to a session participant matches")
	if session.NameIDFormat != "" {
		err = req.matchesSessionNameIDValue(r, session, nameID)
	}

	if err == nil || !tracked {
		return err
	}

	matches, perr := req.matchesParticipantNameID(r, participants, nameID)
	if perr != nil {
		return perr
	}

	if matches {
		return nil
	}

	return err
}

// matchesParticipantNameID reports whether nameID is the identifier that one of participants records for the
// requesting service provider: exactly, or only its value with LogoutNameIDValueOnly. The SPProvidedID may also
// be the one that the service provider has registered since the participant was recorded.
func (req *IdpLogoutRequest) matchesParticipantNameID(r *http.Request, participants []SessionParticipant, nameID *NameID) (bool, error) {
	identityProvider := req.IDP.entityID(requestContext(r))

	for _, p := range participants {
		if p.ServiceProviderEntityID != req.serviceProviderMetadata.EntityID || p.NameID.Value != nameID.Value {
			continue
		}

		if req.IDP.Config.GetLogoutNameIDValueOnly(requestContext(r)) {
			return true, nil
		}

		recorded := nameIDWithoutImpliedQualifiers(p.NameID, identityProvider, p.ServiceProviderEntityID)
		received := nameIDWithoutImpliedQualifiers(*nameID, identityProvider, p.ServiceProviderEntityID)

		if recorded.Format != received.Format || recorded.NameQualifier != received.NameQualifier || recorded.SPNameQualifier != received.SPNameQualifier {
			continue
		}

		if p.NameID.SPProvidedID == nameID.SPProvidedID {
			return true, nil
		}

		// The participant was recorded with the identifier as it was asserted, and the service provider may
		// have registered another SPProvidedID since.
		if registered, err := req.registeredSPProvidedID(r, nameID); err != nil || registered {
			return registered, err
		}
	}

	return false, nil
}

// registeredSPProvidedID reports whether the SPProvidedID of nameID, which is the identifier of the request, is
// the alias that the requesting service provider most recently registered for the principal with a
// ManageNameIDRequest (SAMLCore §3.6.3). An identifier without one is not asked about.
func (req *IdpLogoutRequest) registeredSPProvidedID(r *http.Request, nameID *NameID) (bool, error) {
	if nameID.SPProvidedID == "" || req.serviceProviderMetadata == nil {
		return false, nil
	}

	alias, err := req.IDP.spProvidedID(r, req.serviceProviderMetadata.EntityID, nameID)
	if err != nil {
		return false, &sessionMatchError{message: "cannot find the SPProvidedID of the NameID", err: err}
	}

	return alias != "" && alias == nameID.SPProvidedID, nil
}

// matchesSessionNameIDValue compares nameID with the NameID of the session, whose NameIDFormat is set.
func (req *IdpLogoutRequest) matchesSessionNameIDValue(r *http.Request, session *Session, nameID *NameID) error {
	if nameID.Value != session.NameID {
		return errors.New("the NameID value is not that of the session")
	}

	if !req.IDP.Config.GetLogoutNameIDValueOnly(requestContext(r)) {
		if req.serviceProviderMetadata == nil {
			return errors.New("the request has no service provider metadata")
		}

		// An omitted Format is unspecified (SAMLCore §2.2.2), which is not the format that was asserted, and the
		// qualifiers may only be omitted where they can be derived from the message, which they can't be in a
		// request the service provider sends to the identity provider (SAMLCore §8.3.7).
		if canonicalNameIDFormat(nameID.Format) != canonicalNameIDFormat(session.NameIDFormat) {
			return fmt.Errorf("the NameID format is %q and the session has %q", nameID.Format, session.NameIDFormat)
		}

		// Only a NameID of a format that defines the qualifiers is asserted with them, and one of the entity format never is
		// (SAMLCore §2.2.2, §8.3.6).
		nameQualifier, spNameQualifier := req.IDP.entityID(requestContext(r)), req.serviceProviderMetadata.EntityID
		received := nameIDWithoutImpliedQualifiers(*nameID, nameQualifier, spNameQualifier)

		if !nameIDFormatDefinesQualifiers(nameID.Format) {
			nameQualifier, spNameQualifier = "", ""
		}

		if received.NameQualifier != nameQualifier {
			return fmt.Errorf("the NameID NameQualifier %q is not that of the identity provider", nameID.NameQualifier)
		}

		if received.SPNameQualifier != spNameQualifier {
			return fmt.Errorf("the NameID SPNameQualifier %q is not that of the service provider", nameID.SPNameQualifier)
		}

		if nameID.SPProvidedID != "" {
			registered, err := req.registeredSPProvidedID(r, nameID)
			if err != nil {
				return err
			}

			if !registered {
				return errors.New("the NameID has a SPProvidedID, which is not one the service provider registered")
			}
		}
	}

	return nil
}

// ServeSLO handles a SAML LogoutRequest from a service provider, on the HTTP-Redirect or HTTP-POST
// binding, and responds with a signed LogoutResponse. The request must be signed, as SAMLProfiles
// §4.4.3.1 and §4.4.4.1 require, unless the UnsignedLogoutPolicy accepts an unsigned request from the service
// provider, which departs from the profile and is handled as UnsignedLogoutPolicy describes. The session at the identity
// provider is ended by the LogoutSessionProvider, which is required.
//
// If there are also a SessionParticipantProvider and a LogoutStateProvider, the
// other session participants are sent a LogoutRequest in turn through the browser before the
// requester is answered (SAMLProfiles §4.4.3.2), and ServeSLO also handles their LogoutResponse. A
// LogoutResponse for a logout that can't be found or has expired gets a StatusBadRequest response.
//
// A request that is invalid, can't be verified, or comes from a service provider with no
// SingleLogoutService for a supported binding gets the HTTP status of the error, which is StatusBadRequest,
// or StatusInternalServerError if the service provider could not be looked up, from the HTTPErrorHandler if
// there is one. A verified request from a service provider with such an endpoint that is expired, for another
// destination or of another version is answered there with an error status, and its session is not ended. Nor
// is it when the request is a replay of one that was already verified, on any binding, which is answered with
// Requester and RequestDenied, or when the ReplayStore fails, which is answered with Responder.
// IdpLogoutRequest.Respondable describes the rule.
//
// Each LogoutRequest that is answered is reported to the Observer as one EventLogout, when it is answered:
// OutcomeFailure if the session was not ended, OutcomeWarning if the answer is a partial logout, and
// OutcomeSuccess otherwise. Each participant of a propagated logout is reported as an EventLogoutPropagation.
func (idp *IdentityProvider) ServeSLO(w http.ResponseWriter, r *http.Request) {
	idp.serve(w, r, EventLogout, idp.serveSLO)
}

func (idp *IdentityProvider) serveSLO(w http.ResponseWriter, r *http.Request) {
	isResponse, err := isLogoutResponse(r)
	if err != nil {
		e := ErrMalformedRequest.WithDebugf("failed to parse logout message: %s", err).WithWrap(err)

		idp.observe(r, requestState{}.event(EventLogout, e))
		idp.writeHTTPError(w, r, e)

		return
	}

	if isResponse {
		idp.serveLogoutResponse(w, r)

		return
	}

	req, err := NewIdpLogoutRequest(idp, r)
	if err != nil {
		idp.observe(r, requestState{}.event(EventLogout, err))
		idp.writeHTTPError(w, r, err)

		return
	}

	if err := req.Validate(); err != nil {
		req.fail(w, err)

		return
	}

	provider := idp.Store.GetLogoutSessionProvider(requestContext(r))
	if provider == nil {
		req.fail(w, ErrServerError.WithDebug("cannot terminate session: the identity provider has no LogoutSessionProvider"))

		return
	}

	if req.Unsigned {
		req.serveUnsigned(w, r, provider)

		return
	}

	sessions, err := req.logoutSessions(r, provider)
	if err != nil {
		req.fail(w, ErrServerError.WithDebugf("cannot find sessions to terminate: %s", err).WithWrap(err))

		return
	}

	if _, _, _, err := idp.logoutProviders(requestContext(r)); err != nil || len(sessions) == 0 {
		// Without the providers of a propagated logout, or without a session to propagate, the sessions
		// are ended and the requester is answered at once.
		req.answer(w, idp.terminateSessions(w, r, provider, sessions, req.state()), nil)

		return
	}

	if err := idp.beginLogout(w, r, sessions, req.serviceProviderMetadata.EntityID, "", req.logoutOrigin()); err != nil {
		// The sessions are still ended, but the other participants were not told, so a Success is partial.
		req.answer(w, withPartialLogout(idp.terminateSessions(w, r, provider, sessions, req.state())),
			fmt.Errorf("cannot begin logout: %w", err))
	}
}

// serveUnsigned ends the session of the browser that sent an unsigned request, if the request names it, and
// answers the request. The other participants of the session are not logged out.
func (req *IdpLogoutRequest) serveUnsigned(w http.ResponseWriter, r *http.Request, provider LogoutSessionProvider) {
	browser, ok := provider.(BrowserLogoutSessionProvider)
	if !ok {
		req.fail(w, ErrServerError.WithDebug("cannot find the session of the browser: the LogoutSessionProvider is not a BrowserLogoutSessionProvider"))

		return
	}

	session, err := browser.GetBrowserLogoutSession(requestContext(r), r, req)
	if err != nil {
		req.fail(w, ErrServerError.WithDebugf("cannot find the session of the browser: %s", err).WithWrap(err))

		return
	}

	if session == nil {
		req.answer(w, Status{StatusCode: StatusCode{Value: StatusSuccess}}, nil)

		return
	}

	// A request that doesn't name the session of the browser is answered as one for a principal with no session, but
	// one that can't be compared with it is a failure, so that the requester isn't told that a live session ended.
	if err = req.MatchesSession(r, session); errors.Is(err, ErrCannotMatchSession) {
		req.fail(w, ErrServerError.WithDebugf("cannot match the session of the browser: %s", err).WithWrap(err))

		return
	} else if err != nil {
		req.answer(w, Status{StatusCode: StatusCode{Value: StatusSuccess}}, nil)

		return
	}

	others := req.otherParticipants(r, session)
	status := req.IDP.terminateSessions(w, r, provider, []*Session{session}, req.state())

	if others {
		req.answer(w, withPartialLogout(status), fmt.Errorf("%w: an unsigned request is not propagated", ErrPartialLogout))

		return
	}

	req.answer(w, status, nil)
}

// otherParticipants reports whether a service provider other than the requester may still be logged in to the
// session. It is so when the participants can't be loaded, and not so when they aren't tracked.
func (req *IdpLogoutRequest) otherParticipants(r *http.Request, session *Session) bool {
	provider := req.IDP.Store.GetSessionParticipantProvider(requestContext(r))
	if provider == nil {
		return false
	}

	participants, err := provider.SessionParticipants(requestContext(r), session)
	if err != nil {
		return true
	}

	return slices.ContainsFunc(participants, func(p SessionParticipant) bool {
		return p.ServiceProviderEntityID != req.serviceProviderMetadata.EntityID
	})
}

// Respondable reports whether a failure of the request may be answered with a LogoutResponse that says what
// failed. On the front channel that is once SLOEndpoint is set: the service provider was found, the signature
// of the request verified, and the endpoint for the response chosen from the metadata of the service provider.
// Until then the request must not be answered with a SAML response, but with an HTTP error, which has the
// HTTPStatus of the error, as IdpAuthnRequest.Respondable describes.
//
// On the SOAP binding the response goes back on the connection of the request, and SAMLBind §3.2.3.3 requires
// a SAML processing error to be answered with a status, so every request is answered. It is respondable once its
// signature is verified. Until then the answer has the status codes of the error and nothing else.
func (req *IdpLogoutRequest) Respondable() bool {
	if req.binding == SOAPBinding {
		return req.verifiedEl != nil
	}

	return req.sloEndpoint != nil
}

// state returns what is established of the request.
func (req *IdpLogoutRequest) state() requestState {
	state := requestState{respondable: req.Respondable(), verified: req.verifiedEl != nil}

	if isValidAuthnRequestID(req.Request.ID) {
		state.requestID = req.Request.ID
	}

	switch {
	case req.serviceProviderMetadata != nil:
		state.serviceProvider = req.serviceProviderMetadata.EntityID
	case req.Request.Issuer != nil:
		state.serviceProvider = req.Request.Issuer.Value
	}

	state.signingKeyID = req.signing.signedWith()

	return state
}

// fail answers a request that failed with err and reports the failure as the event of the operation. On the
// front channel a request that is not Respondable gets an HTTP error, and any other a LogoutResponse with the
// status of the error.
func (req *IdpLogoutRequest) fail(w http.ResponseWriter, err error) {
	idp, state := req.IDP, req.state()

	if req.binding != SOAPBinding && !state.respondable {
		idp.observe(req.HTTPRequest, state.event(EventLogout, err))
		idp.writeHTTPError(w, req.HTTPRequest, err)

		return
	}

	if writeErr := req.writeResponse(w, idp.status(req.HTTPRequest, err, state)); writeErr != nil {
		err = ErrServerError.WithDebugf("failed to write logout response: %s", writeErr).WithWrap(errors.Join(writeErr, err))
	}

	state.signingKeyID = req.signing.signedWith()

	idp.observe(req.HTTPRequest, state.event(EventLogout, err))
}

// answer writes the LogoutResponse with the status of a request that was acted on, and reports the outcome as
// the event of the operation. A status that is not a success is a failure, and a success with a second-level
// status, which is PartialLogout, is a warning: it is a result and not an error, so it is never a StatusError
// that is returned. The reason says why the outcome is not a success, if that is known.
func (req *IdpLogoutRequest) answer(w http.ResponseWriter, status Status, reason error) {
	event := logoutStatusEvent(req.state(), status, reason)

	if err := req.writeResponse(w, status); err != nil {
		event.Outcome = OutcomeFailure
		event.Err = ErrServerError.WithDebugf("failed to write logout response: %s", err).WithWrap(err)
	}

	event.SigningKeyID = req.signing.signedWith()

	req.IDP.observe(req.HTTPRequest, event)
}

// writeResponse is WriteResponse, which completes the HTTP request with a StatusInternalServerError, or a Server
// fault on the SOAP binding, if it fails. On the front channel nothing more is written once the page has started.
func (req *IdpLogoutRequest) writeResponse(w http.ResponseWriter, status Status) error {
	err := req.WriteResponse(w, status)

	switch {
	case err == nil:
	case req.binding == SOAPBinding:
		writeSOAPFault(w, &soapFault{Code: "Server", String: soapFaultStringProcessing})
	case errors.Is(err, ErrResponseNotBuilt):
		req.IDP.writeHTTPError(w, req.HTTPRequest, ErrServerError.WithDebugError(err))
	}

	return err
}

// logoutStatusEvent returns the EventLogout for a logout that ended with status: a failure if it is not a
// success, a warning if it is a success with a second-level status, and otherwise a success. The reason, or
// else what the status says, is the error of an event that is not a success.
func logoutStatusEvent(state requestState, status Status, reason error) Event {
	event := state.event(EventLogout, nil)

	switch {
	case status.StatusCode.Value != StatusSuccess:
		if reason == nil {
			reason = ErrServerError.WithDebug("the session was not ended")
		}

		event.Outcome = OutcomeFailure
	case status.StatusCode.StatusCode != nil:
		if reason == nil {
			reason = ErrPartialLogout
		}

		event.Outcome = OutcomeWarning
	default:
		return event
	}

	event.Err = ToStatusError(reason)

	return event
}

// logoutSessions returns the sessions that the request names, from provider. A request whose EncryptedID couldn't
// be decrypted names none: the provider is asked all the same, with the random NameID of the request, so that such
// a request takes as long as one which names nobody, and its answer is ignored.
func (req *IdpLogoutRequest) logoutSessions(r *http.Request, provider LogoutSessionProvider) ([]*Session, error) {
	sessions, err := provider.GetLogoutSessions(requestContext(r), r, req)
	if req.Unidentified {
		return nil, nil
	}

	return sessions, err
}

// identifyPrincipal assigns Request.NameID from the EncryptedID of the request, if it has one in place of the
// NameID (SAMLCore §3.7.1). It must only run once the signature is verified, as the EncryptedID is taken from the
// content that the signature covers and decrypted with the key of the identity provider: SAMLCore §6.2 has the
// requester encrypt and then sign, and errata E93 has the receiver require integrity protection before it
// processes encrypted data. The EncryptedID must be encrypted with algorithms that the identity provider allows.
//
// It returns an error for a request with no identifier, or with both. A request whose EncryptedID can't be
// decrypted is not an error: it is marked Unidentified and given a random NameID, and the reason is only reported to the Observer.
func (req *IdpLogoutRequest) identifyPrincipal() error {
	var (
		encryptedIDEl *etree.Element
		err           error
	)

	if req.verifiedEl != nil {
		if encryptedIDEl, err = findChild(req.verifiedEl, xmlutil.SAMLAssertionNamespace, "EncryptedID"); err != nil {
			return err
		}
	}

	if encryptedIDEl == nil {
		// BaseID is not supported, so these are the only ways to identify the principal.
		if req.Request.NameID == nil || req.Request.NameID.Value == "" {
			return errors.New("request has no NameID")
		}

		return nil
	}

	if req.Request.NameID != nil {
		return errors.New("request has both a NameID and an EncryptedID")
	}

	req.NameIDEncrypted = true

	decrypter, err := req.IDP.elementDecrypter(requestContext(req.HTTPRequest))
	if err == nil {
		req.Request.NameID, err = decrypter.decryptNameID(encryptedIDEl)
	}

	if err != nil {
		req.IDP.observe(req.HTTPRequest, req.state().warning(EventPrincipalUnidentified,
			ErrUnknownPrincipal.WithDebugf("cannot decrypt the EncryptedID of the logout request: %s", err).WithWrap(err)))

		// The stand-in is 256 bits from RandReader, so it is not the identifier of anyone.
		req.Unidentified = true
		req.Request.NameID = &NameID{
			Format: string(TransientNameIDFormat),
			Value:  base64.RawURLEncoding.EncodeToString(randomBytes(32)),
		}
	}

	return nil
}

// withPartialLogout returns status with a PartialLogout second-level status if it is a plain Success.
func withPartialLogout(status Status) Status {
	if status.StatusCode.Value == StatusSuccess && status.StatusCode.StatusCode == nil {
		status.StatusCode.StatusCode = &StatusCode{Value: StatusPartialLogout}
	}

	return status
}

// logoutOrigin returns the LogoutOrigin which a propagated logout answers the request with. It is only for a
// request on the front channel: one on the SOAP binding has no SLOEndpoint, and is answered on its own connection.
func (req *IdpLogoutRequest) logoutOrigin() *LogoutOrigin {
	return &LogoutOrigin{
		ServiceProviderEntityID:  req.serviceProviderMetadata.EntityID,
		RequestID:                req.Request.ID,
		SLOEndpoint:              *req.sloEndpoint,
		RelayState:               req.RelayState,
		IdentityProviderEntityID: req.IDP.entityID(requestContext(req.HTTPRequest)),
	}
}

// isLogoutResponse reports whether the message to the single logout service is a SAMLResponse, in the query of a
// GET or the form of a POST. The form is parsed with the limit that NewIdpLogoutRequest applies, and stays parsed
// for it or NewIdpLogoutResponse.
func isLogoutResponse(r *http.Request) (bool, error) {
	switch r.Method {
	case http.MethodGet:
		return r.URL.Query().Has("SAMLResponse"), nil
	case http.MethodPost:
		if r.Body != nil {
			r.Body = http.MaxBytesReader(nil, r.Body, maxAuthnRequestBodySize)
		}

		if err := r.ParseForm(); err != nil {
			return false, err
		}

		return r.PostForm.Has("SAMLResponse"), nil
	default:
		return false, nil
	}
}

// serveLogoutResponse handles a LogoutResponse from a participant of a logout, records its outcome and continues the
// logout. A response to the outstanding request that can't be verified marks the participant failed, as it may still
// be logged in. A response that can't be read, or is not to the outstanding request, is refused and changes nothing.
//
// The ID of a response is not recorded in the ReplayStore. A response only counts as the answer to the outstanding
// request, whose ID is unique and is no longer outstanding once the state is saved, which the LogoutStateProvider
// does atomically, so a replayed response is uncorrelated wherever it arrives. A response over SOAP is read from the
// connection that the identity provider opened, and can't be presented again (SAMLBind §3.2.4).
//
// A response that is refused is answered with an HTTP error, as there is nobody to send a SAML response to: it
// is itself a response. Each response is reported to the Observer as one EventLogoutPropagation, with the
// participant as its ServiceProvider once the response is correlated with it.
func (idp *IdentityProvider) serveLogoutResponse(w http.ResponseWriter, r *http.Request) {
	// The first is that of the response. Those of the participants that are logged out next come after it.
	completesOtherwise(requestContext(r), EventLogoutPropagation)

	refuse := func(err *StatusError) {
		idp.observe(r, requestState{}.event(EventLogoutPropagation, err))
		idp.writeHTTPError(w, r, err)
	}

	provider := idp.Store.GetLogoutStateProvider(requestContext(r))
	if provider == nil {
		refuse(ErrNotImplemented.WithHTTPStatus(http.StatusBadRequest).
			WithDebug("cannot handle logout response: the identity provider has no LogoutStateProvider"))

		return
	}

	resp, err := NewIdpLogoutResponse(idp, r)
	if err != nil {
		refuse(ErrMalformedRequest.WithDebugf("failed to parse logout response: %s", err).WithWrap(err))

		return
	}

	state, err := provider.LoadLogoutState(requestContext(r), resp.RelayState)

	switch {
	case errors.Is(err, os.ErrNotExist):
		refuse(ErrLogoutNotFound.WithDebug("cannot handle logout response: the logout is unknown"))

		return
	case err != nil:
		refuse(ErrServerError.WithDebugf("cannot load logout state: %s", err).WithWrap(err))

		return
	case !resp.Now.Before(state.ExpireTime):
		refuse(ErrLogoutNotFound.WithDebugf("cannot handle logout response: the logout expired at %s", state.ExpireTime))

		return
	case !state.outstanding():
		refuse(ErrLogoutNotFound.WithDebug("cannot handle logout response: the logout has no outstanding request"))

		return
	}

	// A stale or replayed response, such as one from an earlier participant, says nothing of any participant, which
	// is left outstanding.
	err = resp.Validate(state)
	if errors.Is(err, ErrLogoutResponseUncorrelated) {
		refuse(statusErrorOr(err, ErrLogoutResponseUncorrelated))

		return
	}

	if state.Parallel {
		idp.serveParallelLogoutResponse(w, r, provider, state, resp, err)

		return
	}

	participant := &state.Participants[resp.participant]

	if err != nil {
		participant.Outcome, participant.Reason, participant.RequestID = LogoutOutcomeFailed, err.Error(), ""

		idp.observeLogoutParticipant(r, state, participant, false, ErrInvalidResponse.WithDebugf("failed to validate logout response: %s", err).WithWrap(err))
	} else {
		resp.outcome(participant)

		idp.observeLogoutParticipant(r, state, participant, true, resp.statusError())
	}

	if err = idp.continueLogout(w, r, provider, state); err != nil {
		idp.writeContinueLogoutError(w, r, state, err)
	}
}

// terminateSessions ends each of the sessions, and returns the status of the LogoutResponse. A failure
// of one session doesn't stop the others from being ended, and is reported as an EventSessionTermination for the
// request in state.
func (idp *IdentityProvider) terminateSessions(w http.ResponseWriter, r *http.Request, provider LogoutSessionProvider, sessions []*Session, state requestState) Status {
	var failed, partial bool

	for _, session := range sessions {
		err := provider.TerminateSession(requestContext(r), w, r, session)

		switch {
		case err == nil:
		case errors.Is(err, ErrPartialLogout):
			partial = true
		default:
			idp.observe(r, state.warning(EventSessionTermination, ErrServerError.WithDebugf("cannot terminate session: %s", err).WithWrap(err)))

			failed = true
		}
	}

	switch {
	case failed:
		return Status{StatusCode: StatusCode{Value: StatusResponder}}
	case partial:
		return Status{StatusCode: StatusCode{Value: StatusSuccess, StatusCode: &StatusCode{Value: StatusPartialLogout}}}
	default:
		return Status{StatusCode: StatusCode{Value: StatusSuccess}}
	}
}

// NewIdpLogoutRequest returns a new IdpLogoutRequest for the given HTTP request to the single logout
// service. The error is ErrMalformedRequest, and such a request is never answered with a SAML response.
func NewIdpLogoutRequest(idp *IdentityProvider, r *http.Request) (*IdpLogoutRequest, error) {
	req, err := newIdpLogoutRequest(idp, r)
	if err != nil {
		return nil, ErrMalformedRequest.WithDebugf("failed to parse logout request: %s", err).WithWrap(err)
	}

	return req, nil
}

// newIdpLogoutRequest is NewIdpLogoutRequest with the errors of what it reads.
func newIdpLogoutRequest(idp *IdentityProvider, r *http.Request) (*IdpLogoutRequest, error) {
	req := &IdpLogoutRequest{
		IDP:         idp,
		HTTPRequest: r,
		Now:         idp.now(requestContext(r)),
	}

	var err error

	switch r.Method {
	case http.MethodGet:
		req.binding = HTTPRedirectBinding

		req.RequestBuffer, req.RelayState, req.RedirectQuery, err = readRedirectRequest(r.URL.RawQuery)
		if err != nil {
			return nil, err
		}
	case http.MethodPost:
		posted, err := readPostedMessage(r, "SAMLRequest")
		if err != nil {
			return nil, err
		}

		req.RequestBuffer, req.RelayState, req.SimpleSignature = posted.buf, posted.relayState, posted.signature
		req.binding = posted.binding()
	default:
		return nil, fmt.Errorf("method not allowed")
	}

	idp.traceReceived(r, req.binding, req.RequestBuffer)

	return req, nil
}

// Validate checks that the logout request is valid and signed by its service provider, and assigns
// the Request, ServiceProviderMetadata and SLOEndpoint properties. An EncryptedID is decrypted into
// Request.NameID, and the request is marked Unidentified if it can't be. On the SOAP binding the request must
// carry an enveloped signature, and SLOEndpoint is not assigned, as the response goes back on the
// connection of the request.
//
// The last check consumes the ID of the request in the ReplayStore of the identity provider (SAMLSec
// §6.1.2), so Validate returns nil once for a request, here or at any instance that shares the store:
// calling it again, or for a copy of the request, returns an error that wraps ErrReplayed and carries a
// Requester status with RequestDenied. A failure of the store is an error with a Responder status. Nothing
// is recorded for a request that fails any other check, so only a registered service provider can add to
// the store.
//
// The error is a StatusError, as for IdpAuthnRequest.Validate, and how it must be answered depends on whether
// the request is Respondable.
func (req *IdpLogoutRequest) Validate() error {
	// This code runs before any authentication, and the cost of the XML parsing below is
	// proportional to the size of the request.
	if err := checkAuthnRequestSize(req.RequestBuffer); err != nil {
		return ErrMalformedRequest.WithDebugError(err)
	}

	if err := xmlrv.Validate(req.RequestBuffer); err != nil {
		return ErrMalformedRequest.WithDebugError(err)
	}
	//nolint:gosec // G709: the size is limited and the XML validated above, as for an AuthnRequest, into a fixed type.
	if err := xml.Unmarshal(req.RequestBuffer, &req.Request); err != nil {
		return ErrMalformedRequest.WithDebugError(err)
	}

	if err := req.checkTrust(); err != nil {
		return ErrMalformedRequest.WithDebugError(err)
	}

	if req.binding == SOAPBinding {
		return req.validateSOAP()
	}

	serviceProviderID := req.Request.Issuer.Value

	serviceProvider, err := req.IDP.serviceProvider(req.HTTPRequest, serviceProviderID)
	if errors.Is(err, os.ErrNotExist) {
		return ErrUnknownServiceProvider.WithDebugf("cannot handle request from unknown service provider %s", untrustedValue(serviceProviderID)).WithWrap(err)
	} else if err != nil {
		return ErrServerError.WithDebugf("cannot find service provider %s: %v", untrustedValue(serviceProviderID), err).WithWrap(err)
	}

	req.serviceProviderMetadata = serviceProvider

	if err := req.verifySignature(); err != nil {
		return statusErrorOr(err, ErrInvalidSignature)
	}

	if err := req.identifyPrincipal(); err != nil {
		return statusErrorOr(err, ErrRequestDenied)
	}

	if err := req.getSLOEndpoint(); err != nil {
		return ErrNoResponseEndpoint.WithDebugError(err)
	}

	if err := req.checkRequestStage(); err != nil {
		return err
	}

	// Anyone can make an unsigned request, so it must not add to the store, and replaying one gains nothing.
	if req.Unsigned {
		return nil
	}

	return req.checkReplay()
}

// validateSOAP is the rest of Validate on the SOAP binding, after checkTrust: the service provider of the Issuer is
// authenticated by the enveloped signature or the transport, as verifySOAPRequester describes, and the content that
// is authenticated is checked.
func (req *IdpLogoutRequest) validateSOAP() error {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(req.RequestBuffer); err != nil {
		return ErrMalformedRequest.WithDebugError(err)
	}

	if doc.Root() == nil {
		return ErrMalformedRequest.WithDebug("request has no root element")
	}

	metadata, verified, err := req.IDP.verifySOAPRequester(req.HTTPRequest, doc.Root(), req.Request.Issuer.Value)
	if err != nil {
		return err
	}

	req.serviceProviderMetadata = metadata

	if err = req.useVerifiedRequest(verified); err != nil {
		return statusErrorOr(err, ErrInvalidSignature)
	}

	req.verifiedEl = verified

	if err = req.identifyPrincipal(); err != nil {
		return statusErrorOr(err, ErrRequestDenied)
	}

	if err := req.checkRequestStage(); err != nil {
		return err
	}

	return req.checkReplay()
}

// checkTrust makes the checks on the identity of the request that are needed before the service
// provider can be looked up. Nothing in the request is acted on before these pass, and no response is
// sent for a request that fails them.
func (req *IdpLogoutRequest) checkTrust() error {
	if !isValidAuthnRequestID(req.Request.ID) {
		// The value is not included: it is arbitrary text of a request that is not authenticated.
		return fmt.Errorf("invalid request ID")
	}

	if req.Request.Issuer == nil || req.Request.Issuer.Value == "" {
		return fmt.Errorf("request has no issuer")
	}

	// SAMLProfiles §4.4.4.1.
	return checkIssuerFormat("request", req.Request.Issuer)
}

// checkRequestStage makes the checks on the content of the request that are reported to the service
// provider as a SAML status. It must only run once the SLO endpoint has been resolved from metadata, or
// on the SOAP binding the requester verified, and on the content that the signature covers. The error
// is a StatusError.
func (req *IdpLogoutRequest) checkRequestStage() error {
	if err := versionError(req.Request.Version); err != nil {
		return err
	}

	if err := req.IDP.clockSkew(requestContext(req.HTTPRequest)).CheckIssueInstant("request", req.Request.IssueInstant.Time, req.Now, req.IDP.maxIssueDelay(requestContext(req.HTTPRequest))); err != nil {
		return ErrRequestNotCurrent.WithDebugError(err)
	}

	// SAML2Int SDP-G01 requires clock skew to be allowed for when a NotOnOrAfter is enforced.
	if req.Request.NotOnOrAfter != nil && req.IDP.clockSkew(requestContext(req.HTTPRequest)).PastValidity(req.Request.NotOnOrAfter.Time, req.Now) {
		return ErrRequestNotCurrent.WithDebugf("request expired at %s", *req.Request.NotOnOrAfter)
	}

	// The request must be signed, so SAMLBind §3.4.5.2 and §3.5.5.2 require the destination, and
	// verifySignature requires that it is present. SAMLBind §3.2 has no such requirement on SOAP, but a
	// Destination that is present must be this endpoint.
	destination := urlString(req.IDP.Config.GetLogoutURL(requestContext(req.HTTPRequest)))

	if req.binding == SOAPBinding {
		if req.Request.Destination == "" {
			return nil
		}

		destination = urlString(req.IDP.Config.GetSOAPLogoutURL(requestContext(req.HTTPRequest)))
	}

	// SAMLBind §3.4.5.2 and §3.5.5.2 only require the Destination of a signed message.
	if req.Unsigned && req.Request.Destination == "" {
		return nil
	}

	if req.Request.Destination != destination {
		return ErrDestinationMismatch.WithDebugf("expected destination to be %q, not %q", destination, untrustedValue(req.Request.Destination))
	}

	return nil
}

// verifySignature verifies the signature of the request, which is required unless acceptUnsigned allows a request
// with none, which is then marked Unsigned. A signature embedded in
// the message replaces Request with the content that it covers, for the reason given at
// IdpAuthnRequest.useVerifiedRequest.
func (req *IdpLogoutRequest) verifySignature() error {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(req.RequestBuffer); err != nil {
		return err
	}

	if doc.Root() == nil {
		return errors.New("request has no root element")
	}

	signatureEl, err := findChild(doc.Root(), "http://www.w3.org/2000/09/xmldsig#", "Signature")
	if err != nil {
		return err
	}

	detached := detachedSignature{redirectQuery: req.RedirectQuery, simple: req.SimpleSignature, message: req.RequestBuffer, relayState: req.RelayState}

	if !detached.present() && signatureEl == nil {
		return req.acceptUnsigned()
	}

	keys, err := serviceProviderSigningKeys(req.serviceProviderMetadata)
	if err != nil {
		return ErrServerError.WithDebugError(err)
	}

	if len(keys) == 0 {
		return errors.New("request is signed but the service provider has no signing key")
	}

	// A list that can't be used is a fault of the identity provider, and not of the requester.
	policy, err := req.IDP.signaturePolicy(requestContext(req.HTTPRequest), req.serviceProviderMetadata)
	if err != nil {
		return ErrServerError.WithDebugError(err)
	}

	if detached.present() {
		if err := detached.verify("SAMLRequest", keys, policy); err != nil {
			return fmt.Errorf("invalid request signature: %w", err)
		}

		// A signature in the query or the form covers the whole message.
		req.verifiedEl = doc.Root()
	}

	if signatureEl != nil {
		verified, err := sigverify.VerifyEnveloped(doc.Root(), keys, policy)
		if err != nil {
			return fmt.Errorf("invalid request signature: %w", err)
		}

		if err := req.useVerifiedRequest(verified); err != nil {
			return err
		}

		req.verifiedEl = verified
	}

	// SAMLBind §3.4.5.2 and §3.5.5.2 require this of a signed message. The value is checked against
	// the logout URL later, by checkRequestStage.
	if req.Request.Destination == "" {
		return errors.New("signed request has no destination")
	}

	return nil
}

// acceptUnsigned marks a request that has no signature as Unsigned, or returns ErrSignatureRequired unless the
// UnsignedLogoutPolicy accepts an unsigned request from its service provider and the LogoutSessionProvider can find
// the session of the browser.
func (req *IdpLogoutRequest) acceptUnsigned() error {
	ctx := requestContext(req.HTTPRequest)

	policy := req.IDP.Config.GetUnsignedLogoutPolicy(ctx)
	if policy == nil || !policy.AcceptUnsignedLogoutRequest(ctx, req.serviceProviderMetadata) {
		return ErrSignatureRequired.WithDebug("request is not signed")
	}

	if _, ok := req.IDP.Store.GetLogoutSessionProvider(ctx).(BrowserLogoutSessionProvider); !ok {
		return ErrSignatureRequired.WithDebug("request is not signed, and the LogoutSessionProvider can't find the session of the browser")
	}

	req.Unsigned = true

	return nil
}

// useVerifiedRequest replaces Request with the content that the signature covers, and repeats the
// trust checks that were made on the original, as IdpAuthnRequest.useVerifiedRequest does.
func (req *IdpLogoutRequest) useVerifiedRequest(verified *etree.Element) error {
	serviceProviderID := req.Request.Issuer.Value

	req.Request = LogoutRequest{}
	if err := unmarshalElement(verified, &req.Request); err != nil {
		return err
	}

	if err := req.checkTrust(); err != nil {
		return err
	}

	if req.Request.Issuer.Value != serviceProviderID {
		return errors.New("signed request has a different issuer")
	}

	return nil
}

// getSLOEndpoint finds the endpoint to deliver the response to. It prefers the binding of the request,
// and otherwise HTTP-Redirect, then HTTP-POST and then HTTP-POST-SimpleSign, which are the only bindings supported.
//
// An endpoint whose response location is insecure, as described by
// IdentityProviderConfig.AllowInsecureServiceProviderEndpoints, is skipped. If no other endpoint remains it
// returns an error which wraps ErrInsecureEndpoint, so the request is refused before the session is
// ended or a response is made.
func (req *IdpLogoutRequest) getSLOEndpoint() error {
	var insecure error

	for _, binding := range []string{req.binding, HTTPRedirectBinding, HTTPPostBinding, HTTPPostSimpleSignBinding} {
		for _, descriptor := range req.serviceProviderMetadata.SPSSODescriptors {
			for _, endpoint := range descriptor.SingleLogoutServices {
				if endpoint.Binding != binding {
					continue
				}

				if err := req.IDP.CheckServiceProviderEndpoint(requestContext(req.HTTPRequest), endpointResponseLocation(endpoint)); err != nil {
					insecure = err
					continue
				}

				req.sloEndpoint = &endpoint

				return nil
			}
		}
	}

	if insecure != nil {
		return fmt.Errorf("service provider %s has no secure SingleLogoutService: %w", req.serviceProviderMetadata.EntityID, insecure)
	}

	return fmt.Errorf("service provider %s has no SingleLogoutService with a supported binding", req.serviceProviderMetadata.EntityID)
}

// responseLocation returns the location of SLOEndpoint which receives responses.
func (req *IdpLogoutRequest) responseLocation() string {
	return endpointResponseLocation(*req.sloEndpoint)
}

// endpointResponseLocation returns the location of endpoint which receives responses, SAMLMeta §2.2.2.
func endpointResponseLocation(endpoint Endpoint) string {
	if endpoint.ResponseLocation != "" {
		return endpoint.ResponseLocation
	}

	return endpoint.Location
}

// MakeResponse returns the unsigned LogoutResponse to the request with the given status. It has no
// Destination when there is no SLOEndpoint, as on the SOAP binding, and no InResponseTo when the ID of
// the request is not valid.
func (req *IdpLogoutRequest) MakeResponse(status Status) *LogoutResponse {
	response := &LogoutResponse{
		ID:           fmt.Sprintf("id-%x", randomBytes(20)),
		Version:      "2.0",
		IssueInstant: RelaxedTime{Time: req.Now},
		Issuer: &Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  req.IDP.entityID(requestContext(req.HTTPRequest)),
		},
		Status: status,
	}

	if isValidAuthnRequestID(req.Request.ID) {
		response.InResponseTo = req.Request.ID
	}

	if req.sloEndpoint != nil {
		response.Destination = req.responseLocation()
	}

	return response
}

// WriteResponse writes a signed LogoutResponse with the given status to the SLOEndpoint, which
// Validate assigns. On the HTTP-Redirect binding the signature is in the query, as SAMLBind §3.4.4.1
// requires, and on the HTTP-POST binding it is enveloped, in the form that the MessageFormWriter or
// ResponseFormTemplate writes. On the HTTP-POST-SimpleSign binding there is one in the form as well as the enveloped
// one. A request on the SOAP binding is answered on w in a SOAP envelope, with an enveloped signature.
//
// It returns an error, before anything is signed or written, if SLOEndpoint is not set on a binding other than SOAP,
// such as because Validate was not called or failed, or if it has another binding than those. An error wraps
// ErrResponseNotBuilt if nothing was written, so that the request can still be answered with an HTTP error.
func (req *IdpLogoutRequest) WriteResponse(w http.ResponseWriter, status Status) error {
	if req.binding != SOAPBinding {
		if req.sloEndpoint == nil {
			return fmt.Errorf("%w: the request has no single logout service endpoint: call Validate first", ErrResponseNotBuilt)
		}

		if binding := req.sloEndpoint.Binding; binding != HTTPRedirectBinding && binding != HTTPPostBinding && binding != HTTPPostSimpleSignBinding {
			return fmt.Errorf("%w: unsupported binding %s", ErrResponseNotBuilt, binding)
		}
	}

	response := req.MakeResponse(status)

	signingContext, err := req.IDP.exchangeSigningContext(req.HTTPRequest, req.serviceProviderMetadata, exchangeOf(&req.signing))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrResponseNotBuilt, err)
	}

	if req.binding == SOAPBinding {
		el, err := signMessageEnveloped(signingContext, response)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrResponseNotBuilt, err)
		}

		return req.IDP.writeTracedSOAPResponse(w, req.HTTPRequest, traceEntityID(req.serviceProviderMetadata), el, nil)
	}

	if req.sloEndpoint.Binding == HTTPRedirectBinding {
		el := response.Element()

		u, err := redirectURLWithContext(response.Destination, "SAMLResponse", el, req.RelayState, signingContext)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrResponseNotBuilt, err)
		}

		req.IDP.traceSent(req.HTTPRequest, HTTPRedirectBinding, traceEntityID(req.serviceProviderMetadata), el, nil)

		setNoCacheHeaders(w)
		http.Redirect(w, req.HTTPRequest, u.String(), http.StatusFound) //nolint:gosec // G710: the location is from the service provider metadata, not the request.

		return nil
	}

	el, err := signMessageEnveloped(signingContext, response)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrResponseNotBuilt, err)
	}

	return req.IDP.writeResponseForm(w, req.HTTPRequest, traceEntityID(req.serviceProviderMetadata), signingContext, req.sloEndpoint.Binding, response.Destination, req.RelayState, el)
}
