// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlutil"
)

// httpClient returns a client which follows no redirects: a copy of HTTPClient, with the 10 second timeout if its
// Timeout is 0, or a client with the 10 second timeout.
//
// ASVS v5.0.0-13.2.6, v5.0.0-15.3.2, v5.0.0-12.3.2: a request has a timeout and follows no redirect, and the
// certificate of the server is validated unless the transport of Config.HTTPClient is set not to.
func (idp *Provider) httpClient(ctx context.Context) *http.Client {
	client := &http.Client{}

	if idp.Config.GetHTTPClient(ctx) != nil {
		*client = *idp.Config.GetHTTPClient(ctx)
	}

	if client.Timeout == 0 {
		client.Timeout = defaultHTTPClientTimeout
	}

	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	return client
}

// soapLogoutExchange is the LogoutRequest to one participant of a logout over SOAP, and its answer.
type soapLogoutExchange struct {
	// participant is the index of the participant in LogoutState.Participants, and request is the request of the
	// logout with the context of the participant, which logoutTarget gave with metadata and endpoint.
	participant int
	request     *http.Request
	metadata    *saml.EntityDescriptor
	endpoint    *saml.Endpoint

	// requestID and el are the ID and the signed element of the request.
	requestID string
	el        *etree.Element

	// message, overTLS and err are what postSOAPMessage returned, and received is when it did. They must only be read
	// once done is closed.
	message  []byte
	overTLS  bool
	err      error
	received time.Time
	done     chan struct{}
}

// sendSOAPLogoutRequests logs the participants of the exchanges, which have a participant, request, metadata and
// endpoint, out over SOAP and records the Outcome and Reason of each. Each request is made, signed and sent in the
// context of the request of its exchange. A participant whose NameID must be encrypted and can't be is
// Skipped. It leaves none of them with an outstanding request.
//
// The requests are sent at the same time, so that each participant is contacted whatever becomes of the others, as
// SAMLCore §3.7.3.2 says the session authority should, and so that the timeout of HTTPClient bounds them together.
// Only the exchange of messages is concurrent: the requests are made and signed beforehand, and the answers are
// validated and reported in the order of the exchanges, so nothing that the application provides is called
// concurrently but HTTPClient.
//
// The exchanges are not cancelled with r: the sessions are already ended and the participant records consumed, so a
// participant abandoned because the client went away could never be retried.
func (idp *Provider) sendSOAPLogoutRequests(r *http.Request, state *LogoutState, exchanges []*soapLogoutExchange) {
	r = r.WithContext(context.WithoutCancel(r.Context()))

	sent := make([]*soapLogoutExchange, 0, len(exchanges))

	for _, exchange := range exchanges {
		exchange.request = exchange.request.WithContext(context.WithoutCancel(exchange.request.Context()))

		if idp.prepareSOAPLogoutRequest(r, state, exchange) {
			sent = append(sent, exchange)
		}
	}

	for _, exchange := range sent {
		exchange.done = make(chan struct{})

		// MISS ASVS v5.0.0-16.5.4: a last resort handler should catch every panic. One here, such as of the transport
		// of HTTPClient or of the MessageObserver, is not recovered and ends the process, as [net/http] only recovers
		// those of its own goroutines.
		go func() {
			defer close(exchange.done)

			exchange.message, exchange.overTLS, exchange.err = idp.postSOAPMessage(exchange.request, exchange.metadata.EntityID, exchange.endpoint.Location, exchange.el, "logout")
			exchange.received = idp.now(samlcore.RequestContext(exchange.request))
		}()
	}

	for _, exchange := range sent {
		<-exchange.done

		// ASVS v5.0.0-16.5.2: a service provider that can't be reached only fails its own logout, and the others are
		// logged out all the same.
		resp, err := idp.finishSOAPLogoutRequest(r, state, exchange)
		if err != nil {
			idp.failSOAPLogoutRequest(r, state, exchange, err)

			continue
		}

		idp.observeLogoutParticipant(r, state, &state.Participants[exchange.participant], true, resp.statusError())
	}

	for _, exchange := range exchanges {
		state.Participants[exchange.participant].RequestID = ""
	}
}

// prepareSOAPLogoutRequest makes and signs the request of exchange, and reports whether it can be sent. If not, the
// Outcome of the participant is recorded.
func (idp *Provider) prepareSOAPLogoutRequest(r *http.Request, state *LogoutState, exchange *soapLogoutExchange) bool {
	participant := &state.Participants[exchange.participant]

	request, err := idp.makeLogoutRequest(exchange.request, state, participant, exchange.metadata, exchange.endpoint)
	if err != nil {
		idp.skipLogoutParticipant(r, state, participant, err)

		return false
	}

	// ASVS v5.0.0-4.1.5: the request is signed, whatever protection the transport gives it.
	signingContext, err := idp.signingContextFor(exchange.request, exchange.metadata)
	if err != nil {
		idp.failSOAPLogoutRequest(r, state, exchange, fmt.Errorf("cannot sign the logout request: %w", err))

		return false
	}

	if exchange.el, err = samlcore.SignMessageEnveloped(signingContext, request); err != nil {
		idp.failSOAPLogoutRequest(r, state, exchange, fmt.Errorf("cannot sign the logout request: %w", err))

		return false
	}

	exchange.requestID = request.ID

	return true
}

// finishSOAPLogoutRequest validates the LogoutResponse that exchange was answered with against its request, records
// the outcome of the participant, and returns the response.
func (idp *Provider) finishSOAPLogoutRequest(r *http.Request, state *LogoutState, exchange *soapLogoutExchange) (*LogoutResponse, error) {
	if exchange.err != nil {
		return nil, exchange.err
	}

	// Validate correlates the response with the outstanding request of the participant.
	state.Participants[exchange.participant].RequestID = exchange.requestID

	resp := newSOAPLogoutResponse(idp, r, exchange.message, exchange.overTLS)
	// It may have waited for the answers of the participants before it.
	resp.Now = exchange.received

	if err := resp.Validate(state); err != nil {
		return nil, fmt.Errorf("invalid logout response: %w", err)
	}

	resp.outcome(&state.Participants[resp.participant])

	return resp, nil
}

// failSOAPLogoutRequest marks the participant of exchange Failed with err as Reason, and reports it.
func (idp *Provider) failSOAPLogoutRequest(r *http.Request, state *LogoutState, exchange *soapLogoutExchange, err error) {
	participant := &state.Participants[exchange.participant]
	participant.Outcome, participant.Reason = saml.LogoutOutcomeFailed, err.Error()

	idp.observeLogoutParticipant(r, state, participant, false,
		saml.ErrInvalidResponse.WithDebugf("failed to log the session participant out over SOAP: %s", err).WithWrap(err))
}

// postSOAPMessage posts the signed message el to location of the service provider in a SOAP envelope with HTTPClient,
// and returns the message of the answer, serialized standalone, and whether it came back over TLS. The location must
// be an endpoint from metadata which passed CheckServiceProviderBackChannelEndpoint. kind names the protocol in the
// errors, such as logout. The MessageObserver is shown both messages.
func (idp *Provider) postSOAPMessage(r *http.Request, serviceProvider, location string, el *etree.Element, kind string) ([]byte, bool, error) {
	idp.traceSent(r, saml.SOAPBinding, serviceProvider, el, nil)

	buf, err := xmlutil.NewSOAPMessage(nil, el).WriteToBytes()
	if err != nil {
		return nil, false, fmt.Errorf("cannot serialize the %s request: %w", kind, err)
	}

	// ASVS v5.0.0-15.2.2: the answer is limited in size, so that a service provider can't exhaust the server.
	body, overTLS, err := samlcore.PostSOAP(r.Context(), idp.httpClient(samlcore.RequestContext(r)), location, buf, samlcore.SoapMaxMessageSize)
	if err != nil {
		return nil, false, fmt.Errorf("the %s request failed: %w", kind, err)
	}

	message, err := soapResponseMessage(body, kind)
	if err != nil {
		return nil, false, err
	}

	idp.traceReceived(r, saml.SOAPBinding, message)

	return message, overTLS, nil
}

// soapResponseMessage returns the message in the SOAP envelope of a response, serialized standalone, or the error of
// soapAnswerMessage. kind names the protocol in the errors.
func soapResponseMessage(body []byte, kind string) ([]byte, error) {
	message, err := samlcore.SoapAnswerMessage(body)
	if err != nil {
		return nil, fmt.Errorf("invalid %s response: %w", kind, err)
	}

	doc := etreeutils.NewDocumentWithRoot(message)

	buf, err := doc.WriteToBytes()
	if err != nil {
		return nil, fmt.Errorf("cannot serialize the %s response: %w", kind, err)
	}

	return buf, nil
}

// ServeSOAPLogout handles a SAML LogoutRequest from a service provider on the SOAP binding, at SOAPLogoutURL, and
// answers on the same connection with a signed LogoutResponse in a SOAP envelope. The request must carry an enveloped
// signature by its issuer, as SAMLProfiles §4.4.4.1 requires it to be authenticated, unless it has none and the
// SOAPRequesterAuthenticator authenticates its issuer by the binding, which §4.4.4.1 also allows. The session at the
// identity provider is ended by the LogoutSessionProvider, which is required; headers that TerminateSession sets are
// discarded, as there is no browser to receive them.
//
// If there is also a SessionParticipantProvider, the session is ended and then every other
// participant of it is sent a LogoutRequest over SOAP in turn, before the requester is answered (SAMLProfiles
// §4.4.3.2). There is no browser to send to a participant on another binding, so it is skipped. The answer is
// Responder if the session was not ended, and otherwise Success, with a PartialLogout second-level status if any
// participant was skipped or not logged out, or if the participants could not be read.
//
// Every SAML message gets a LogoutResponse: one that is not a LogoutRequest gets Requester/RequestUnsupported, one that
// can't be verified gets Requester/RequestDenied, and one that is verified but expired, for another destination or of
// another version gets the matching error status, as does a replay of a request that was already verified, which is
// Requester/RequestDenied (SAMLSec §6.1.2). Its session is not ended. A request that is not a POST gets
// StatusMethodNotAllowed, one that is not a SOAP 1.1 envelope gets a Client fault, and a failure to sign or write the
// response gets a Server fault. This is the rule of SAMLBind §3.2.3.3: a fault is for an error of SOAP, and a SAML
// processing error is a status in a response. A request whose sender is not verified gets the status codes of its error
// and nothing else, as LogoutRequest.Respondable describes.
//
// Each request is reported to the Observer as one EventLogout, as for ServeSLO.
func (idp *Provider) ServeSOAPLogout(w http.ResponseWriter, r *http.Request) {
	idp.serve(w, r, saml.EventLogout, idp.serveSOAPLogout)
}

func (idp *Provider) serveSOAPLogout(w http.ResponseWriter, r *http.Request) {
	soap, ok := idp.receiveSOAPRequest(w, r, saml.EventLogout)
	if !ok {
		return
	}

	req := newSOAPLogoutRequest(idp, r, soap)

	// ASVS v5.0.0-9.2.2: a message of another type than the service is for is refused.
	if soap.Message.Tag != "LogoutRequest" || soap.Message.NamespaceURI() != xmlutil.SAMLProtocolNS {
		// MakeResponse answers it only if the ID is valid.
		req.Request.ID = soap.Message.SelectAttrValue("ID", "")

		req.fail(w, saml.ErrRequestUnsupported.WithDebug("failed to handle SOAP logout request: the message is not a LogoutRequest"))

		return
	}

	if err := req.Validate(); err != nil {
		req.fail(w, err)

		return
	}

	status, reason := idp.soapLogoutStatus(r, req)

	req.answer(w, status, reason)
}

// soapLogoutStatus ends the sessions that the verified req names, and returns the status of its LogoutResponse,
// with the reason for one that is not a plain success if it is known. If there is a
// SessionParticipantProvider, the other participants of the sessions are first logged out over SOAP; the state of
// that logout is never saved.
func (idp *Provider) soapLogoutStatus(r *http.Request, req *LogoutRequest) (saml.Status, error) {
	provider := idp.Store.GetLogoutSessionProvider(samlcore.RequestContext(r))
	if provider == nil {
		return saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusResponder}},
			saml.ErrServerError.WithDebug("cannot terminate session: the identity provider has no LogoutSessionProvider")
	}

	sessions, err := req.logoutSessions(r, provider)
	if err != nil {
		return saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusResponder}},
			saml.ErrServerError.WithDebugf("cannot find sessions to terminate: %s", err).WithWrap(err)
	}

	w := &discardResponseWriter{header: http.Header{}}

	if idp.Store.GetSessionParticipantProvider(samlcore.RequestContext(r)) == nil || len(sessions) == 0 {
		return idp.terminateSessions(w, r, provider, sessions, req.state()), nil
	}

	participants, err := closeSessionParticipants(r, idp.Store.GetSessionParticipantProvider(samlcore.RequestContext(r)), sessions)
	if err != nil {
		// The sessions are still ended, but the other participants were not told, so a Success is partial.
		return withPartialLogout(idp.terminateSessions(w, r, provider, sessions, req.state())), fmt.Errorf("cannot begin logout: %w", err)
	}

	state := newLogoutState(samlcore.RequestContext(r), idp, participants, req.serviceProviderMetadata.EntityID)

	idp.terminateLogoutSessions(w, r, provider, sessions, state, req.state())
	idp.backChannelLogout(r, state)

	return state.status(), nil
}

// BackChannelLogout logs every participant of the sessions out over SOAP, without a browser, for an application which
// ends a session that no request is about, such as one that has expired or that an administrator ended. This is the
// logout that SAMLProfiles §4.4.3.2 lets the identity provider initiate, and SAMLCore §3.7.3.2 for reasons other than
// a LogoutRequest, propagated on the synchronous binding of SAMLProfiles §4.4.3.3 and SAMLBind §3.2.
//
// The participants of the sessions are closed and read through the SessionParticipantProvider, which is required, so
// that no assertion is issued for them that the logout won't reach. Each service provider and NameID is then sent a
// signed LogoutRequest at a SingleLogoutService of its metadata on the SOAP binding, as ServeSOAPLogout does, and the
// LogoutResponse it answers with is verified. A participant that has no such service, whose metadata can't be found or
// whose NameID can't be encrypted to it is Skipped, as it can't be reached without a browser. The requests are not
// cancelled with ctx, as the participants are already closed, but HTTPClient bounds them. Each participant is reached
// in the context that Config.LogoutContext derives for it from ctx, in which the request that hooks are given is made,
// and is Skipped as there if the identity provider has another entity ID in it.
//
// It ends no session and calls no LogoutSessionProvider, and saves no LogoutState: the state that it returns only
// records the Outcome and Reason of each participant, and SessionTerminated is not set. A participant that was not
// logged out can be tried again with BackChannelLogoutParticipant. The logout is reported to the Observer as one
// EventLogout, with a PartialLogout warning if any participant was not logged out, after an EventLogoutPropagation for
// each participant.
//
// It returns an error, having sent nothing, if there is no SessionParticipantProvider. If the participants of a
// session can't be read it still logs out those of the sessions before it, whose participants are already closed and
// can't be read again, and returns their state with the error; the state is nil if there were none.
//
// ASVS v5.0.0-7.4.5, v5.0.0-7.6.1: an administrator who ends the sessions of a user can have the service providers of
// those sessions end theirs.
func (idp *Provider) BackChannelLogout(ctx context.Context, sessions []*saml.Session) (*LogoutState, error) {
	provider := idp.Store.GetSessionParticipantProvider(ctx)
	if provider == nil {
		return nil, errors.New("the identity provider has no SessionParticipantProvider")
	}

	r, err := idp.ownRequest(ctx)
	if err != nil {
		return nil, err
	}

	participants, err := closeSessionParticipants(r, provider, sessions)
	if err != nil && len(participants) == 0 {
		return nil, err
	}

	state := newLogoutState(ctx, idp, participants, "")

	idp.reportedBackChannelLogout(r, state)

	return state, err
}

// BackChannelLogoutParticipant sends participant, such as one that BackChannelLogout did not log out, a new
// LogoutRequest over SOAP, as BackChannelLogout does, and returns it with the Outcome and Reason of that request. Its
// NameID, NameIDEncrypted and SessionIndexes are sent as they are, whatever its Outcome, Reason and RequestID were. The
// request expires after LogoutStateLifetime, or at the NotOnOrAfter of the participant if that is later, as the
// requests of a logout do. Nothing is closed, ended or saved, and the logout is reported to the Observer as
// BackChannelLogout reports one.
func (idp *Provider) BackChannelLogoutParticipant(ctx context.Context, participant LogoutParticipant) LogoutParticipant {
	participant.Outcome, participant.Reason, participant.RequestID = saml.LogoutOutcomePending, "", ""

	state := newLogoutState(ctx, idp, nil, "")
	state.Participants = []LogoutParticipant{participant}

	r, err := idp.ownRequest(ctx)
	if err != nil {
		r = (&http.Request{Method: http.MethodGet, Header: http.Header{}}).WithContext(ctx)

		idp.skipLogoutParticipant(r, state, &state.Participants[0], err)
	}

	idp.reportedBackChannelLogout(r, state)

	return state.Participants[0]
}

// reportedBackChannelLogout is backChannelLogout of a logout that the identity provider initiated, which it reports
// as an EventLogout once every participant has an outcome.
func (idp *Provider) reportedBackChannelLogout(r *http.Request, state *LogoutState) {
	idp.backChannelLogout(r, state)

	status := saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}
	if !state.propagated() {
		status.StatusCode.StatusCode = &saml.StatusCode{Value: saml.StatusPartialLogout}
	}

	idp.observe(r, logoutStatusEvent(state.requestState(), status, nil))
}

// backChannelLogout logs every pending participant of state out over SOAP, each in the context that logoutTarget
// gives for it; one without a usable SOAP endpoint, whose metadata can't be found, or whose context can't be had, is
// Skipped. It is not cancelled with r, for the reason given at
// sendSOAPLogoutRequests.
func (idp *Provider) backChannelLogout(r *http.Request, state *LogoutState) {
	r = r.WithContext(context.WithoutCancel(r.Context()))

	var exchanges []*soapLogoutExchange

	for i := range state.Participants {
		participant := &state.Participants[i]

		if participant.Outcome != saml.LogoutOutcomePending {
			continue
		}

		peer, metadata, endpoint, err := idp.logoutTarget(r, participant, backChannelLogoutBindings...)
		if err != nil {
			idp.skipLogoutParticipant(r, state, participant, err)

			continue
		}

		exchanges = append(exchanges, &soapLogoutExchange{participant: i, request: peer, metadata: metadata, endpoint: endpoint})
	}

	idp.sendSOAPLogoutRequests(r, state, exchanges)
}

// newSOAPLogoutRequest returns the LogoutRequest for the message of a SOAP request.
func newSOAPLogoutRequest(idp *Provider, r *http.Request, soap *samlcore.SoapRequest) *LogoutRequest {
	return &LogoutRequest{
		IDP:           idp,
		HTTPRequest:   r,
		RequestBuffer: soap.Body,
		Now:           idp.now(samlcore.RequestContext(r)),
		binding:       saml.SOAPBinding,
	}
}

// discardResponseWriter is handed to TerminateSession on the back channel: headers set on it are dropped.
type discardResponseWriter struct{ header http.Header }

// Header implements [http.ResponseWriter].
func (w *discardResponseWriter) Header() http.Header {
	return w.header
}

// Write implements [http.ResponseWriter], and discards b.
func (w *discardResponseWriter) Write(b []byte) (int, error) {
	return len(b), nil
}

// WriteHeader implements [http.ResponseWriter], and does nothing.
func (w *discardResponseWriter) WriteHeader(int) {}
