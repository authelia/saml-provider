package saml

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig/etreeutils"
)

// samlProtocolNS is the namespace of the SAML protocol messages.
const samlProtocolNS = "urn:oasis:names:tc:SAML:2.0:protocol"

// defaultHTTPClientTimeout is the timeout of the client that httpClient returns when HTTPClient is not set.
const defaultHTTPClientTimeout = 10 * time.Second

// httpClient returns a client which follows no redirects: a copy of HTTPClient, with the 10 second timeout if its
// Timeout is 0, or a client with the 10 second timeout.
func (idp *IdentityProvider) httpClient(ctx context.Context) *http.Client {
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
	// participant is the index of the participant in LogoutState.Participants.
	participant int
	metadata    *EntityDescriptor
	endpoint    *Endpoint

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

// sendSOAPLogoutRequests logs the participants of the exchanges, which have a participant, metadata and endpoint, out
// over SOAP and records the Outcome and Reason of each. A participant whose NameID must be encrypted and can't be is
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
func (idp *IdentityProvider) sendSOAPLogoutRequests(r *http.Request, state *LogoutState, exchanges []*soapLogoutExchange) {
	r = r.WithContext(context.WithoutCancel(r.Context()))

	sent := make([]*soapLogoutExchange, 0, len(exchanges))

	for _, exchange := range exchanges {
		if idp.prepareSOAPLogoutRequest(r, state, exchange) {
			sent = append(sent, exchange)
		}
	}

	for _, exchange := range sent {
		exchange.done = make(chan struct{})

		go func() {
			defer close(exchange.done)

			exchange.message, exchange.overTLS, exchange.err = idp.postSOAPMessage(r, exchange.metadata.EntityID, exchange.endpoint.Location, exchange.el, "logout")
			exchange.received = idp.now(requestContext(r))
		}()
	}

	for _, exchange := range sent {
		<-exchange.done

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
func (idp *IdentityProvider) prepareSOAPLogoutRequest(r *http.Request, state *LogoutState, exchange *soapLogoutExchange) bool {
	participant := &state.Participants[exchange.participant]

	request, err := idp.makeLogoutRequest(r, state, participant, exchange.metadata, exchange.endpoint)
	if err != nil {
		idp.skipLogoutParticipant(r, state, participant, err)

		return false
	}

	signingContext, err := idp.signingContextFor(r, exchange.metadata)
	if err != nil {
		idp.failSOAPLogoutRequest(r, state, exchange, fmt.Errorf("cannot sign the logout request: %w", err))

		return false
	}

	if exchange.el, err = signLogoutRequestEnveloped(signingContext, request); err != nil {
		idp.failSOAPLogoutRequest(r, state, exchange, fmt.Errorf("cannot sign the logout request: %w", err))

		return false
	}

	exchange.requestID = request.ID

	return true
}

// finishSOAPLogoutRequest validates the LogoutResponse that exchange was answered with against its request, records
// the outcome of the participant, and returns the response.
func (idp *IdentityProvider) finishSOAPLogoutRequest(r *http.Request, state *LogoutState, exchange *soapLogoutExchange) (*IdpLogoutResponse, error) {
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
func (idp *IdentityProvider) failSOAPLogoutRequest(r *http.Request, state *LogoutState, exchange *soapLogoutExchange, err error) {
	participant := &state.Participants[exchange.participant]
	participant.Outcome, participant.Reason = LogoutOutcomeFailed, err.Error()

	idp.observeLogoutParticipant(r, state, participant, false,
		ErrInvalidResponse.WithDebugf("failed to log the session participant out over SOAP: %s", err).WithWrap(err))
}

// postSOAPMessage posts the signed message el to location of the service provider in a SOAP envelope with HTTPClient,
// and returns the message of the answer, serialized standalone, and whether it came back over TLS. The location must
// be an endpoint from metadata which passed CheckServiceProviderBackChannelEndpoint. kind names the protocol in the
// errors, such as logout. The MessageObserver is shown both messages.
func (idp *IdentityProvider) postSOAPMessage(r *http.Request, serviceProvider, location string, el *etree.Element, kind string) ([]byte, bool, error) {
	idp.traceSent(r, SOAPBinding, serviceProvider, el, nil)

	doc, envelope := newSOAPEnvelope()
	envelope.CreateElement("soapenv:Body").AddChild(el)

	buf, err := doc.WriteToBytes()
	if err != nil {
		return nil, false, fmt.Errorf("cannot serialize the %s request: %w", kind, err)
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, location, bytes.NewReader(buf))
	if err != nil {
		return nil, false, fmt.Errorf("cannot make the %s request: %w", kind, err)
	}

	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	// SOAP 1.1 §6.1.1 makes the value a quoted string.
	req.Header.Set("SOAPAction", `"`+soapActionSAML+`"`)

	res, err := idp.httpClient(requestContext(r)).Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("cannot send the %s request: %w", kind, err)
	}

	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("the service provider answered with HTTP status %d", res.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(res.Body, soapMaxMessageSize+1))
	if err != nil {
		return nil, false, fmt.Errorf("cannot read the %s response: %w", kind, err)
	}

	if len(body) > soapMaxMessageSize {
		return nil, false, fmt.Errorf("the %s response is larger than %d bytes", kind, soapMaxMessageSize)
	}

	message, err := soapResponseMessage(body, kind)
	if err != nil {
		return nil, false, err
	}

	idp.traceReceived(r, SOAPBinding, message)

	return message, res.TLS != nil, nil
}

// soapResponseMessage returns the message in the SOAP envelope of a response, serialized standalone, or an error if
// the envelope is invalid or carries a Fault. kind names the protocol in the errors.
func soapResponseMessage(body []byte, kind string) ([]byte, error) {
	_, _, message, err := parseSOAPEnvelope(body)
	if err != nil {
		return nil, fmt.Errorf("invalid %s response envelope: %w", kind, err)
	}

	if message.Tag == "Fault" && message.NamespaceURI() == soapEnvelopeNS {
		return nil, errors.New("the service provider answered with a SOAP fault")
	}

	doc := etreeutils.NewDocumentWithRoot(message)

	buf, err := doc.WriteToBytes()
	if err != nil {
		return nil, fmt.Errorf("cannot serialize the %s response: %w", kind, err)
	}

	return buf, nil
}

// ServeSOAPLogout handles a SAML LogoutRequest from a service provider on the SOAP binding, at SOAPLogoutURL, and
// answers on the same connection with a signed LogoutResponse in a SOAP envelope. The request must carry an
// enveloped signature by its issuer, as SAMLProfiles §4.4.4.1 requires it to be authenticated. The session at the
// identity provider is ended by the LogoutSessionProvider, which is required; headers that
// TerminateSession sets are discarded, as there is no browser to receive them.
//
// If there is also a SessionParticipantProvider, the session is ended and then every other
// participant of it is sent a LogoutRequest over SOAP in turn, before the requester is answered (SAMLProfiles
// §4.4.3.2). There is no browser to send to a participant on another binding, so it is skipped. The answer is
// Responder if the session was not ended, and otherwise Success, with a PartialLogout second-level status if any
// participant was skipped or not logged out, or if the participants could not be read.
//
// Every SAML message gets a LogoutResponse: one that is not a LogoutRequest gets Requester/RequestUnsupported, one
// that can't be verified gets Requester/RequestDenied, and one that is verified but expired, for another destination
// or of another version gets the matching error status, as does a replay of a request that was already verified,
// which is Requester/RequestDenied (SAMLSec §6.1.2). Its session is not ended. A request that is not a POST gets
// StatusMethodNotAllowed, one that is not a SOAP 1.1 envelope gets a Client fault, and a failure to sign or write
// the response gets a Server fault. This is the rule of SAMLBind §3.2.3.3: a fault is for an error of SOAP, and a
// SAML processing error is a status in a response. A request whose sender is not verified gets the status codes of
// its error and nothing else, as IdpLogoutRequest.Respondable describes.
//
// Each request is reported to the Observer as one EventLogout, as for ServeSLO.
func (idp *IdentityProvider) ServeSOAPLogout(w http.ResponseWriter, r *http.Request) {
	soap, ok := idp.receiveSOAPRequest(w, r, EventLogout)
	if !ok {
		return
	}

	req := newSOAPLogoutRequest(idp, r, soap)

	if soap.Message.Tag != "LogoutRequest" || soap.Message.NamespaceURI() != samlProtocolNS {
		// MakeResponse answers it only if the ID is valid.
		req.Request.ID = soap.Message.SelectAttrValue("ID", "")

		req.fail(w, ErrRequestUnsupported.WithDebug("failed to handle SOAP logout request: the message is not a LogoutRequest"))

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
func (idp *IdentityProvider) soapLogoutStatus(r *http.Request, req *IdpLogoutRequest) (Status, error) {
	provider := idp.Store.GetLogoutSessionProvider(requestContext(r))
	if provider == nil {
		return Status{StatusCode: StatusCode{Value: StatusResponder}},
			ErrServerError.WithDebug("cannot terminate session: the identity provider has no LogoutSessionProvider")
	}

	sessions, err := req.logoutSessions(r, provider)
	if err != nil {
		return Status{StatusCode: StatusCode{Value: StatusResponder}},
			ErrServerError.WithDebugf("cannot find sessions to terminate: %s", err).WithWrap(err)
	}

	w := &discardResponseWriter{header: http.Header{}}

	if idp.Store.GetSessionParticipantProvider(requestContext(r)) == nil || len(sessions) == 0 {
		return idp.terminateSessions(w, r, provider, sessions, req.state()), nil
	}

	participants, err := closeSessionParticipants(r, idp.Store.GetSessionParticipantProvider(requestContext(r)), sessions)
	if err != nil {
		// The sessions are still ended, but the other participants were not told, so a Success is partial.
		return withPartialLogout(idp.terminateSessions(w, r, provider, sessions, req.state())), fmt.Errorf("cannot begin logout: %w", err)
	}

	state := newLogoutState(requestContext(r), idp, participants, req.ServiceProviderMetadata.EntityID)

	idp.terminateLogoutSessions(w, r, provider, sessions, state, req.state())
	idp.backChannelLogout(r, state)

	return state.status(), nil
}

// backChannelLogout logs every pending participant of state out over SOAP; one without a usable SOAP endpoint, or
// whose metadata can't be found, is Skipped. It is not cancelled with r, for the reason given at
// sendSOAPLogoutRequests.
func (idp *IdentityProvider) backChannelLogout(r *http.Request, state *LogoutState) {
	r = r.WithContext(context.WithoutCancel(r.Context()))

	var exchanges []*soapLogoutExchange

	for i := range state.Participants {
		participant := &state.Participants[i]

		if participant.Outcome != LogoutOutcomePending {
			continue
		}

		metadata, err := idp.serviceProvider(r, participant.ServiceProviderEntityID)
		if err != nil {
			idp.skipLogoutParticipant(r, state, participant, err)

			continue
		}

		endpoint, err := idp.logoutRequestEndpoint(requestContext(r), metadata, backChannelLogoutBindings...)
		if err != nil {
			idp.skipLogoutParticipant(r, state, participant, err)

			continue
		}

		exchanges = append(exchanges, &soapLogoutExchange{participant: i, metadata: metadata, endpoint: endpoint})
	}

	idp.sendSOAPLogoutRequests(r, state, exchanges)
}

// newSOAPLogoutRequest returns the IdpLogoutRequest for the message of a SOAP request.
func newSOAPLogoutRequest(idp *IdentityProvider, r *http.Request, soap *soapRequest) *IdpLogoutRequest {
	return &IdpLogoutRequest{
		IDP:           idp,
		HTTPRequest:   r,
		RequestBuffer: soap.Body,
		Now:           idp.now(requestContext(r)),
		binding:       SOAPBinding,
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
