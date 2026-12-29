// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

// ParallelLogoutHandler is set in Config.ParallelLogoutHandler to propagate a logout on the front channel to every
// participant at once, such as from an iframe for each, rather than one after the other through the browser, which is
// the default. It is used for the logouts of StartLogout and for those that a LogoutRequest to ServeSLO starts.
//
// A frame of the page is a third-party context for the service provider: browsers that block third-party cookies, and a
// cookie with SameSite=Lax or Strict, keep its session cookie from it, and many service providers refuse to be framed.
// Only a service provider which ends its session by the NameID and SessionIndex of the LogoutRequest, and which allows
// framing, is logged out this way. Any other may answer Success with its session still alive, or never answer. The
// identity provider finds the logout by its RelayState and needs no cookie of its own. A ParallelLogoutPolicy chooses
// which participants that is, and the others are visited in turn through the browser after the page.
type ParallelLogoutHandler interface {
	// WriteParallelLogout completes r with the page that sends every request of logout to its participant. The page
	// must later have the browser call a handler of the application, at the top level, which calls
	// Provider.FinishParallelLogout with logout.StateID: when every frame has answered, or after a timeout.
	WriteParallelLogout(ctx context.Context, w http.ResponseWriter, r *http.Request, logout *ParallelLogout)

	// WriteParallelLogoutFrame completes r, the request to the single logout service that brought the
	// LogoutResponse of a participant, in its frame, once its outcome is recorded.
	WriteParallelLogoutFrame(ctx context.Context, w http.ResponseWriter, r *http.Request, frame *ParallelLogoutFrame)
}

// ParallelLogoutPolicy is set in Config.ParallelLogoutPolicy. It reports whether participant, a service provider with
// that metadata which is reached on the front channel, is sent its LogoutRequest from the page of the
// ParallelLogoutHandler. If not, it is sent its request through the browser in turn, as in a sequential logout, once
// FinishParallelLogout is called, so that a service provider which refuses to be framed, or which needs its own cookie
// to find the session, can still be logged out (SAMLProfiles §4.4.3.3 leaves the binding of each request to the
// capability of the participant and the availability of the user agent). The participant is a copy, which the policy
// must not keep, and ctx is the one that Config.LogoutContext derives for it, which the policy is also got in. A
// participant reached only on the SOAP binding is logged out over SOAP and the policy is not asked of it.
type ParallelLogoutPolicy func(ctx context.Context, participant *LogoutParticipant, metadata *saml.EntityDescriptor) bool

// ParallelLogout is what a ParallelLogoutHandler sends from its page: a signed LogoutRequest for every participant
// of the logout that is reached on the front channel. A participant reached only on the SOAP binding has been logged
// out already, and one that can't be sent a request has been skipped.
type ParallelLogout struct {
	// StateID is the RelayState of every request, and what FinishParallelLogout is given.
	StateID string

	// ExpireTime is when the logout expires: a response that arrives later is refused, and the logout can no longer
	// be finished.
	ExpireTime time.Time

	// Requests are the requests to send.
	Requests []ParallelLogoutRequest
}

// ParallelLogoutRequest is the LogoutRequest to one participant of a ParallelLogout.
type ParallelLogoutRequest struct {
	// ServiceProviderEntityID is the entity ID of the participant.
	ServiceProviderEntityID string

	// Binding is the binding of the SingleLogoutService that the request is for.
	Binding string

	// URL is the location of a request on the HTTP-Redirect binding, with the request, its RelayState and its
	// signature in the query, for the src of a frame. It is empty on the other bindings.
	URL string

	// Form is a request on the HTTP-POST or HTTP-POST-SimpleSign binding, which a frame posts as
	// LogoutRequestFormTemplate does. It is nil on HTTP-Redirect.
	Form *LogoutRequestForm
}

// ParallelLogoutFrame is the outcome of the LogoutResponse of one participant of a parallel logout.
type ParallelLogoutFrame struct {
	// StateID is the ID of the logout.
	StateID string

	// Participant is the participant that answered, with its outcome.
	Participant LogoutParticipant

	// Pending is how many participants that were sent their request from the page have not answered yet. A participant
	// that the ParallelLogoutPolicy refused is not counted, as it is visited after the page.
	Pending int
}

// startParallelLogout sends a LogoutRequest to every pending participant at once, through handler. A participant
// reached only on the SOAP binding is logged out during this request, and one that can't be sent a request is skipped,
// or failed if its request can't be signed. One that the ParallelLogoutPolicy refuses is left pending, without a
// request, for FinishParallelLogout to visit. The state is saved before handler writes. If no request is sent from the
// page, the logout continues as a sequential one, which finishes it at once if no participant is pending. It returns an
// error only if nothing has been written to w, as continueLogout does.
func (idp *Provider) startParallelLogout(w http.ResponseWriter, r *http.Request, provider LogoutStateProvider, state *LogoutState, handler ParallelLogoutHandler) error {
	state.Parallel = true

	var (
		requests  []ParallelLogoutRequest
		exchanges []*soapLogoutExchange
	)

	for i := range state.Participants {
		participant := &state.Participants[i]
		if participant.Outcome != saml.LogoutOutcomePending {
			continue
		}

		peer, metadata, endpoint, err := idp.logoutTarget(r, participant, frontChannelLogoutBindings...)
		if err != nil {
			idp.skipLogoutParticipant(r, state, participant, err)

			continue
		}

		if endpoint.Binding == saml.SOAPBinding {
			exchanges = append(exchanges, &soapLogoutExchange{participant: i, request: peer, metadata: metadata, endpoint: endpoint})

			continue
		}

		// The policy is the one of the context of the participant, which it is asked in.
		if policy, asked := idp.Config.GetParallelLogoutPolicy(samlcore.RequestContext(peer)), *participant; policy != nil && !policy(samlcore.RequestContext(peer), &asked, metadata) {
			continue
		}

		request, err := idp.makeLogoutRequest(peer, state, participant, metadata, endpoint)
		if err != nil {
			idp.skipLogoutParticipant(r, state, participant, err)

			continue
		}

		prepared, err := idp.parallelLogoutRequest(peer, state, participant, request, metadata, endpoint)
		if err != nil {
			idp.failLogoutParticipant(r, state, participant, fmt.Errorf("cannot make the logout request: %w", err))

			continue
		}

		participant.RequestID = request.ID

		requests = append(requests, prepared)
	}

	if len(exchanges) != 0 {
		idp.sendSOAPLogoutRequests(r, state, exchanges)
	}

	if len(requests) == 0 {
		state.Parallel = false

		return idp.continueLogout(w, r, provider, state)
	}

	if err := saveLogoutState(r, provider, state); errors.Is(err, saml.ErrLogoutStateConflict) {
		return err
	} else if err != nil {
		idp.abandonLogout(r, state, fmt.Errorf("cannot save the logout state: %w", err))

		return idp.finishLogout(w, r, provider, state, false)
	}

	// The page carries signed requests that name the user, as the sequential responses do.
	//
	// ASVS v5.0.0-14.3.2: the page has signed requests that name the user, so it must not be cached.
	samlcore.SetNoCacheHeaders(w)

	handler.WriteParallelLogout(samlcore.RequestContext(r), w, r, &ParallelLogout{
		StateID:    state.ID,
		ExpireTime: state.ExpireTime,
		Requests:   requests,
	})

	return nil
}

// parallelLogoutRequest signs request in the context of r, which is that of the participant, as prepareLogoutRequest
// does, and returns it as what a page sends from a frame.
func (idp *Provider) parallelLogoutRequest(r *http.Request, state *LogoutState, participant *LogoutParticipant, request *saml.LogoutRequest, metadata *saml.EntityDescriptor, endpoint *saml.Endpoint) (ParallelLogoutRequest, error) {
	prepared := ParallelLogoutRequest{ServiceProviderEntityID: participant.ServiceProviderEntityID, Binding: endpoint.Binding}

	signingContext, err := idp.signingContextFor(r, metadata)
	if err != nil {
		return prepared, err
	}

	switch endpoint.Binding {
	// DEFAULT MISS ASVS v5.0.0-14.2.1: sensitive data should not be in a URL, but the HTTP-Redirect binding has the
	// NameID and the session indexes in the query. ElementEncryptionPolicy can have the NameID encrypted, which it
	// isn't by default.
	case saml.HTTPRedirectBinding:
		u, err := samlcore.RedirectURLWithContext(endpoint.Location, "SAMLRequest", request.Element(), state.ID, signingContext)
		if err != nil {
			return prepared, err
		}

		prepared.URL = u.String()
	case saml.HTTPPostBinding, saml.HTTPPostSimpleSignBinding:
		el, err := samlcore.SignMessageEnveloped(signingContext, request)
		if err != nil {
			return prepared, err
		}

		message, signature, err := samlcore.PostBindingForm(signingContext, endpoint.Binding, "SAMLRequest", el, state.ID)
		if err != nil {
			return prepared, err
		}

		prepared.Form = &LogoutRequestForm{
			URL:         endpoint.Location,
			SAMLRequest: message,
			RelayState:  state.ID,
			SigAlg:      signature.SigAlg,
			Signature:   signature.Signature,
		}
	default:
		return prepared, fmt.Errorf("unsupported binding %s", endpoint.Binding)
	}

	return prepared, nil
}

// failLogoutParticipant marks participant Failed with err as Reason, clears its outstanding request, and reports it.
func (idp *Provider) failLogoutParticipant(r *http.Request, state *LogoutState, participant *LogoutParticipant, err error) {
	participant.Outcome, participant.Reason, participant.RequestID = saml.LogoutOutcomeFailed, err.Error(), ""

	idp.observeLogoutParticipant(r, state, participant, false, saml.ErrServerError.WithDebugf("%s", err).WithWrap(err))
}

// serveParallelLogoutResponse records the outcome of resp, which Validate correlated with a participant of state and
// which validateErr is the result of, and writes the frame. As the participants answer at the same moment, a save
// that conflicts with another is retried on the state as it is then, as long as the participant is still waiting for
// this answer. Each conflict follows a save by another request, the answer of another participant or the one of
// FinishParallelLogout, so there are no more conflicts than participants. The participant is reported to the
// Observer once its outcome is saved.
//
// ASVS v5.0.0-15.4.3: a save that conflicts is tried again no more often than there are participants, so no request
// retries endlessly.
func (idp *Provider) serveParallelLogoutResponse(w http.ResponseWriter, r *http.Request, provider LogoutStateProvider, state *LogoutState, resp *LogoutResponse, validateErr error) {
	refuse := func(err *saml.StatusError) {
		idp.observe(r, state.requestState().Event(saml.EventLogoutPropagation, err))
		idp.writeHTTPError(w, r, err)
	}

	requestID := state.Participants[resp.participant].RequestID
	attempts := len(state.Participants) + 1

	for attempt := 1; ; attempt++ {
		i := state.awaiting(requestID)
		if i < 0 {
			refuse(saml.ErrLogoutResponseUncorrelated.WithDebug("the participant is no longer waiting for this logout response"))

			return
		}

		participant := &state.Participants[i]

		if validateErr != nil {
			participant.Outcome, participant.Reason, participant.RequestID = saml.LogoutOutcomeFailed, validateErr.Error(), ""
		} else {
			resp.outcome(participant)
		}

		err := saveLogoutState(r, provider, state)
		if err == nil {
			if validateErr != nil {
				idp.observeLogoutParticipant(r, state, participant, false, saml.ErrInvalidResponse.WithDebugf("failed to validate logout response: %s", validateErr).WithWrap(validateErr))
			} else {
				idp.observeLogoutParticipant(r, state, participant, true, resp.statusError())
			}

			idp.writeParallelLogoutFrame(w, r, &ParallelLogoutFrame{StateID: state.ID, Participant: *participant, Pending: state.unanswered()})

			return
		}

		if !errors.Is(err, saml.ErrLogoutStateConflict) || attempt >= attempts {
			e := saml.ErrServerError.WithDebugf("cannot save the logout state: %s", err).WithWrap(err)
			if errors.Is(err, saml.ErrLogoutStateConflict) {
				e = e.WithHTTPStatus(http.StatusConflict)
			}

			refuse(e)

			return
		}

		if state, err = provider.LoadLogoutState(samlcore.RequestContext(r), state.ID); err != nil {
			refuse(saml.ErrLogoutNotFound.WithDebugf("cannot load the logout state again: %s", err).WithWrap(err))

			return
		}
	}
}

// writeParallelLogoutFrame writes frame with the ParallelLogoutHandler, or, if there is none any more, an empty page.
func (idp *Provider) writeParallelLogoutFrame(w http.ResponseWriter, r *http.Request, frame *ParallelLogoutFrame) {
	// ASVS v5.0.0-14.3.2: the outcome of the logout of a user must not be cached.
	samlcore.SetNoCacheHeaders(w)

	if handler := idp.Config.GetParallelLogoutHandler(samlcore.RequestContext(r)); handler != nil {
		handler.WriteParallelLogoutFrame(samlcore.RequestContext(r), w, r, frame)

		return
	}

	// ASVS v5.0.0-4.1.1: the Content-Type is that of the content, with its charset.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// MISS ASVS v5.0.0-3.4.1, v5.0.0-3.4.3, v5.0.0-3.4.4, v5.0.0-3.4.5, v5.0.0-3.4.6: every response should have the
	// HSTS, Content-Security-Policy with frame-ancestors, nosniff and Referrer-Policy headers. The empty page has none
	// of them, so the application has to add them.
	w.WriteHeader(http.StatusOK)
}

// pending returns how many participants have no outcome yet.
func (s *LogoutState) pending() int {
	n := 0

	for i := range s.Participants {
		if s.Participants[i].Outcome == saml.LogoutOutcomePending {
			n++
		}
	}

	return n
}

// unanswered returns how many participants have an outstanding LogoutRequest.
func (s *LogoutState) unanswered() int {
	n := 0

	for i := range s.Participants {
		if s.Participants[i].Outcome == saml.LogoutOutcomePending && s.Participants[i].RequestID != "" {
			n++
		}
	}

	return n
}

// FinishParallelLogout ends the parallel logout with the ID that ParallelLogout.StateID gave, which the page of the
// ParallelLogoutHandler calls for at the top level once every frame has answered, or when it stops waiting. Every
// participant that was sent its request from the page and has not answered is Failed with ErrNoLogoutResponse as its
// Reason, so that the logout is partial, and a response that arrives later is refused.
//
// If the ParallelLogoutPolicy refused any participant, the logout then continues as a sequential one: the state is
// saved as no longer parallel, and the browser is sent to each of those participants in turn, whose responses
// ServeSLO handles, as without a ParallelLogoutHandler. Otherwise the logout is finished as a sequential one is: the
// service provider that started it is sent its LogoutResponse, or else the LogoutResultHandler is called, or the
// browser is redirected to the return URL.
//
// It returns an error, having written nothing, if there is no LogoutStateProvider, if the logout is unknown, which
// wraps [os.ErrNotExist] and includes one that has expired or was finished already, if it is not parallel, if
// another request changed it at the same moment, which wraps ErrLogoutStateConflict, or if it can't be saved as
// finished or as no longer parallel, so that it can't be finished twice.
func (idp *Provider) FinishParallelLogout(w http.ResponseWriter, r *http.Request, stateID string) error {
	return idp.operate(r, saml.EventLogout, func(r *http.Request) error { return idp.finishParallelLogout(w, r, stateID) })
}

func (idp *Provider) finishParallelLogout(w http.ResponseWriter, r *http.Request, stateID string) error {
	provider := idp.Store.GetLogoutStateProvider(samlcore.RequestContext(r))
	if provider == nil {
		return errors.New("the identity provider has no LogoutStateProvider")
	}

	state, err := provider.LoadLogoutState(samlcore.RequestContext(r), stateID)
	if err != nil {
		return fmt.Errorf("cannot load the logout state: %w", err)
	}

	switch {
	// ASVS v5.0.0-2.3.1: a logout is only finished once, while it has not expired, and if it was started as a parallel
	// one.
	case state.Finished:
		return fmt.Errorf("the logout was finished already: %w", os.ErrNotExist)
	case !idp.now(samlcore.RequestContext(r)).Before(state.ExpireTime):
		return fmt.Errorf("the logout expired at %s: %w", state.ExpireTime, os.ErrNotExist)
	case !state.Parallel:
		return errors.New("the logout is not parallel")
	}

	var unanswered []int

	for i := range state.Participants {
		if participant := &state.Participants[i]; participant.Outcome == saml.LogoutOutcomePending && participant.RequestID != "" {
			participant.Outcome, participant.Reason, participant.RequestID = saml.LogoutOutcomeFailed, saml.ErrNoLogoutResponse.Error(), ""

			unanswered = append(unanswered, i)
		}
	}

	if state.pending() == 0 {
		err = idp.finishLogout(w, r, provider, state, true)
	} else {
		state.Parallel = false

		if err = saveLogoutState(r, provider, state); err != nil {
			err = fmt.Errorf("cannot save the logout state as no longer parallel: %w", err)
		}
	}

	if err != nil {
		return err
	}

	for _, i := range unanswered {
		idp.observeLogoutParticipant(r, state, &state.Participants[i], false,
			saml.ErrServerError.WithDebug(saml.ErrNoLogoutResponse.Error()).WithWrap(saml.ErrNoLogoutResponse))
	}

	if state.Finished {
		return nil
	}

	return idp.continueLogout(w, r, provider, state)
}
