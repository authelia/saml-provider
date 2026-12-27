// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

// LogoutRequestForm is the data of LogoutRequestFormTemplate.
type LogoutRequestForm struct {
	URL         string
	SAMLRequest string
	RelayState  string

	// SigAlg and Signature are fields that the form must have if Signature isn't empty, which it only is on the
	// HTTP-POST-SimpleSign binding.
	SigAlg    string
	Signature string
}

// logoutRequestEndpoint returns the SingleLogoutService to send a LogoutRequest to: the first of the bindings, in
// order of preference, whose Location passes CheckServiceProviderEndpoint, or CheckServiceProviderBackChannelEndpoint
// on the SOAP binding.
//
// ASVS v5.0.0-3.7.2, v5.0.0-12.3.1, v5.0.0-13.2.4: a request is only sent to an endpoint that the metadata of the
// service provider lists, and which uses TLS unless AllowInsecureServiceProviderEndpoints is set, or the browser
// delivers it to a loopback host.
func (idp *Provider) logoutRequestEndpoint(ctx context.Context, metadata *saml.EntityDescriptor, bindings ...string) (*saml.Endpoint, error) {
	var lastErr error

	for _, binding := range bindings {
		for i := range metadata.SPSSODescriptors {
			endpoints := metadata.SPSSODescriptors[i].SingleLogoutServices

			for j := range endpoints {
				if endpoints[j].Binding != binding {
					continue
				}

				if err := idp.checkServiceProviderBindingEndpoint(ctx, binding, endpoints[j].Location); err != nil {
					lastErr = err

					continue
				}

				return &endpoints[j], nil
			}
		}
	}

	if lastErr != nil {
		return nil, lastErr
	}

	return nil, errors.New("the service provider has no single logout service with a supported binding")
}

// logoutPeerRequest returns r with the context of the messages of a logout that are exchanged with the service provider
// with serviceProviderEntityID, which knows the identity provider by identityProviderEntityID: the one that
// LogoutContext derives from that of r, or that of r if there is no LogoutContext. A request that ownRequest made, as
// for BackChannelLogout, is made again in that context instead, so that it is to the LogoutURL of the participant. It
// returns an error if identityProviderEntityID is not empty and is not the entity ID of the identity provider in that
// context, as a LogoutRequest made there would have another Issuer than the one that asserted to the service provider,
// which SAMLProfiles §4.4.4.1 requires it to have, and would be refused by it.
func (idp *Provider) logoutPeerRequest(r *http.Request, serviceProviderEntityID, identityProviderEntityID string) (*http.Request, error) {
	ctx := samlcore.RequestContext(r)

	// Whether ownRequest made r is read before LogoutContext derives the context, which need not keep its values.
	own, _ := ctx.Value(ownRequestContextKey{}).(bool)

	if derive := idp.Config.GetLogoutContext(ctx); derive != nil {
		if ctx = derive(ctx, serviceProviderEntityID, identityProviderEntityID); ctx == nil {
			return nil, errors.New("the logout context of the service provider is nil")
		}
	}

	if entityID := idp.entityID(ctx); identityProviderEntityID != "" && entityID != identityProviderEntityID {
		return nil, fmt.Errorf("the identity provider is %s in the logout context of the service provider, which it asserted to as %s", entityID, identityProviderEntityID)
	}

	if own {
		return idp.ownRequest(ctx)
	}

	if r == nil {
		r = new(http.Request)
	}

	return r.WithContext(ctx), nil
}

// logoutTarget returns r with the context of participant that logoutPeerRequest gives, the metadata of the
// participant, and its SingleLogoutService on the first of the bindings that logoutRequestEndpoint finds, which are
// all found in that context.
func (idp *Provider) logoutTarget(r *http.Request, participant *LogoutParticipant, bindings ...string) (*http.Request, *saml.EntityDescriptor, *saml.Endpoint, error) {
	peer, err := idp.logoutPeerRequest(r, participant.ServiceProviderEntityID, participant.IdentityProviderEntityID)
	if err != nil {
		return nil, nil, nil, err
	}

	metadata, err := idp.serviceProvider(peer, participant.ServiceProviderEntityID)
	if err != nil {
		return nil, nil, nil, err
	}

	endpoint, err := idp.logoutRequestEndpoint(samlcore.RequestContext(peer), metadata, bindings...)
	if err != nil {
		return nil, nil, nil, err
	}

	return peer, metadata, endpoint, nil
}

// makeLogoutRequest returns the unsigned LogoutRequest for p, whose metadata is given, in the context of r, which
// must be the one that logoutTarget gives for p. A participant that was
// asserted its NameID as an EncryptedID is identified with an EncryptedID again (SAMLCore §3.7.1), encrypted to
// its encryption key before the request is signed (SAMLCore §6.2). If that fails an error is returned, rather than
// a request which shows the NameID.
//
// The NameID is the one that was asserted to the participant, with the SPProvidedID that it has registered
// since with a ManageNameIDRequest, if any, which SAMLCore §3.6.3 requires the identity provider to include from
// then on (see NameIDManagementProvider.SPProvidedID). If that can't be found, the failure is reported as an
// EventStore and the NameID is sent as it was asserted, rather than the participant being left logged in.
func (idp *Provider) makeLogoutRequest(r *http.Request, state *LogoutState, p *LogoutParticipant, metadata *saml.EntityDescriptor, endpoint *saml.Endpoint) (*saml.LogoutRequest, error) {
	nameID := p.NameID

	switch alias, err := idp.spProvidedID(r, p.ServiceProviderEntityID, &nameID); {
	case err != nil:
		idp.observe(r, samlcore.RequestState{ServiceProvider: p.ServiceProviderEntityID, Verified: true, RequestID: state.ID}.
			Warning(saml.EventStore, saml.ErrServerError.WithDebugf("cannot find the SPProvidedID of the NameID: %s", err).WithWrap(err)))
	case alias != "":
		nameID.SPProvidedID = alias
	}

	// SAMLCore §3.7.3.2: a service provider may forget the request once it has expired, and must then no longer accept
	// an assertion for the session.
	expires := state.ExpireTime
	if p.NotOnOrAfter.After(expires) {
		expires = p.NotOnOrAfter
	}

	request := &saml.LogoutRequest{
		// ASVS v5.0.0-11.5.1: the ID is 160 bits from a CSPRNG, so that no response can be made for a request that was
		// not seen.
		ID:           fmt.Sprintf("id-%x", samlcore.RandomBytes(20)),
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: idp.now(samlcore.RequestContext(r))},
		NotOnOrAfter: &saml.RelaxedTime{Time: expires},
		Destination:  endpoint.Location,
		Issuer: &saml.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  idp.entityID(samlcore.RequestContext(r)),
		},
		NameID: &nameID,
	}

	for _, index := range p.SessionIndexes {
		request.SessionIndexes = append(request.SessionIndexes, saml.SessionIndex{Value: index})
	}

	if !p.NameIDEncrypted {
		return request, nil
	}

	// ASVS v5.0.0-16.5.3: a NameID that has to be encrypted and can't be is not sent at all, rather than in plaintext.
	encrypter, err := idp.serviceProviderElementEncrypter(samlcore.RequestContext(r), metadata)
	if err != nil {
		return nil, fmt.Errorf("cannot encrypt the NameID of the logout request: %w", err)
	}

	if request.EncryptedID, err = encrypter.EncryptNameID(&nameID); err != nil {
		return nil, fmt.Errorf("cannot encrypt the NameID of the logout request: %w", err)
	}

	request.NameID = nil

	return request, nil
}

// continueLogout sends the browser to the next pending participant. A participant reached only on the SOAP binding is
// logged out during this request instead, together with every later one, without saving state. It saves state before
// writing. When no participant is pending it calls finishLogout. If the LogoutRequest to the next participant can't be
// signed or rendered, the state can't be saved, or the MessageFormWriter writes nothing, that participant and every
// other pending one are marked Failed with the error as Reason, and the logout is finished at once, so that the origin
// is still answered. It returns an error only if nothing has been written to w: when the state was changed by another
// request, which wraps ErrLogoutStateConflict, or when finishLogout fails.
func (idp *Provider) continueLogout(w http.ResponseWriter, r *http.Request, provider LogoutStateProvider, state *LogoutState) error {
	for {
		current := -1

		for i := range state.Participants {
			if state.Participants[i].Outcome == saml.LogoutOutcomePending {
				current = i

				break
			}
		}

		if current < 0 {
			return idp.finishLogout(w, r, provider, state, false)
		}

		participant := &state.Participants[current]

		peer, metadata, endpoint, err := idp.logoutTarget(r, participant, frontChannelLogoutBindings...)
		if err != nil {
			idp.skipLogoutParticipant(r, state, participant, err)

			continue
		}

		if endpoint.Binding == saml.SOAPBinding {
			exchange := &soapLogoutExchange{participant: current, request: peer, metadata: metadata, endpoint: endpoint}

			idp.sendSOAPLogoutRequests(r, state, append([]*soapLogoutExchange{exchange}, idp.laterSOAPLogoutExchanges(r, state, current)...))

			continue
		}

		request, err := idp.makeLogoutRequest(peer, state, participant, metadata, endpoint)
		if err != nil {
			idp.skipLogoutParticipant(r, state, participant, err)

			continue
		}

		write, err := idp.prepareLogoutRequest(w, peer, state, request, metadata, endpoint)
		if err != nil {
			idp.abandonLogout(r, state, fmt.Errorf("cannot make the logout request: %w", err))

			continue
		}

		participant.RequestID = request.ID

		if err = saveLogoutState(r, provider, state); errors.Is(err, saml.ErrLogoutStateConflict) {
			return err
		} else if err != nil {
			idp.abandonLogout(r, state, fmt.Errorf("cannot save the logout state: %w", err))

			continue
		}

		switch err = write(); {
		case errors.Is(err, saml.ErrResponseNotBuilt):
			idp.abandonLogout(r, state, fmt.Errorf("cannot write the logout request: %w", err))

			continue
		case err != nil:
			event := state.requestState().Warning(saml.EventLogoutPropagation,
				saml.ErrServerError.WithDebugf("failed to write the logout request: %s", err).WithWrap(err))
			event.ServiceProvider, event.Verified = participant.ServiceProviderEntityID, true

			idp.observe(r, event)
		}

		return nil
	}
}

// laterSOAPLogoutExchanges returns an exchange for each pending participant after current that is only reached on the
// SOAP binding, so that they are logged out together while the browser waits. Any other participant, such as one whose
// metadata can't be found, is left for continueLogout to come to.
func (idp *Provider) laterSOAPLogoutExchanges(r *http.Request, state *LogoutState, current int) []*soapLogoutExchange {
	var exchanges []*soapLogoutExchange

	for i := current + 1; i < len(state.Participants); i++ {
		if state.Participants[i].Outcome != saml.LogoutOutcomePending {
			continue
		}

		peer, metadata, endpoint, err := idp.logoutTarget(r, &state.Participants[i], frontChannelLogoutBindings...)
		if err != nil || endpoint.Binding != saml.SOAPBinding {
			continue
		}

		exchanges = append(exchanges, &soapLogoutExchange{participant: i, request: peer, metadata: metadata, endpoint: endpoint})
	}

	return exchanges
}

// saveLogoutState saves the next revision of state. On failure state keeps its revision.
//
// ASVS v5.0.0-15.4.2: the check of the revision and the save are one atomic operation of the LogoutStateProvider, so
// that two requests can't both make a step.
func saveLogoutState(r *http.Request, provider LogoutStateProvider, state *LogoutState) error {
	state.Revision++

	if err := provider.SaveLogoutState(samlcore.RequestContext(r), state); err != nil {
		state.Revision--

		return err
	}

	return nil
}

// writeContinueLogoutError writes the error of continueLogout, which has written nothing to w, and reports it as
// the failure of the logout of state: StatusConflict if the state was changed by another request, and otherwise
// StatusInternalServerError.
func (idp *Provider) writeContinueLogoutError(w http.ResponseWriter, r *http.Request, state *LogoutState, err error) {
	e := saml.ErrServerError.WithDebugf("failed to continue logout: %s", err).WithWrap(err)

	if errors.Is(err, saml.ErrLogoutStateConflict) {
		e = e.WithHTTPStatus(http.StatusConflict)
	}

	idp.observe(r, state.requestState().Event(saml.EventLogout, e))
	idp.writeHTTPError(w, r, e)
}

// abandonLogout marks every pending participant of state Failed with err as Reason, and clears the outstanding
// request, so that the logout finishes without sending another LogoutRequest. Each of them is reported as an
// EventLogoutPropagation that failed.
func (idp *Provider) abandonLogout(r *http.Request, state *LogoutState, err error) {
	for i := range state.Participants {
		if participant := &state.Participants[i]; participant.Outcome == saml.LogoutOutcomePending {
			participant.Outcome, participant.Reason = saml.LogoutOutcomeFailed, err.Error()

			idp.observeLogoutParticipant(r, state, participant, true,
				saml.ErrServerError.WithDebugf("abandoning the logout: %s", err).WithWrap(err))
		}
	}

	state.clearRequests()
}

// skipLogoutParticipant marks participant Skipped with err as Reason, which is reported as an
// EventLogoutPropagation with a warning: the participant was sent nothing, and may still be logged in.
func (idp *Provider) skipLogoutParticipant(r *http.Request, state *LogoutState, participant *LogoutParticipant, err error) {
	participant.Outcome = saml.LogoutOutcomeSkipped
	participant.Reason = err.Error()

	event := state.requestState().Warning(saml.EventLogoutPropagation,
		saml.ErrServerError.WithDebugf("the session participant was not sent a logout request: %s", err).WithWrap(err))
	event.ServiceProvider, event.Verified = participant.ServiceProviderEntityID, true

	idp.observe(r, event)
}

// observeLogoutParticipant reports the logout of participant, which is done with, as an EventLogoutPropagation: a
// success if err is nil, a warning if err is the PartialLogout of a verified response, which is a success with a
// second-level status, and otherwise a failure. Whether the participant is verified is whether its response was.
// The participant keeps its outcome, so a partial logout still makes the logout as a whole partial.
func (idp *Provider) observeLogoutParticipant(r *http.Request, state *LogoutState, participant *LogoutParticipant, verified bool, err *saml.StatusError) {
	event := saml.Event{
		Kind:            saml.EventLogoutPropagation,
		Outcome:         saml.OutcomeSuccess,
		ServiceProvider: participant.ServiceProviderEntityID,
		Verified:        verified,
		RequestID:       state.ID,
	}

	switch {
	case err == nil:
	case verified && err.TopLevelField == saml.StatusSuccess && err.SecondLevelField == saml.StatusPartialLogout:
		event.Outcome, event.Err = saml.OutcomeWarning, err
	default:
		event.Outcome, event.Err = saml.OutcomeFailure, err
	}

	idp.observe(r, event)
}

// requestState returns the state for the events of the logout: the service provider that asked for it and the ID
// of its LogoutRequest, or the ID of the logout if the identity provider started it.
func (s *LogoutState) requestState() samlcore.RequestState {
	if s.Origin != nil {
		return samlcore.RequestState{ServiceProvider: s.Origin.ServiceProviderEntityID, Verified: true, RequestID: s.Origin.RequestID, Respondable: true}
	}

	return samlcore.RequestState{RequestID: s.ID}
}

// prepareLogoutRequest signs the request, with the algorithms that the IssuancePolicy gives for the service
// provider with that metadata and the signing keys of the context of r, which is that of the participant, and
// returns the function which writes it to w, so that nothing is written before the state is saved. On the HTTP-POST
// and HTTP-POST-SimpleSign bindings the function writes the form with the MessageFormWriter, which is given r, and its
// error wraps ErrResponseNotBuilt if nothing was written.
func (idp *Provider) prepareLogoutRequest(w http.ResponseWriter, r *http.Request, state *LogoutState, request *saml.LogoutRequest, metadata *saml.EntityDescriptor, endpoint *saml.Endpoint) (func() error, error) {
	// ASVS v5.0.0-4.1.5: the request is signed on every binding, whatever protection the transport gives it.
	signingContext, err := idp.signingContextFor(r, metadata)
	if err != nil {
		return nil, err
	}

	switch endpoint.Binding {
	// DEFAULT MISS ASVS v5.0.0-14.2.1: sensitive data should not be in a URL, but the HTTP-Redirect binding has the
	// NameID and the session indexes in the query. ElementEncryptionPolicy can have the NameID encrypted, which it is
	// not by default.
	case saml.HTTPRedirectBinding:
		el := request.Element()

		u, err := samlcore.RedirectURLWithContext(endpoint.Location, "SAMLRequest", el, state.ID, signingContext)
		if err != nil {
			return nil, err
		}

		return func() error {
			idp.traceSent(r, saml.HTTPRedirectBinding, metadata.EntityID, el, nil)

			// ASVS v5.0.0-14.3.2: the redirect, which has the message in its location, must not be cached.
			samlcore.SetNoCacheHeaders(w)
			// MISS ASVS v5.0.0-3.4.1, v5.0.0-3.4.3, v5.0.0-3.4.4, v5.0.0-3.4.5, v5.0.0-3.4.6: every response should
			// have the HSTS, Content-Security-Policy with frame-ancestors, nosniff and Referrer-Policy headers. The
			// redirect has none of them, so the application has to add them.
			http.Redirect(w, r, u.String(), http.StatusFound) //nolint:gosec // G710: the location is from the service provider metadata, not the request.

			return nil
		}, nil
	case saml.HTTPPostBinding, saml.HTTPPostSimpleSignBinding:
		el, err := samlcore.SignMessageEnveloped(signingContext, request)
		if err != nil {
			return nil, err
		}

		form, err := newMessageForm(signingContext, metadata.EntityID, endpoint.Binding, "SAMLRequest", endpoint.Location, state.ID, el)
		if err != nil {
			return nil, err
		}

		write, err := idp.messageFormWriter(r, form)
		if err != nil {
			return nil, err
		}

		return func() error {
			return idp.sendMessageForm(w, r, form, el, write)
		}, nil
	default:
		return nil, fmt.Errorf("unsupported binding %s", endpoint.Binding)
	}
}

// StartLogout logs the user of session out of the identity provider and of every service provider it signed into,
// and finishes with LogoutResultHandler or a redirect to returnURL, which is not validated. The identity
// provider must have a LogoutSessionProvider, a SessionParticipantProvider and a LogoutStateProvider.
//
// This is the front-channel IdP-initiated logout of SAMLProfiles §4.4: each service provider is sent a LogoutRequest in
// turn through the browser, and answers at Config.LogoutURL, which ServeSLO handles. A service provider whose only
// single logout service is on the SOAP binding is instead logged out over SOAP during the same request, without the
// browser. The caller must protect whatever triggers StartLogout against cross-site request forgery, such as by
// accepting only a same-origin POST, as it ends the session and sends the browser away.
//
// It returns nil once it has written to w, including when a later step fails. Otherwise it writes no status or body,
// and returns an error:
//   - When session is nil, one of the providers is not set, or returnURL is empty and there is no LogoutResultHandler,
//     it ends nothing.
//   - When the participants of the session can't be read or the state can't be saved, it still ends the session with
//     TerminateSession, which may set headers, as ServeSLO does, and returns an error wrapping ErrLogoutNotPropagated.
//   - When the session also can't be ended, the error doesn't wrap ErrLogoutNotPropagated, and the session at the
//     identity provider may still be alive.
func (idp *Provider) StartLogout(w http.ResponseWriter, r *http.Request, session *saml.Session, returnURL string) error {
	return idp.operate(r, saml.EventLogout, func(r *http.Request) error { return idp.startLogout(w, r, session, returnURL) })
}

func (idp *Provider) startLogout(w http.ResponseWriter, r *http.Request, session *saml.Session, returnURL string) error {
	if session == nil {
		return errors.New("cannot start a logout without a session")
	}

	sessionProvider, _, _, err := idp.logoutProviders(samlcore.RequestContext(r))
	if err != nil {
		return err
	}

	if idp.Config.GetLogoutResultHandler(samlcore.RequestContext(r)) == nil && returnURL == "" {
		return errors.New("cannot start a logout without a return URL when the identity provider has no LogoutResultHandler")
	}

	if err = idp.beginLogout(w, r, []*saml.Session{session}, "", returnURL, nil); err == nil {
		return nil
	}

	if termErr := sessionProvider.TerminateSession(samlcore.RequestContext(r), w, r, session); termErr != nil && !errors.Is(termErr, saml.ErrPartialLogout) {
		return fmt.Errorf("cannot end the session after the logout could not begin: %w", errors.Join(err, termErr))
	}

	return fmt.Errorf("%w: %w", saml.ErrLogoutNotPropagated, err)
}

// logoutProviders returns each provider that a propagated logout needs, or an error naming the first that is not set.
func (idp *Provider) logoutProviders(ctx context.Context) (LogoutSessionProvider, SessionParticipantProvider, LogoutStateProvider, error) {
	switch {
	case idp.Store.GetLogoutSessionProvider(ctx) == nil:
		return nil, nil, nil, errors.New("the identity provider has no LogoutSessionProvider")
	case idp.Store.GetSessionParticipantProvider(ctx) == nil:
		return nil, nil, nil, errors.New("the identity provider has no SessionParticipantProvider")
	case idp.Store.GetLogoutStateProvider(ctx) == nil:
		return nil, nil, nil, errors.New("the identity provider has no LogoutStateProvider")
	}

	return idp.Store.GetLogoutSessionProvider(ctx), idp.Store.GetSessionParticipantProvider(ctx), idp.Store.GetLogoutStateProvider(ctx), nil
}

// beginLogout closes and reads the participants of the sessions, so that no service provider is sent an assertion for
// them that this logout won't reach, leaving out the service provider with excludeEntityID, saves
// the state with the returnURL or origin that the logout finishes with, ends the sessions and sends the browser to
// the first participant. The sessions are ended before any participant is visited, so a service provider that never
// returns the browser can't leave the user logged in at the identity provider (SAMLProfiles §4.4.3.2 leaves the
// timing to the identity provider).
//
// It returns an error, having written nothing, if it fails before the sessions are ended. After that a failure to
// reach a participant finishes the logout with that participant failed, and only a failure in finishLogout is
// written to w as an HTTP error.
func (idp *Provider) beginLogout(w http.ResponseWriter, r *http.Request, sessions []*saml.Session, excludeEntityID, returnURL string, origin *LogoutOrigin) error {
	sessionProvider, participantProvider, stateProvider, err := idp.logoutProviders(samlcore.RequestContext(r))
	if err != nil {
		return err
	}

	// ASVS v5.0.0-7.6.1: every service provider that was given an assertion for the session is logged out too, and none
	// is given another.
	participants, err := closeSessionParticipants(r, participantProvider, sessions)
	if err != nil {
		return err
	}

	state := newLogoutState(samlcore.RequestContext(r), idp, participants, excludeEntityID)
	state.ReturnURL, state.Origin = returnURL, origin

	if err = saveLogoutState(r, stateProvider, state); err != nil {
		return fmt.Errorf("cannot save the logout state: %w", err)
	}

	// ASVS v5.0.0-7.4.1, v5.0.0-7.6.1: the session is ended before any service provider is visited, so one that never
	// returns the browser can't keep it alive.
	idp.terminateLogoutSessions(w, r, sessionProvider, sessions, state, state.requestState())

	// continueLogout and startParallelLogout save the state again, with the result of the termination, before they
	// write.
	if handler := idp.Config.GetParallelLogoutHandler(samlcore.RequestContext(r)); handler != nil {
		err = idp.startParallelLogout(w, r, stateProvider, state, handler)
	} else {
		err = idp.continueLogout(w, r, stateProvider, state)
	}

	if err != nil {
		idp.writeContinueLogoutError(w, r, state, err)
	}

	return nil
}

// closeSessionParticipants closes the participants of every one of the sessions and returns them, so that no service
// provider is sent an assertion for them that the logout won't reach. If the participants of a session can't be
// closed it returns an error with the participants of the sessions before it, which are closed and which no later
// call returns, so that a caller which can still reach them does.
func closeSessionParticipants(r *http.Request, provider SessionParticipantProvider, sessions []*saml.Session) ([]SessionParticipant, error) {
	var participants []SessionParticipant

	for _, session := range sessions {
		found, err := provider.CloseSessionParticipants(samlcore.RequestContext(r), session)
		if err != nil {
			return participants, fmt.Errorf("cannot find the service providers of the session: %w", err)
		}

		participants = append(participants, found...)
	}

	return participants, nil
}

// terminateLogoutSessions ends the sessions and records SessionTerminated and PartialLogout on state, for beginLogout
// and soapLogoutStatus. A failure to end a session doesn't stop the logout: the service providers are still logged
// out, and the result reports that the session was not ended. It is reported as an EventSessionTermination for the
// request in requestState.
func (idp *Provider) terminateLogoutSessions(w http.ResponseWriter, r *http.Request, provider LogoutSessionProvider, sessions []*saml.Session, state *LogoutState, requestState samlcore.RequestState) {
	state.SessionTerminated = true

	for _, session := range sessions {
		err := provider.TerminateSession(samlcore.RequestContext(r), w, r, session)

		switch {
		case err == nil:
		case errors.Is(err, saml.ErrPartialLogout):
			state.PartialLogout = true
		default:
			idp.observe(r, requestState.Warning(saml.EventSessionTermination, saml.ErrServerError.WithDebugf("cannot terminate session: %s", err).WithWrap(err)))

			state.SessionTerminated = false
		}
	}
}

// finishLogout deletes the state and ends the logout. A service provider that started it is sent its LogoutResponse;
// otherwise the LogoutResultHandler is called, or the browser is redirected to the return URL. It returns an error
// only if nothing has been written to w, which wraps ErrLogoutStateConflict if another request changed the state.
//
// The state is first saved with no outstanding request, so that of two requests which loaded the same revision only
// one finishes the logout, and a stale copy can't save it again once it is deleted. It is deleted only if that save
// succeeds: when the save fails for another reason the logout is still finished, so the browser isn't stranded, but
// the stored state is left to expire, as it may be a newer revision which another request saved. If mustSave is set,
// as it is for FinishParallelLogout, which any later request can call again, that save failure is instead returned
// before anything is written, so the logout is finished once.
//
// This is where a propagated logout is reported to the Observer as an EventLogout, with the outcome that
// LogoutRequest.answer describes.
func (idp *Provider) finishLogout(w http.ResponseWriter, r *http.Request, provider LogoutStateProvider, state *LogoutState, mustSave bool) error {
	state.clearRequests()
	state.Finished = true

	// ASVS v5.0.0-15.4.2: the state is saved as finished before anything is written, so that of two requests at the
	// same moment only one finishes the logout.
	switch err := saveLogoutState(r, provider, state); {
	case errors.Is(err, saml.ErrLogoutStateConflict):
		return err
	case err != nil && mustSave:
		return fmt.Errorf("cannot save the logout state as finished: %w", err)
	case err != nil:
		idp.observe(r, state.requestState().Warning(saml.EventStore,
			saml.ErrServerError.WithDebugf("failed to save logout state before finishing, leaving it to expire: %s", err).WithWrap(err)))
	default:
		if err = provider.DeleteLogoutState(samlcore.RequestContext(r), state.ID); err != nil {
			idp.observe(r, state.requestState().Warning(saml.EventStore,
				saml.ErrServerError.WithDebugf("failed to delete logout state: %s", err).WithWrap(err)))
		}
	}

	if origin := state.Origin; origin != nil {
		// The response is made in the context of the service provider that asked, as the participants were, so
		// that it is issued by the identity provider that it asked. If that context can't be had, it is still
		// answered, in the context of r.
		peer, err := idp.logoutPeerRequest(r, origin.ServiceProviderEntityID, origin.IdentityProviderEntityID)
		if err != nil {
			idp.observe(r, state.requestState().Warning(saml.EventLogoutContext,
				saml.ErrServerError.WithDebugf("cannot answer the service provider that started the logout in its context: %s", err).WithWrap(err)))

			peer = r
		}

		// The response is signed with the algorithms for the service provider that asked. If it is no longer
		// known it is still answered, at the endpoint that was checked when it asked, with those of the identity
		// provider.
		metadata, err := idp.serviceProvider(peer, origin.ServiceProviderEntityID)
		if err != nil {
			metadata = nil
		}

		req := &LogoutRequest{
			IDP:                     idp,
			HTTPRequest:             peer,
			RelayState:              origin.RelayState,
			Request:                 saml.LogoutRequest{ID: origin.RequestID},
			serviceProviderMetadata: metadata,
			sloEndpoint:             &origin.SLOEndpoint,
			Now:                     idp.now(samlcore.RequestContext(r)),
		}

		status := state.status()

		err = req.WriteResponse(w, status)
		if errors.Is(err, saml.ErrResponseNotBuilt) {
			return err
		}

		event := logoutStatusEvent(state.requestState(), status, nil)
		event.SigningKeyID = req.signing.signedWith()

		if err != nil {
			event.Outcome = saml.OutcomeFailure
			event.Err = saml.ErrServerError.WithDebugf("failed to write logout response: %s", err).WithWrap(err)
		}

		idp.observe(r, event)

		return nil
	}

	idp.observe(r, logoutStatusEvent(state.requestState(), state.status(), nil))

	if idp.Config.GetLogoutResultHandler(samlcore.RequestContext(r)) != nil {
		idp.Config.GetLogoutResultHandler(samlcore.RequestContext(r)).FinishLogout(samlcore.RequestContext(r), w, r, state.result())

		return nil
	}

	// ASVS v5.0.0-14.3.2: the redirect at the end of a logout must not be cached.
	samlcore.SetNoCacheHeaders(w)
	// The return URL is chosen by the application, not the request. The gosec G710 finding here is excluded in
	// .golangci.yml rather than by a directive, as its taint analysis does not report it on every run.
	//
	// MISS ASVS v5.0.0-3.4.1, v5.0.0-3.4.3, v5.0.0-3.4.4, v5.0.0-3.4.5, v5.0.0-3.4.6: every response should have the
	// HSTS, Content-Security-Policy with frame-ancestors, nosniff and Referrer-Policy headers. The redirect has none of
	// them, so the application has to add them.
	//
	// MISS ASVS v5.0.0-3.7.2: a redirect to another host should only be to one on an allowlist. The return URL is not
	// checked against any, so the application has to check it before it calls StartLogout.
	http.Redirect(w, r, state.ReturnURL, http.StatusFound)

	return nil
}
