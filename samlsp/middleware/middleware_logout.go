// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/xhtml"
)

// ServeSLO handles requests for the single logout endpoint, SloURL: a LogoutRequest of the identity provider, on the
// HTTP-Redirect, HTTP-POST, HTTP-POST-SimpleSign or SOAP binding, and the LogoutResponse to the request of HandleStartLogout.
//
// The sessions that a LogoutRequest refers to are ended by Session, which must be a LogoutSessionProvider, and the
// identity provider is answered with Success, or with Responder if one may remain. If Session isn't a LogoutSessionProvider
// the session of the browser is deleted and the answer is Responder. See saml.ServiceProvider.HandleLogoutRequest. A
// request that can't be trusted goes to OnError, and any other error is logged with [slog.Default], as the response is
// then that of the identity provider.
//
// After a LogoutResponse with a Success the user is redirected to LogoutRedirectURI. One that is invalid, or which isn't a
// Success, goes to OnError. If it is a Success with PartialLogout, OnPartialLogout answers instead. The session at this service provider ended before the request was sent.
func (m *Middleware) ServeSLO(w http.ResponseWriter, r *http.Request) {
	// ASVS v5.0.0-15.2.2: the size of a request is limited before it is read.
	r.Body = http.MaxBytesReader(w, r.Body, maxLogoutBodySize)

	// The query of a GET is left to the checks of its signature. This doesn't read the body of a SOAP message, which isn't
	// a form.
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			m.OnError(w, r, err)
			return
		}
	}

	if r.PostForm.Has("SAMLResponse") || r.URL.Query().Has("SAMLResponse") {
		m.serveLogoutResponse(w, r)
		return
	}

	answered, err := m.ServiceProvider.HandleLogoutRequest(w, r, func(request *saml.LogoutRequest) error {
		provider, ok := m.Session.(LogoutSessionProvider)
		if !ok {
			return errors.Join(m.Session.DeleteSession(w, r), fmt.Errorf("%w: %T is not a LogoutSessionProvider", ErrSessionsNotRevocable, m.Session))
		}

		return provider.EndSessions(w, r, request)
	})

	switch {
	case err == nil:
	case answered:
		// ASVS v5.0.0-16.3.3, v5.0.0-16.4.1: a request that is refused is logged, as an attribute that the handler
		// escapes.
		slog.Default().WarnContext(r.Context(), "saml: logout request failed", slog.String("error", logValue(fmt.Sprintf("%+v", err))))
	default:
		m.OnError(w, r, err)
	}
}

// serveLogoutResponse handles the LogoutResponse to the request of HandleStartLogout.
//
// ASVS v5.0.0-3.5.1: only the answer to a LogoutRequest that this browser was sent with is accepted.
func (m *Middleware) serveLogoutResponse(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	trackedRequests := m.LogoutRequestTracker.GetTrackedRequests(r)
	possibleRequestIDs := make([]string, 0, len(trackedRequests))

	for _, tracked := range trackedRequests {
		possibleRequestIDs = append(possibleRequestIDs, tracked.SAMLRequestID)
	}

	// The request stays tracked if the response is refused, as anyone can send one, and the valid one may still arrive.
	err := m.ServiceProvider.ValidateLogoutResponseRequest(r, possibleRequestIDs)

	partial := errors.Is(err, saml.ErrPartialLogout)
	if err != nil && !partial {
		m.OnError(w, r, err)
		return
	}

	if index := relayState(r); index != "" {
		if _, err := m.LogoutRequestTracker.GetTrackedRequest(r, index); err == nil {
			if err = m.LogoutRequestTracker.StopTrackingRequest(w, r, index); err != nil {
				m.OnError(w, r, err)
				return
			}
		}
	}

	if partial {
		if m.OnPartialLogout != nil {
			m.OnPartialLogout(w, r, err)
			return
		}

		slog.Default().WarnContext(r.Context(), "saml: partial logout", slog.String("error", err.Error()))
	}

	http.Redirect(w, r, m.logoutRedirectURI(ctx), http.StatusFound) //nolint:gosec // The location is configured by the caller.
}

// HandleStartLogout ends the session of the user, and sends the browser to the identity provider with a LogoutRequest, to
// end the session there and at the other service providers (SAMLProf §4.4.3.1). The session at this service provider ends
// first, so that it has whatever becomes of the request (SAML2Int §3.2.3). The user returns to ServeSLO, and from there to
// LogoutRedirectURI.
//
// The user goes to LogoutRedirectURI directly if there is no session, or if the identity provider can't be sent a
// LogoutRequest, as its metadata has no SingleLogoutService for the HTTP-Redirect, HTTP-POST or HTTP-POST-SimpleSign
// binding, which are preferred in that order, or its assertion had no NameID. They also do if the LogoutBindings of the
// service provider have none of those bindings, as the identity provider then has nowhere to return the user to. The
// session at the identity provider then remains.
//
// The application must serve it at a path of its own, and protect it against cross-site request forgery if it matters that
// another site can log the user out, such as by accepting only a POST with a token.
//
// ASVS v5.0.0-7.4.1: the session is ended here first, whatever becomes of the request to the identity provider.
//
// MISS ASVS v5.0.0-3.5.1, v5.0.0-3.5.3: the request must be shown to come from the application, and not be a GET, but
// any request logs the user out. The application has to check that.
func (m *Middleware) HandleStartLogout(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	provider, ok := m.Session.(LogoutSessionProvider)
	if !ok {
		m.OnError(w, r, errors.Join(m.Session.DeleteSession(w, r), fmt.Errorf("saml: cannot start a logout: %T is not a LogoutSessionProvider", m.Session)))
		return
	}

	session, err := provider.EndCurrentSession(w, r)

	switch {
	case errors.Is(err, ErrNoSession):
	case err != nil && session == nil:
		m.OnError(w, r, err)
		return
	case err != nil:
		// The cookie is removed, and the identity provider can still be told.
		slog.Default().WarnContext(r.Context(), "saml: cannot end every copy of the session", slog.String("error", logValue(err.Error())))
	}

	returns := slices.ContainsFunc(m.ServiceProvider.Config.GetLogoutBindings(ctx), func(binding string) bool {
		return binding == saml.HTTPRedirectBinding || binding == saml.HTTPPostBinding || binding == saml.HTTPPostSimpleSignBinding
	})

	if session == nil || !returns {
		http.Redirect(w, r, m.logoutRedirectURI(ctx), http.StatusFound)
		return
	}

	binding, location := firstLocation(func(binding string) string { return m.ServiceProvider.GetSLOBindingLocation(ctx, binding) })
	if location == "" {
		http.Redirect(w, r, m.logoutRedirectURI(ctx), http.StatusFound)
		return
	}

	if err = m.sendLogoutRequest(w, r, session, binding, location); err != nil {
		m.OnError(w, r, err)
	}
}

// sendLogoutRequest sends the browser to location with a LogoutRequest for session.
//
// MISS ASVS v5.0.0-3.4.1, v5.0.0-3.4.4, v5.0.0-3.4.5, v5.0.0-3.4.8: the response needs Strict-Transport-Security,
// X-Content-Type-Options, a Referrer-Policy and, for the page, Cross-Origin-Opener-Policy. The application has to add
// them.
func (m *Middleware) sendLogoutRequest(w http.ResponseWriter, r *http.Request, session *SAMLSession, binding, location string) error {
	ctx := r.Context()

	request, err := m.ServiceProvider.MakeSessionLogoutRequest(ctx, location, session.NameID, session.SessionIndexes...)
	if err != nil {
		return err
	}

	relayState, err := m.LogoutRequestTracker.TrackRequest(w, r, request.ID)
	if err != nil {
		return err
	}

	// A RequestTracker may return any RelayState.
	if err = m.ServiceProvider.CheckRelayState(ctx, relayState); err != nil {
		return err
	}

	// SAMLBind §3.4.5.1 and §3.5.5.1.
	//
	// ASVS v5.0.0-14.3.2: the message must not be cached by the browser.
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Pragma", "no-cache")

	if binding == saml.HTTPRedirectBinding {
		u, err := m.ServiceProvider.RedirectURL(ctx, request, relayState)
		if err != nil {
			return err
		}

		http.Redirect(w, r, u.String(), http.StatusFound)

		return nil
	}

	send := m.ServiceProvider.PostForm
	if binding == saml.HTTPPostSimpleSignBinding {
		send = m.ServiceProvider.PostSimpleSignForm
	}

	form, err := send(ctx, request, relayState, m.scriptNonce(r))
	if err != nil {
		return err
	}

	w.Header().Set("Content-Security-Policy", requestFormPolicy)
	// ASVS v5.0.0-4.1.1: the type and the charset are those of the page.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	_, err = w.Write(xhtml.Page(form))

	return err
}

// scriptNonce returns the nonce for the script of a page that answers r, or an empty string if there is none.
func (m *Middleware) scriptNonce(r *http.Request) string {
	ctx := r.Context()

	if m.ServiceProvider.Config.GetScriptNonce(ctx) == nil {
		return ""
	}

	return m.ServiceProvider.Config.GetScriptNonce(ctx)(r)
}

// logoutRedirectURI returns LogoutRedirectURI, or the DefaultRedirectURI of the service provider if it is empty.
func (m *Middleware) logoutRedirectURI(ctx context.Context) string {
	if m.LogoutRedirectURI != "" {
		return m.LogoutRedirectURI
	}

	return m.ServiceProvider.Config.GetDefaultRedirectURI(ctx)
}
