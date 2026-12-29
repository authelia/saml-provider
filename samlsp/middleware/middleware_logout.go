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
	"strings"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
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
		slog.Default().WarnContext(r.Context(), "saml: logout request failed", slog.String("error", logValue(fmt.Sprintf("%+v", err))))
	default:
		m.OnError(w, r, err)
	}
}

// serveLogoutResponse handles the LogoutResponse to the request of HandleStartLogout.
func (m *Middleware) serveLogoutResponse(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// The request stays tracked if the response is refused, as anyone can send one, and the valid one may still arrive.
	err := m.ServiceProvider.ValidateLogoutResponseRequest(r, trackedRequestIDs(m.LogoutRequestTracker, r))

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
// binding, which are preferred in that order, or its assertion had no NameID, or an empty one. They also do if the
// LogoutBindings of the service provider have none of those bindings, as the identity provider then has nowhere to
// return the user to. The session at the identity provider then remains.
//
// The application must serve it at a path of its own, and protect it against cross-site request forgery if it matters that
// another site can log the user out. For that set LogoutPostOnly, and refuse a POST of another origin with
// [http.CrossOriginProtection], which lets a GET through. The session cookie has no SameSite attribute unless
// [Options.CookieSameSite] is set, and some browsers send such a cookie with a POST from another site.
func (m *Middleware) HandleStartLogout(w http.ResponseWriter, r *http.Request) {
	if m.LogoutPostOnly && r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)

		return
	}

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

	if session == nil || strings.TrimSpace(session.NameID.Value) == "" || !returns {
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
	samlcore.SetMessageHeaders(w)

	if binding == saml.HTTPRedirectBinding {
		u, err := m.ServiceProvider.RedirectURL(ctx, request, relayState)
		if err != nil {
			return err
		}

		http.Redirect(w, r, u.String(), http.StatusFound) //nolint:gosec // The location is from the metadata of the identity provider, not the request.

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
