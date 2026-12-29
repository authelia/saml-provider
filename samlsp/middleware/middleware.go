// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/xhtml"
	"authelia.com/provider/saml/samlsp"
)

// Middleware implements middleware than allows a web application
// to support SAML.
//
// It implements [http.Handler] so that it can provide the metadata and ACS endpoints,
// typically /saml/metadata and /saml/acs, respectively.
//
// It also provides middleware RequireAccount which redirects users to
// the auth process if they do not have session credentials.
//
// When redirecting the user through the SAML auth flow, the middleware assigns
// a temporary cookie with a random name beginning with "saml_". The value of
// the cookie is a signed JSON Web Token containing the original URL requested
// and the SAML request ID. The random part of the name corresponds to the
// RelayState parameter passed through the SAML flow.
//
// When validating the SAML response, the RelayState is used to look up the
// correct cookie, validate that the SAML request ID, and redirect the user
// back to their original URL.
//
// Sessions are established by issuing a JSON Web Token (JWT) as a session
// cookie once the SAML flow has succeeded. The JWT token contains the
// authenticated attributes from the SAML assertion.
//
// When the middleware receives a request with a valid session JWT it extracts
// the SAML attributes and modifies the [http.Request] object adding a Context
// object to the request context that contains attributes from the initial
// SAML assertion.
//
// When issuing JSON Web Tokens, a signing key is required. Because the
// SAML service provider already has a private key, we borrow that key
// to sign the JWTs as well.
type Middleware struct {
	ServiceProvider  samlsp.Provider
	OnError          func(w http.ResponseWriter, r *http.Request, err error)
	Binding          string // saml.HTTPRedirectBinding, saml.HTTPPostBinding or saml.HTTPPostSimpleSignBinding. Empty is the first that the IdP has.
	ResponseBinding  string // saml.HTTPPostBinding, saml.HTTPArtifactBinding or saml.HTTPPostSimpleSignBinding.
	RequestTracker   RequestTracker
	Session          SessionProvider
	AssertionHandler AssertionHandler

	// LogoutRequestTracker tracks the LogoutRequests of HandleStartLogout. Its cookies must be for the path of SloURL.
	LogoutRequestTracker RequestTracker

	// LogoutRedirectURI is where the user is redirected to after a logout that HandleStartLogout started. If it is
	// empty, it is the DefaultRedirectURI of samlsp.Provider.
	LogoutRedirectURI string

	// OnPartialLogout answers the browser in place of the redirect to LogoutRedirectURI if the identity provider logged
	// the user out, but not of every other service provider (SAMLCore §3.7.3.2), such as with a page that tells the user to
	// close the browser. The error is saml.ErrPartialLogout. If OnPartialLogout is nil, a warning is logged with
	// [slog.Default] and the user is redirected all the same.
	OnPartialLogout func(w http.ResponseWriter, r *http.Request, err error)
}

// ServeHTTP implements [http.Handler] and serves the SAML-specific HTTP endpoints
// on the URIs specified by m.ServiceProvider.MetadataURL and
// m.ServiceProvider.AcsURL, and m.ServiceProvider.SloURL if there are
// m.ServiceProvider.LogoutBindings.
//
// MISS ASVS v5.0.0-4.1.4: only the methods that are supported may be used, but the metadata and the ACS are served for
// any method.
func (m *Middleware) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	if r.URL.Path == m.ServiceProvider.Config.GetMetadataURL(ctx).Path {
		m.ServeMetadata(w, r)
		return
	}

	if r.URL.Path == m.ServiceProvider.Config.GetAcsURL(ctx).Path {
		m.ServeACS(w, r)
		return
	}

	if len(m.ServiceProvider.Config.GetLogoutBindings(ctx)) != 0 && r.URL.Path == m.ServiceProvider.Config.GetSloURL(ctx).Path {
		m.ServeSLO(w, r)
		return
	}

	http.NotFoundHandler().ServeHTTP(w, r)
}

// ServeMetadata handles requests for the SAML metadata endpoint. The metadata is signed, see
// saml.ServiceProvider.SignedMetadata. It responds with 500 if it can't be signed, or if the encryption keys of the
// samlsp.Provider are not valid, as an identity provider might send assertions in plaintext if it were served metadata
// without one.
//
// ASVS v5.0.0-16.5.3: if the metadata can't be made with its signature and valid keys, none is served.
//
// MISS ASVS v5.0.0-3.4.1, v5.0.0-3.4.4: the response needs Strict-Transport-Security and X-Content-Type-Options. The
// application has to add them.
func (m *Middleware) ServeMetadata(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	buf, err := m.ServiceProvider.SignedMetadata(ctx)
	if err != nil {
		internalServerError(w, r, "saml: cannot serve metadata", err)
		return
	}

	// MISS ASVS v5.0.0-4.1.1: the Content-Type of XML must have a charset, and this one has none.
	w.Header().Set("Content-Type", "application/samlmetadata+xml")

	if _, err = w.Write(buf); err != nil { //nolint:gosec // The metadata is generated from configuration, not the request.
		logError(r, "saml: cannot write metadata", err)
	}
}

// ServeACS handles requests for the SAML ACS endpoint.
func (m *Middleware) ServeACS(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// ASVS v5.0.0-15.2.2: net/http limits the body of a form to 10 MiB.
	err := r.ParseForm()
	if err != nil {
		m.OnError(w, r, err)
		return
	}

	possibleRequestIDs := []string{}
	if m.ServiceProvider.Config.GetAllowIDPInitiated(ctx) {
		possibleRequestIDs = append(possibleRequestIDs, "")
	}

	// ASVS v5.0.0-2.3.1, v5.0.0-3.5.1: a response is only accepted from the browser that the request was made for,
	// which has its cookie, so a login can't be forged by another site or skip a step.
	trackedRequests := m.RequestTracker.GetTrackedRequests(r)
	for _, tr := range trackedRequests {
		possibleRequestIDs = append(possibleRequestIDs, tr.SAMLRequestID)
	}

	assertion, err := m.ServiceProvider.ParseResponse(r, possibleRequestIDs)
	if err != nil {
		m.OnError(w, r, err)
		return
	}

	// DEFAULT MISS ASVS v5.0.0-16.3.1: a successful authentication must be logged as a failed one is, but nothing is
	// logged here. An AssertionHandler can do that.
	if handlerErr := m.AssertionHandler.HandleAssertion(assertion); handlerErr != nil {
		m.OnError(w, r, handlerErr)
		return
	}

	m.CreateSessionFromAssertion(w, r, assertion, m.ServiceProvider.Config.GetDefaultRedirectURI(ctx))
}

// RequireAccount is HTTP middleware that requires that each request be
// associated with a valid session. If the request is not associated with a valid
// session, then rather than serve the request, the middleware redirects the user
// to start the SAML auth flow.
//
// If the request has a session that is not accepted, such as one that was made with another key, the reason is logged
// with [slog.Default], unless it is that the session has expired (ErrSessionExpired). A user who is sent to the identity
// provider again and again otherwise leaves no trace of why.
//
// ASVS v5.0.0-8.2.1, v5.0.0-8.3.1: a request is only served with a valid session, which is checked here and not by the
// client.
//
// ASVS v5.0.0-16.5.3: if it isn't known whether the session is valid, the request is refused.
//
// DEFAULT MISS ASVS v5.0.0-7.6.2: a new session must take an action of the user, but any request, such as one that
// another site causes, starts a login that an identity provider with a session may complete unseen. ForceAuthn has the
// user authenticate.
func (m *Middleware) RequireAccount(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, err := m.Session.GetSession(r)
		if session != nil {
			r = r.WithContext(ContextWithSession(r.Context(), session))
			handler.ServeHTTP(w, r)

			return
		}

		if errors.Is(err, ErrNoSession) {
			//nolint:errorlint // ErrNoSession itself is that there is no session, and an error that wraps it says why one isn't accepted.
			if err != ErrNoSession && !errors.Is(err, ErrSessionExpired) {
				// ASVS v5.0.0-16.3.3: a session that isn't accepted, such as a forged one, is logged, without the token
				// in it.
				slog.Default().WarnContext(r.Context(), "saml: the session cookie is not accepted", slog.String("error", logValue(err.Error())))
			}

			m.HandleStartAuthFlow(w, r)

			return
		}

		m.OnError(w, r, err)
	})
}

// HandleStartAuthFlow is called to start the SAML authentication process. If it can't be started the response is a 500
// without the reason, which is logged with [slog.Default].
//
// MISS ASVS v5.0.0-3.4.1, v5.0.0-3.4.4, v5.0.0-3.4.5, v5.0.0-3.4.8: the response needs Strict-Transport-Security,
// X-Content-Type-Options, a Referrer-Policy and, for the page, Cross-Origin-Opener-Policy. The application has to add
// them. The referrer directive of the policy is obsolete.
func (m *Middleware) HandleStartAuthFlow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// If we try to redirect when the original request is the ACS URL we'll
	// end up in a loop. This is a programming error, so we panic here. In
	// general this means a 500 to the user, which is preferable to a
	// redirect loop.
	if r.URL.Path == m.ServiceProvider.Config.GetAcsURL(ctx).Path {
		panic("don't wrap Middleware with RequireAccount")
	}

	var binding, bindingLocation string
	if m.Binding != "" {
		binding = m.Binding
		bindingLocation = m.ServiceProvider.GetSSOBindingLocation(ctx, binding)
	} else {
		binding, bindingLocation = firstLocation(func(binding string) string { return m.ServiceProvider.GetSSOBindingLocation(ctx, binding) })
	}

	// A request with no destination would be sent to the URL it is served at, which is also a loop.
	if bindingLocation == "" {
		if _, err := m.ServiceProvider.CurrentIDPMetadata(ctx); err != nil {
			internalServerError(w, r, cannotStartAuthFlow, err)
			return
		}

		internalServerError(w, r, cannotStartAuthFlow, errors.New("the identity provider has no single sign-on service for the binding that is https"))

		return
	}

	authReq, err := m.ServiceProvider.MakeAuthenticationRequest(ctx, bindingLocation, binding, m.ResponseBinding)
	if err != nil {
		internalServerError(w, r, cannotStartAuthFlow, err)
		return
	}

	// relayState is limited to 80 bytes but also must be integrity protected.
	// this means that we cannot use a JWT because it is way to long. Instead
	// we set a signed cookie that encodes the original URL which we'll check
	// against the SAML response when we get it.
	relayState, err := m.RequestTracker.TrackRequest(w, r, authReq.ID)
	if err != nil {
		internalServerError(w, r, cannotStartAuthFlow, err)
		return
	}

	// A RequestTracker may return any RelayState.
	if err = m.ServiceProvider.CheckRelayState(ctx, relayState); err != nil {
		internalServerError(w, r, cannotStartAuthFlow, err)
		return
	}

	// SAMLBind §3.4.5.1 and §3.5.5.1.
	//
	// ASVS v5.0.0-14.3.2: the message must not be cached by the browser.
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Pragma", "no-cache")

	if binding == saml.HTTPRedirectBinding {
		redirectURL, err := m.ServiceProvider.RedirectURL(ctx, authReq, relayState)
		if err != nil {
			internalServerError(w, r, cannotStartAuthFlow, err)
			return
		}

		w.Header().Add("Location", redirectURL.String())
		w.WriteHeader(http.StatusFound)

		return
	}

	if binding == saml.HTTPPostBinding || binding == saml.HTTPPostSimpleSignBinding {
		send := m.ServiceProvider.PostForm
		if binding == saml.HTTPPostSimpleSignBinding {
			send = m.ServiceProvider.PostSimpleSignForm
		}

		form, err := send(ctx, authReq, relayState, m.scriptNonce(r))
		if err != nil {
			internalServerError(w, r, cannotStartAuthFlow, err)
			return
		}

		w.Header().Add("Content-Security-Policy", requestFormPolicy)
		// MISS ASVS v5.0.0-4.1.1: the Content-Type of a page must have a charset, and this one has none.
		w.Header().Add("Content-type", "text/html")

		if _, err := w.Write(xhtml.Page(form)); err != nil {
			logError(r, "saml: cannot write the authentication request", err)
		}

		return
	}

	panic("not reached")
}

// firstLocation returns the first of the bindings that a request can be sent on through the browser, in the order that they
// are preferred in, which location returns a location for, and that location. It is empty if there is none.
func firstLocation(location func(binding string) string) (binding, found string) {
	for _, binding = range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding, saml.HTTPPostSimpleSignBinding} {
		if found = location(binding); found != "" {
			break
		}
	}

	return binding, found
}

// CreateSessionFromAssertion is invoked by ServeHTTP when we have a new, valid SAML assertion.
//
// The user is redirected to the URI of the tracked request, or for an IdP-initiated flow to the
// RelayState, when it is a path on this service provider or an absolute URL with the same scheme
// and host as the ACS URL. Otherwise, the user is redirected to redirectURI.
//
// ASVS v5.0.0-3.7.2: the user is only redirected to this service provider, or to redirectURI, which is configured.
//
// MISS ASVS v5.0.0-14.3.2: the response sets the session cookie, but has no Cache-Control: no-store. The application
// has to add it.
func (m *Middleware) CreateSessionFromAssertion(w http.ResponseWriter, r *http.Request, assertion *samlsp.VerifiedAssertion, redirectURI string) {
	ctx := r.Context()

	if trackedRequestIndex := relayState(r); trackedRequestIndex != "" {
		trackedRequest, err := m.RequestTracker.GetTrackedRequest(r, trackedRequestIndex)
		if err != nil {
			if err == http.ErrNoCookie && m.ServiceProvider.Config.GetAllowIDPInitiated(ctx) {
				if m.isLocalRedirect(ctx, trackedRequestIndex) {
					redirectURI = trackedRequestIndex
				}
			} else {
				m.OnError(w, r, err)
				return
			}
		} else {
			if err := m.RequestTracker.StopTrackingRequest(w, r, trackedRequestIndex); err != nil {
				m.OnError(w, r, err)
				return
			}

			if m.isLocalRedirect(ctx, trackedRequest.URI) {
				redirectURI = trackedRequest.URI
			}
		}
	}

	if err := m.Session.CreateSession(w, r, assertion); err != nil {
		m.OnError(w, r, err)
		return
	}

	http.Redirect(w, r, redirectURI, http.StatusFound) //nolint:gosec // Client supplied targets are restricted by isLocalRedirect.
}

// relayState returns the RelayState sent alongside the SAML message, so a
// query string parameter cannot stand in for one missing from a POST body.
//
// ASVS v5.0.0-15.3.7: where the parameter is read from depends on where the message was, so one in the query can't take
// the place of one in the body.
func relayState(r *http.Request) string {
	if r.PostForm.Has("SAMLResponse") || r.PostForm.Has("SAMLart") {
		return r.PostForm.Get("RelayState")
	}

	return r.URL.Query().Get("RelayState")
}

// isLocalRedirect reports whether uri is a path on this service provider, or
// an absolute URL with the same scheme and host as the ACS URL.
//
// ASVS v5.0.0-1.2.2, v5.0.0-3.7.2: an untrusted URL is only redirected to if it is a path here, or has the scheme and
// the host of the ACS URL.
func (m *Middleware) isLocalRedirect(ctx context.Context, uri string) bool {
	if strings.ContainsFunc(uri, unicode.IsControl) {
		return false
	}

	if strings.HasPrefix(uri, "/") {
		return !strings.HasPrefix(uri, "//") && !strings.HasPrefix(uri, "/\\")
	}

	u, err := url.Parse(uri)
	if err != nil {
		return false
	}

	return u.User == nil &&
		strings.EqualFold(u.Scheme, m.ServiceProvider.Config.GetAcsURL(ctx).Scheme) &&
		strings.EqualFold(u.Host, m.ServiceProvider.Config.GetAcsURL(ctx).Host)
}

// RequireAttribute returns a middleware function that requires that the
// SAML attribute `name` be set to `value`. This can be used to require
// that a remote user be a member of a group. It relies on the Claims assigned
// to to the context in RequireAccount.
//
// ASVS v5.0.0-8.2.1, v5.0.0-8.3.1: access is restricted to users with an explicit attribute, which is checked here and
// refused by default.
//
// MISS ASVS v5.0.0-8.3.2: a change of the attribute must apply at once, but it is that of the assertion until the
// session ends.
//
// MISS ASVS v5.0.0-16.3.2: a failed authorization must be logged, and this one isn't.
func RequireAttribute(name, value string) func(http.Handler) http.Handler {
	return func(handler http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if session := SessionFromContext(r.Context()); session != nil {
				// this will panic if we have the wrong type of Session, and that is OK.
				sessionWithAttributes := session.(SessionWithAttributes)

				attributes := sessionWithAttributes.GetAttributes()
				if values, ok := attributes[name]; ok {
					if slices.Contains(values, value) {
						handler.ServeHTTP(w, r)
						return
					}
				}
			}

			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		})
	}
}
