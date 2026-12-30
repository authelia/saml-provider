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
	"authelia.com/provider/saml/internal/samlcore"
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

	// LogoutPostOnly has HandleStartLogout answer a request that isn't a POST with 405, and leave the session as it is.
	// Without it a link or an image of another site logs the user out. A form of another site still can if the browser
	// sends the session cookie with it: see HandleStartLogout.
	LogoutPostOnly bool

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
func (m *Middleware) ServeMetadata(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	buf, err := m.ServiceProvider.SignedMetadata(ctx)
	if err != nil {
		internalServerError(w, r, "saml: cannot serve metadata", err)
		return
	}

	w.Header().Set("Content-Type", "application/samlmetadata+xml")

	if _, err = w.Write(buf); err != nil { //nolint:gosec // The metadata is generated from configuration, not the request.
		logError(r, "saml: cannot write metadata", err)
	}
}

// ServeACS handles requests for the SAML ACS endpoint.
func (m *Middleware) ServeACS(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	err := r.ParseForm()
	if err != nil {
		m.OnError(w, r, err)
		return
	}

	possibleRequestIDs := []string{}
	if m.ServiceProvider.Config.GetAllowIDPInitiated(ctx) {
		possibleRequestIDs = append(possibleRequestIDs, "")
	}

	possibleRequestIDs = append(possibleRequestIDs, trackedRequestIDs(m.RequestTracker, r)...)

	assertion, err := m.ServiceProvider.ParseResponse(r, possibleRequestIDs)
	if err != nil {
		m.OnError(w, r, err)
		return
	}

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
// A session that GetSession of the SessionProvider returns with an error is not used.
//
// If the request has a session that is not accepted, such as one that was made with another key, the reason is logged
// with [slog.Default], unless it is that the session has expired (ErrSessionExpired). A user who is sent to the identity
// provider again and again otherwise leaves no trace of why.
func (m *Middleware) RequireAccount(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, err := m.Session.GetSession(r)
		if err == nil && session != nil {
			r = r.WithContext(ContextWithSession(r.Context(), session))
			handler.ServeHTTP(w, r)

			return
		}

		if errors.Is(err, ErrNoSession) {
			//nolint:errorlint // ErrNoSession itself is that there is no session, and an error that wraps it says why one isn't accepted.
			if err != ErrNoSession && !errors.Is(err, ErrSessionExpired) {
				slog.Default().WarnContext(r.Context(), "saml: the session cookie is not accepted", slog.String("error", logValue(err.Error())))
			}

			m.HandleStartAuthFlow(w, r)

			return
		}

		if err == nil {
			err = errNoSessionResult
		}

		m.OnError(w, r, err)
	})
}

// HandleStartAuthFlow is called to start the SAML authentication process. If it can't be started the response is a 500
// without the reason, which is logged with [slog.Default].
func (m *Middleware) HandleStartAuthFlow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// The user would return to the ACS after the login, which is a loop. Either the Middleware is wrapped with
	// RequireAccount, or the user agent escaped a slash in the path, which http.ServeMux takes for another path.
	if r.URL.Path == m.ServiceProvider.Config.GetAcsURL(ctx).Path {
		internalServerError(w, r, cannotStartAuthFlow, errors.New("the request is for the assertion consumer service: don't wrap Middleware with RequireAccount"))
		return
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
	samlcore.SetMessageHeaders(w)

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
// Nothing protects the RelayState, so the tracked request that it is of is only finished by an assertion that answers it
// (SAMLBind §3.5.5.2 and §3.6.5.2). It stays pending, and its URI is not used, if the assertion is unsolicited,
// and an assertion that answers another request is refused.
func (m *Middleware) CreateSessionFromAssertion(w http.ResponseWriter, r *http.Request, assertion *samlsp.VerifiedAssertion, redirectURI string) {
	ctx := r.Context()

	if index := relayState(r); index != "" {
		trackedRequest, err := m.RequestTracker.GetTrackedRequest(r, index)

		switch {
		case err == http.ErrNoCookie && m.ServiceProvider.Config.GetAllowIDPInitiated(ctx):
			if m.isLocalRedirect(ctx, index) {
				redirectURI = index
			}
		case err != nil:
			m.OnError(w, r, err)
			return
		case trackedRequest.SAMLRequestID != "" && answersRequest(assertion.Assertion(), trackedRequest.SAMLRequestID):
			if err = m.RequestTracker.StopTrackingRequest(w, r, index); err != nil {
				m.OnError(w, r, err)
				return
			}

			if m.isLocalRedirect(ctx, trackedRequest.URI) {
				redirectURI = trackedRequest.URI
			}
		case !answersRequest(assertion.Assertion(), ""):
			m.OnError(w, r, saml.ErrInResponseToMismatch.WithDebug("the assertion does not answer the request that the RelayState is of"))
			return
		}
	}

	if err := m.Session.CreateSession(w, r, assertion); err != nil {
		m.OnError(w, r, err)
		return
	}

	http.Redirect(w, r, redirectURI, http.StatusFound) //nolint:gosec // Client supplied targets are restricted by isLocalRedirect.
}

// trackedRequestIDs returns the IDs of the requests that the response in r may answer: those that the tracker returns, and
// that of the RelayState, which the tracker may leave out if there are many.
func trackedRequestIDs(tracker RequestTracker, r *http.Request) []string {
	index := relayState(r)
	tracked := tracker.GetTrackedRequests(r)
	ids := make([]string, 0, len(tracked)+1)

	for _, request := range tracked {
		ids = append(ids, request.SAMLRequestID)
	}

	if index != "" && !slices.ContainsFunc(tracked, func(request TrackedRequest) bool { return request.Index == index }) {
		if request, err := tracker.GetTrackedRequest(r, index); err == nil {
			ids = append(ids, request.SAMLRequestID)
		}
	}

	return ids
}

// answersRequest returns whether a bearer confirmation of the assertion has requestID as its InResponseTo. With an empty
// requestID it returns whether the assertion is unsolicited, as no confirmation then has an InResponseTo.
func answersRequest(assertion *saml.Assertion, requestID string) bool {
	unsolicited := true

	if assertion.Subject != nil {
		for _, confirmation := range assertion.Subject.SubjectConfirmations {
			data := confirmation.SubjectConfirmationData
			if confirmation.Method != samlcore.BearerSubjectConfirmationMethod || data == nil || data.InResponseTo == "" {
				continue
			}

			if data.InResponseTo == requestID {
				return true
			}

			unsolicited = false
		}
	}

	return requestID == "" && unsolicited
}

// relayState returns the RelayState sent alongside the SAML message, so a
// query string parameter cannot stand in for one missing from a POST body.
func relayState(r *http.Request) string {
	if r.PostForm.Has("SAMLResponse") || r.PostForm.Has("SAMLart") {
		return r.PostForm.Get("RelayState")
	}

	return r.URL.Query().Get("RelayState")
}

// isLocalRedirect reports whether uri is a path on this service provider, or
// an absolute URL with the same scheme and host as the ACS URL.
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
