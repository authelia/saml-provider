// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// Package middleware provides helpers that can be used to protect web services using SAML.
//
// [New] returns a [Middleware] for the [Options] of a service provider. The middleware serves the metadata, the
// assertion consumer service and the single logout service of the service provider under the paths of
// [Options.MetadataPath], [Options.AcsPath] and [Options.SloPath], and [Middleware.RequireAccount] wraps the handlers
// that need a session, which it starts by sending the browser to the identity provider. The handlers find the session
// with [SessionFromContext] and its attributes with [AttributeFromContext]. The example of [New] protects a handler.
//
// The middleware is built on [saml.ServiceProvider], and the documentation of package [saml] describes what the service
// provider supports, and its limitations, in detail.
//
// # Single Logout
//
// [Middleware] serves the SloURL of the service provider, and lists it in the metadata for HTTP Redirect, HTTP POST,
// HTTP POST "SimpleSign" and SOAP by default ([Options.LogoutBindings]). Every session that a LogoutRequest of the
// identity provider names ends, in whichever browser it is, and a late assertion for one is refused
// ([ErrSessionEnded]). As sessions are kept in cookies, the logout is recorded in a [SessionRevocationStore], which is
// looked up for every request with a session: if that fails the request is refused.
//
// The default SessionRevocationStore is in memory. A service provider that runs as several instances must set
// [Options.SessionRevocationStore] to one that they share, or a session ends only at the instance that received the
// request, while the identity provider is told that it ended. The clocks of the instances must agree, as a session is
// compared with the time of the logout. A restart also forgets the logouts. It holds 65536 records
// ([DefaultMemorySessionRevocationStoreCapacity]), and a logout that finds it full is answered with Responder.
//
// Which sessions end: those with the issuer, the NameID Format, value and qualifiers, and one of the SessionIndex values of
// the request, or all of the principal if it has none. A NameID that omits the qualifiers has the entity IDs of the
// identity provider and of the service provider for them, so it still ends a session whose NameID has those. One that omits
// another qualifier, such as that of an affiliation, doesn't, as it is another identifier (SAMLCore §3.7.3.1). A session without a SessionIndex is only ended by a request without one. The identity
// provider can't end a session whose assertion had no NameID, as a LogoutRequest must have one. After a logout, an
// assertion that was issued later than the request starts a new session, also before the request expires.
//
// Custom sessions: an [authelia.com/provider/saml/samlidp.SessionProvider] must implement
// [authelia.com/provider/saml/samlidp.LogoutSessionProvider], and a [SessionCodec] [RevocableSessionCodec]. Otherwise
// only the cookie of the browser is removed, and the identity provider is answered with Responder.
//
// Starting: [Middleware.HandleStartLogout] ends the local session, sends the browser to the identity provider, and
// returns it to [Options.LogoutRedirectURI]. The application must protect it against cross-site request forgery, for which
// [Options.LogoutPostOnly] refuses a GET and [http.CrossOriginProtection] a POST of another origin. Set
// [Middleware.OnPartialLogout] to tell the user if the identity provider could not log them out everywhere.
//
// Cookies: a browser doesn't send a SameSite=Lax session cookie with a cross-site POST. The session still ends, but its
// cookie is not removed. HTTP Redirect is listed first for that reason. The cookies that match a login or a logout to its
// response are SameSite=None over https, unless [Options.CookieSameSite] is set: with Lax or Strict, a response that is
// sent with HTTP POST can't be matched to its request.
//
// # Sessions
//
// A session cookie that isn't accepted, such as one made with another key, starts a new login.
// [Middleware.RequireAccount] logs why, unless the session has merely expired, and GetSession of the
// [authelia.com/provider/saml/samlidp.SessionProvider] returns an error that wraps the reason: compare it with
// [saml.ErrNoSession] by [errors.Is]. Browsers drop a cookie whose name and value are larger than 4096 bytes, which
// would send the user to the identity provider again without end, so such a session is refused with
// [ErrSessionCookieTooLarge]. An assertion with many attributes needs a [SessionCodec] that leaves some out, or an
// [authelia.com/provider/saml/samlidp.SessionProvider] that keeps the sessions elsewhere.
//
// A session lasts for an hour, or until the SessionNotOnOrAfter of the assertion if that is sooner, as SAMLProf §4.1.4.3
// recommends. An assertion for which that has passed is refused. [Options].IgnoreSessionNotOnOrAfter ignores it.
//
// OneTimeUse: a session is made in the same way from an assertion with a [saml.OneTimeUse] condition, and keeps its NameID
// and attributes for as long as it lasts. SAMLCore §2.5.1.5 doesn't allow what is in such an assertion to be kept for later,
// but a user could not stay logged in otherwise, so this departs from it. An application for which that matters has a
// [SessionCodec] that leaves the attributes of such an assertion out, and asks for them again with
// [samlsp.Provider.QueryAttributes]. That still keeps the NameID, which the query needs. Only an [AssertionHandler] that
// refuses the assertion keeps nothing of it.
//
// A session is only accepted for the service provider that it was made for, and while the identity provider that logged the
// user in is that of the service provider. A login that is in progress is likewise only finished by the service provider
// that started it, at the same endpoint. Service providers can therefore share a key and a URL, if each has an
// entity ID and an [Options.CookieName] of its own. A session is only accepted once the metadata of the identity provider
// has been loaded, but also after it has expired.
//
// Browsers send the session cookie only to the host of [Options.URL], and not to its subdomains, unless
// [Options.CookieDomain] shares it with the hosts of a domain, each of which can then use the sessions.
//
// The cookie of a login that is in progress has the URL that the user asked for. If it would be too large for browsers to
// keep, it is made without, and the user returns to [Options.DefaultRedirectURI]. A login that is abandoned leaves its
// cookie until [Options.TrackedRequestMaxAge], and browsers only send it to the assertion consumer service. When a login
// finishes, the cookies of all but the 32 newest are removed. They can't be counted before, so an application whose pages
// send many requests in the background must not have each of them start a login: a web server may refuse the response of the
// identity provider if the cookies with it are too large.
//
// # Endpoints, Keys and Pages
//
// [Options] has MetadataPath, AcsPath and SloPath for the paths of the endpoints, and [Options.SessionKey] for a key
// that signs the session and tracked request cookies instead of Key. [Options.ScriptNonce] returns the nonce for the
// script of the pages that post a message, for an application that is served with a Content-Security-Policy of its own.
//
// # Metadata of the Identity Provider
//
// [ParseMetadata] and [FetchMetadata] read the metadata of the identity provider once. Metadata that is kept fresh
// needs a [saml.IdentityProviderMetadataResolver] as [Options.IDPMetadataProvider], as the example of [New] shows.
package middleware
