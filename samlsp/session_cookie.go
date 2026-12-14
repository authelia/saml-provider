package samlsp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"time"

	"authelia.com/provider/saml"
)

const defaultSessionCookieName = "token"

// ErrSessionsNotRevocable is returned by CookieSessionProvider.EndSessions if it has no Revocations, or a Codec that is
// not a RevocableSessionCodec, so that only the cookie of the browser could be removed.
var ErrSessionsNotRevocable = errors.New("saml: the sessions of other browsers can't be ended")

// ErrSessionEnded is returned by CookieSessionProvider.CreateSession for an assertion which was issued before the identity
// provider ended the session that it is for.
var ErrSessionEnded = errors.New("saml: the identity provider ended the session of the assertion")

// maxSessionCookieSize is the most bytes that the name and the value of a cookie can have together for browsers to keep
// it. RFC 6265 §6.1 has them keep a cookie of at least 4096 bytes, and they silently drop one that is larger.
const maxSessionCookieSize = 4096

// ErrSessionCookieTooLarge is returned by CookieSessionProvider.CreateSession for a session that doesn't fit in a cookie.
// A browser silently drops such a cookie, so the user would return without a session and be sent to the identity provider
// again, without end. It is usually due to the number of attributes in the assertion: have the identity provider send
// fewer, leave some out with a SessionCodec, or keep the sessions elsewhere with a SessionProvider.
var ErrSessionCookieTooLarge = errors.New("saml: the session cookie is larger than browsers accept")

var _ LogoutSessionProvider = CookieSessionProvider{}

// CookieSessionProvider is an implementation of SessionProvider that stores
// session tokens in an HTTP cookie.
type CookieSessionProvider struct {
	Name     string
	Domain   string
	HTTPOnly bool
	Secure   bool
	SameSite http.SameSite
	MaxAge   time.Duration
	Path     string
	Codec    SessionCodec

	// Revocations records the sessions that a logout ended, as the service provider keeps no list of sessions: a cookie is
	// otherwise accepted until it expires wherever there is a copy of it. Every request with a session looks it up, and
	// is refused if that fails. Without one a logout only removes the cookie of the browser, and the identity provider is
	// told that it failed. It needs a Codec that is a RevocableSessionCodec.
	Revocations SessionRevocationStore

	// MaxAssertionAge is how long after it is issued an assertion is accepted at most, clock skew included. A logout is
	// recorded for as long after the last session that it ends expires, so that an assertion which arrives after the logout
	// is refused.
	MaxAssertionAge time.Duration

	// Clock gives the time that a logout is recorded at. If it is nil, it is that of the system.
	Clock saml.Clock
}

// CreateSession is called when we have received a valid SAML assertion and
// should create a new session and modify the http response accordingly, e.g. by
// setting a cookie.
//
// It returns ErrSessionEnded if the identity provider has ended the session since it issued the assertion (SAMLCore
// §3.7.3.1), and ErrSessionCookieTooLarge if a browser would drop the cookie.
func (c CookieSessionProvider) CreateSession(w http.ResponseWriter, r *http.Request, assertion *saml.Assertion) error {
	session, err := c.Codec.New(assertion)
	if err != nil {
		return err
	}

	revoked, err := c.revoked(r.Context(), session)
	if err != nil {
		return err
	}

	if revoked {
		return ErrSessionEnded
	}

	value, err := c.Codec.Encode(session)
	if err != nil {
		return err
	}

	// The value is written in quotation marks if it has a space or a comma, which count too. The attributes don't.
	written := (&http.Cookie{Name: c.Name, Value: value}).String() //nolint:gosec // It is only measured.
	if size := len(written) - len("="); size > maxSessionCookieSize {
		return fmt.Errorf("%w: it has %d bytes, and they keep one of up to %d", ErrSessionCookieTooLarge, size, maxSessionCookieSize)
	}

	cookie := c.cookie(r) //nolint:gosec // The cookie attributes are configurable by the caller.
	cookie.Value = value
	cookie.MaxAge = int(c.MaxAge.Seconds())
	http.SetCookie(w, cookie)

	return nil
}

// cookie returns the session cookie without a value. One that removes the cookie must have the same attributes, as a
// browser takes one of another domain or path for another cookie, and may refuse one that isn't Secure.
func (c CookieSessionProvider) cookie(r *http.Request) *http.Cookie {
	// Cookies should not have the port attached to them so strip it off.
	domain := c.Domain
	if host, _, err := net.SplitHostPort(domain); err == nil {
		domain = host
	}

	path := c.Path
	if path == "" {
		path = "/"
	}

	return &http.Cookie{ //nolint:gosec // The cookie attributes are configurable by the caller.
		Name:     c.Name,
		Domain:   domain,
		HttpOnly: c.HTTPOnly,
		Secure:   c.Secure || r.URL.Scheme == "https",
		SameSite: c.SameSite,
		Path:     path,
	}
}

// DeleteSession is called to modify the response such that it removed the current
// session, e.g. by deleting a cookie. A copy of the cookie is still accepted, unlike after EndCurrentSession.
func (c CookieSessionProvider) DeleteSession(w http.ResponseWriter, r *http.Request) error {
	if _, err := r.Cookie(c.Name); err == http.ErrNoCookie {
		return nil
	} else if err != nil {
		return err
	}

	cookie := c.cookie(r)            //nolint:gosec // The cookie attributes are configurable by the caller.
	cookie.Expires = time.Unix(1, 0) // past time as close to epoch as possible, but not zero time.Time{}.
	http.SetCookie(w, cookie)

	return nil
}

// GetSession returns the current Session associated with the request, or
// an error that matches ErrNoSession if there is no valid session, or if a logout ended it. If there is a cookie that the
// Codec doesn't accept, the error also wraps that of the Codec. Any other error is one of Revocations, and the request
// must be refused, as it isn't known whether the session was ended.
func (c CookieSessionProvider) GetSession(r *http.Request) (Session, error) {
	session, err := c.decodeSession(r)
	if err != nil {
		return nil, err
	}

	revoked, err := c.revoked(r.Context(), session)
	if err != nil {
		return nil, err
	}

	if revoked {
		return nil, ErrNoSession
	}

	return session, nil
}

// decodeSession returns the session in the cookie of r, whether or not a logout ended it.
func (c CookieSessionProvider) decodeSession(r *http.Request) (Session, error) {
	cookie, err := r.Cookie(c.Name)
	if err == http.ErrNoCookie {
		return nil, ErrNoSession
	} else if err != nil {
		return nil, err
	}

	session, err := c.Codec.Decode(cookie.Value)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoSession, err)
	}

	return session, nil
}

// EndSessions implements LogoutSessionProvider. It removes the cookie of r if request refers to its session, and records
// the logout in Revocations, so that no copy of a session that it refers to is accepted: every one that exists now, and
// one for an assertion which arrives later but was issued no later than the request. The principal may log in again.
//
// The sessions of a principal are those with the Issuer of the request, and with the Format and the value of its NameID.
// The qualifiers are not compared, as they may be omitted from one and not from the other.
func (c CookieSessionProvider) EndSessions(w http.ResponseWriter, r *http.Request, request *saml.LogoutRequest) error {
	ended := SAMLSession{Issuer: request.Issuer.Value, NameID: *request.NameID, IssueInstant: request.IssueInstant}
	for _, index := range request.SessionIndexes {
		ended.SessionIndexes = append(ended.SessionIndexes, index.Value)
	}

	codec, revocable := c.Codec.(RevocableSessionCodec)

	var deleteErr error

	if session, err := c.decodeSession(r); err == nil {
		// If it isn't known whose session it is, it may be one that has to be ended.
		if !revocable || ended.refersTo(codec.SAMLSession(session)) {
			deleteErr = c.DeleteSession(w, r)
		}
	}

	return errors.Join(deleteErr, c.revoke(r.Context(), &ended))
}

// EndCurrentSession implements LogoutSessionProvider. It removes the cookie, and if there are Revocations records the
// logout, so that no copy of the session is accepted.
func (c CookieSessionProvider) EndCurrentSession(w http.ResponseWriter, r *http.Request) (*SAMLSession, error) {
	session, err := c.decodeSession(r)
	if err != nil {
		return nil, err
	}

	// The cookie goes first, so that it does even if Revocations fails.
	if err = c.DeleteSession(w, r); err != nil {
		return nil, err
	}

	codec, ok := c.Codec.(RevocableSessionCodec)
	if !ok {
		return nil, nil
	}

	// The identity provider has ended it already.
	if revoked, revokedErr := c.revoked(r.Context(), session); revokedErr == nil && revoked {
		return nil, ErrNoSession
	}

	current := codec.SAMLSession(session)
	if current == nil || c.Revocations == nil {
		return current, nil
	}

	// The IssueInstant is that of the assertion and not the time now, which is of another clock than that of the identity
	// provider, so that an assertion for a new login is not taken for an earlier one.
	return current, c.revoke(r.Context(), current)
}

// revoke records that the sessions which ended refers to are ended.
func (c CookieSessionProvider) revoke(ctx context.Context, ended *SAMLSession) error {
	codec, ok := c.Codec.(RevocableSessionCodec)
	if !ok || c.Revocations == nil {
		return ErrSessionsNotRevocable
	}

	now := clockTime(c.Clock)

	if err := c.Revocations.RevokeSessions(ctx, ended.revokedKeys(), SessionRevocation{
		IssueInstant: ended.IssueInstant,
		RevokedAt:    now,
		Expires:      now.Add(codec.SessionLifetime() + c.MaxAssertionAge),
	}); err != nil {
		return fmt.Errorf("cannot record the logout: %w", err)
	}

	return nil
}

// revoked returns whether a logout ended the session.
func (c CookieSessionProvider) revoked(ctx context.Context, session Session) (bool, error) {
	codec, ok := c.Codec.(RevocableSessionCodec)
	if !ok || c.Revocations == nil {
		return false, nil
	}

	details := codec.SAMLSession(session)
	if details == nil {
		return false, nil
	}

	revocations, err := c.Revocations.SessionRevocations(ctx, details.keys())
	if err != nil {
		return false, fmt.Errorf("cannot find out whether the session was ended: %w", err)
	}

	return slices.ContainsFunc(revocations, func(revocation SessionRevocation) bool { return revocation.ends(details) }), nil
}

// refersTo returns whether session is one of those that s, the details in a LogoutRequest, refers to.
func (s *SAMLSession) refersTo(session *SAMLSession) bool {
	if session == nil {
		return false
	}

	ended := s.revokedKeys()

	return slices.ContainsFunc(session.keys(), func(key string) bool { return slices.Contains(ended, key) })
}
