// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/saml/samlsp"
)

// CookieRequestTracker tracks requests by setting a uniquely named
// cookie for each request.
type CookieRequestTracker struct {
	ServiceProvider *samlsp.Provider
	NamePrefix      string
	Codec           TrackedRequestCodec
	MaxAge          time.Duration
	RelayStateFunc  func(w http.ResponseWriter, r *http.Request) string

	// SameSite is that of the cookies. If it is zero, it is None over https, as the identity provider sends the response
	// with a cross-site POST, which a browser leaves other cookies off, and there is none over http, where browsers refuse
	// None. [http.SameSiteDefaultMode] leaves the attribute out.
	SameSite http.SameSite

	// Path is the path of the cookies, which is that of the endpoint that the responses are sent to. If it is empty, it is
	// that of the AcsURL of ServiceProvider, or of the SloURL for a DefaultLogoutRequestTracker.
	Path string

	// logout is whether the requests are LogoutRequests, whose responses are sent to the SloURL.
	logout bool
}

// path returns the path of the cookies.
func (t CookieRequestTracker) path(ctx context.Context) string {
	if t.Path != "" {
		return t.Path
	}

	endpoint := t.responseURL(ctx)

	// A browser compares the path of a cookie with the path as it requests it, which is escaped (RFC 6265 §5.1.4).
	return endpoint.EscapedPath()
}

// responseURL returns the endpoint that the responses to the requests are sent to.
func (t CookieRequestTracker) responseURL(ctx context.Context) url.URL {
	if t.logout {
		return t.ServiceProvider.Config.GetSloURL(ctx)
	}

	return t.ServiceProvider.Config.GetAcsURL(ctx)
}

// bound returns request with the service provider, the identity provider and the endpoint that a request has now.
func (t CookieRequestTracker) bound(ctx context.Context, request TrackedRequest) (TrackedRequest, error) {
	identityProvider, err := identityProviderID(ctx, t.ServiceProvider)
	if err != nil {
		return TrackedRequest{}, err
	}

	responseURL := t.responseURL(ctx)
	request.ServiceProvider, request.IdentityProvider, request.ResponseURL = serviceProviderID(ctx, t.ServiceProvider), identityProvider, responseURL.String()

	return request, nil
}

// name returns the name of the cookie that tracks the request with the index. RelayStateFunc may return anything as an
// index, and a cookie whose name isn't a token is not sent (RFC 6265 §4.1.1), so what a token can't have is escaped. An
// index that TrackRequest makes has nothing to escape.
func (t CookieRequestTracker) name(index string) string {
	return t.NamePrefix + url.QueryEscape(index)
}

// cookie returns the cookie that tracks the request of index, without a value. A browser only removes or replaces a cookie
// for one with the same name, path and domain, and this one has no domain, so that only the host that set it receives it.
func (t CookieRequestTracker) cookie(ctx context.Context, index string) *http.Cookie {
	secure := t.responseURL(ctx).Scheme == "https"

	sameSite := t.SameSite
	if sameSite == 0 && secure {
		sameSite = http.SameSiteNoneMode
	}

	return &http.Cookie{ //nolint:gosec // Secure follows the scheme of the endpoint and SameSite is configurable.
		Name:     t.name(index),
		HttpOnly: true,
		SameSite: sameSite,
		Secure:   secure,
		Path:     t.path(ctx),
	}
}

// TrackRequest starts tracking the SAML request with the given ID. It returns an
// `index` that should be used as the RelayState in the SAMl request flow.
func (t CookieRequestTracker) TrackRequest(w http.ResponseWriter, r *http.Request, samlRequestID string) (string, error) {
	ctx := r.Context()

	trackedRequest, err := t.bound(ctx, TrackedRequest{
		Index:         base64.RawURLEncoding.EncodeToString(randomBytes(42)),
		SAMLRequestID: samlRequestID,
		URI:           r.URL.String(),
	})
	if err != nil {
		return "", err
	}

	if t.RelayStateFunc != nil {
		relayState := t.RelayStateFunc(w, r)
		if err := t.ServiceProvider.CheckRelayState(ctx, relayState); err != nil {
			return "", err
		}

		if relayState != "" {
			trackedRequest.Index = relayState
		}
	}

	cookie := t.cookie(ctx, trackedRequest.Index) //nolint:gosec // The cookie attributes are configurable by the caller.

	if cookie.Value, err = t.Codec.Encode(trackedRequest); err != nil {
		return "", err
	}

	// A browser drops a cookie that is too large, and the login would then be refused at its end. Where the user was is all
	// that can be long in it, unless the RelayState is, so the user goes to the DefaultRedirectURI instead.
	if cookieSize(cookie.Name, cookie.Value) > maxCookieSize {
		trackedRequest.URI = ""

		if cookie.Value, err = t.Codec.Encode(trackedRequest); err != nil {
			return "", err
		}

		if size := cookieSize(cookie.Name, cookie.Value); size > maxCookieSize {
			return "", fmt.Errorf("%w: it has %d bytes, and they keep one of up to %d", errTrackingCookieTooLarge, size, maxCookieSize)
		}
	}

	cookie.MaxAge = int(t.MaxAge.Seconds())
	http.SetCookie(w, cookie)

	return trackedRequest.Index, nil
}

// StopTrackingRequest stops tracking the SAML request given by index, which is a string
// previously returned from TrackRequest. If the browser has more than 32 requests in progress, it also stops tracking the
// oldest beyond those, which are most likely abandoned.
func (t CookieRequestTracker) StopTrackingRequest(w http.ResponseWriter, r *http.Request, index string) error {
	if _, err := r.Cookie(t.name(index)); err != nil {
		return err
	}

	t.removeCookie(w, r, t.name(index))

	surplus, _ := t.trackingCookies(r)
	for _, cookie := range surplus {
		if cookie.Name != t.name(index) {
			t.removeCookie(w, r, cookie.Name)
		}
	}

	return nil
}

// removeCookie removes the cookie with the name, which is one of the tracker.
func (t CookieRequestTracker) removeCookie(w http.ResponseWriter, r *http.Request, name string) {
	cookie := t.cookie(r.Context(), "") //nolint:gosec // The cookie attributes are configurable by the caller.
	cookie.Name = name
	cookie.Expires = time.Unix(1, 0) // past time as close to epoch as possible, but not zero time.Time{}.
	http.SetCookie(w, cookie)
}

// trackingCookies returns the cookies of the tracker that r has: the maxTrackedRequests that are used, and the surplus. A
// browser sends the oldest first (RFC 6265 §5.4), so those are the surplus.
func (t CookieRequestTracker) trackingCookies(r *http.Request) (surplus, used []*http.Cookie) {
	cookies := slices.DeleteFunc(r.Cookies(), func(cookie *http.Cookie) bool { return !strings.HasPrefix(cookie.Name, t.NamePrefix) })
	first := max(0, len(cookies)-maxTrackedRequests)

	return cookies[:first], cookies[first:]
}

// GetTrackedRequests returns the pending tracked requests, of which it looks at the 32 newest. GetTrackedRequest finds an
// older one.
func (t CookieRequestTracker) GetTrackedRequests(r *http.Request) []TrackedRequest {
	rv := []TrackedRequest{}

	_, cookies := t.trackingCookies(r)
	for _, cookie := range cookies {
		index, err := url.QueryUnescape(strings.TrimPrefix(cookie.Name, t.NamePrefix))
		if err != nil {
			continue
		}

		trackedRequest, err := t.decode(r.Context(), cookie.Value, index)
		if err != nil {
			continue
		}

		rv = append(rv, *trackedRequest)
	}

	return rv
}

// GetTrackedRequest returns a pending tracked request.
func (t CookieRequestTracker) GetTrackedRequest(r *http.Request, index string) (*TrackedRequest, error) {
	cookie, err := r.Cookie(t.name(index))
	if err != nil {
		return nil, err
	}

	return t.decode(r.Context(), cookie.Value, index)
}

// decode returns the tracked request of the cookie for index that has value.
func (t CookieRequestTracker) decode(ctx context.Context, value, index string) (*TrackedRequest, error) {
	trackedRequest, err := t.Codec.Decode(value)
	if err != nil {
		return nil, err
	}

	if trackedRequest.Index != index {
		return nil, fmt.Errorf("expected index %q, got %q", index, trackedRequest.Index)
	}

	bound, err := t.bound(ctx, *trackedRequest)
	if err != nil {
		return nil, err
	}

	if *trackedRequest != bound {
		return nil, errRequestOfAnotherProvider
	}

	return trackedRequest, nil
}

var (
	_ RequestTracker = CookieRequestTracker{}
)
