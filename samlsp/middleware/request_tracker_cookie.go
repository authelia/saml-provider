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

// cookie returns the cookie that tracks the request of index, without a value. A browser only removes or replaces a cookie
// for one with the same name, path and domain, and this one has no domain, so that only the host that set it receives it.
func (t CookieRequestTracker) cookie(ctx context.Context, index string) *http.Cookie {
	secure := t.responseURL(ctx).Scheme == "https"

	sameSite := t.SameSite
	if sameSite == 0 && secure {
		sameSite = http.SameSiteNoneMode
	}

	return &http.Cookie{ //nolint:gosec // Secure follows the scheme of the endpoint and SameSite is configurable.
		Name:     t.NamePrefix + index,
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

	signedTrackedRequest, err := t.Codec.Encode(trackedRequest)
	if err != nil {
		return "", err
	}

	cookie := t.cookie(ctx, trackedRequest.Index) //nolint:gosec // The cookie attributes are configurable by the caller.
	cookie.Value = signedTrackedRequest
	cookie.MaxAge = int(t.MaxAge.Seconds())
	http.SetCookie(w, cookie)

	return trackedRequest.Index, nil
}

// StopTrackingRequest stops tracking the SAML request given by index, which is a string
// previously returned from TrackRequest.
func (t CookieRequestTracker) StopTrackingRequest(w http.ResponseWriter, r *http.Request, index string) error {
	if _, err := r.Cookie(t.NamePrefix + index); err != nil {
		return err
	}

	cookie := t.cookie(r.Context(), index) //nolint:gosec // The cookie attributes are configurable by the caller.
	cookie.Expires = time.Unix(1, 0)       // past time as close to epoch as possible, but not zero time.Time{}.
	http.SetCookie(w, cookie)

	return nil
}

// GetTrackedRequests returns all the pending tracked requests.
func (t CookieRequestTracker) GetTrackedRequests(r *http.Request) []TrackedRequest {
	rv := []TrackedRequest{}

	for _, cookie := range r.Cookies() {
		if !strings.HasPrefix(cookie.Name, t.NamePrefix) {
			continue
		}

		trackedRequest, err := t.decode(r.Context(), cookie.Value, strings.TrimPrefix(cookie.Name, t.NamePrefix))
		if err != nil {
			continue
		}

		rv = append(rv, *trackedRequest)
	}

	return rv
}

// GetTrackedRequest returns a pending tracked request.
func (t CookieRequestTracker) GetTrackedRequest(r *http.Request, index string) (*TrackedRequest, error) {
	cookie, err := r.Cookie(t.NamePrefix + index)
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
