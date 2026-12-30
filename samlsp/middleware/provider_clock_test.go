// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
)

func TestOptionsClockAndMaxIssueDelayReachEveryPart(t *testing.T) {
	test := NewMiddlewareTest(t)
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

	middleware, err := New(Options{
		URL:           mustParseURL("https://sp.example.org/"),
		Key:           test.JWTKey,
		IDPMetadata:   test.Middleware.ServiceProvider.Store.(*samlsp.Store).IDPMetadata,
		Clock:         saml.FixedClock(now),
		MaxIssueDelay: 10 * time.Minute,
	})
	require.NoError(t, err)

	assert.Equal(t, saml.Clock(saml.FixedClock(now)), middleware.ServiceProvider.Config.(*samlsp.Config).Clock)
	assert.Equal(t, 10*time.Minute, middleware.ServiceProvider.Config.(*samlsp.Config).MaxIssueDelay)

	tracker := middleware.RequestTracker.(CookieRequestTracker)
	assert.Equal(t, 10*time.Minute, tracker.MaxAge)

	codec := tracker.Codec.(JWTTrackedRequestCodec)
	tracked, err := codec.Encode(TrackedRequest{Index: "index", SAMLRequestID: "id-1", URI: "/"})
	require.NoError(t, err)

	codec.Clock = saml.FixedClock(now.Add(10*time.Minute - time.Second))
	_, err = codec.Decode(tracked)
	assert.NoError(t, err)

	codec.Clock = saml.FixedClock(now.Add(10*time.Minute + time.Second))
	_, err = codec.Decode(tracked)
	assert.Error(t, err)

	sessions := middleware.Session.(CookieSessionProvider).Codec.(JWTSessionCodec)
	session := encodeTestSession(t, sessions)

	_, err = sessions.Decode(t.Context(), session)
	assert.NoError(t, err)

	sessions.Clock = saml.FixedClock(now.Add(sessions.MaxAge + time.Second))
	_, err = sessions.Decode(t.Context(), session)
	assert.ErrorIs(t, err, ErrSessionExpired)
}
