// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestJWTTrackedRequestCodecRoundTrip(t *testing.T) {
	codec := newTestTrackedRequestCodec(t)
	want := TrackedRequest{Index: "idx", SAMLRequestID: "id-1", URI: "/frob"}

	token, err := codec.Encode(want)
	require.NoError(t, err)

	got, err := codec.Decode(token)
	require.NoError(t, err)
	assert.Equal(t, want, *got)
}

func TestJWTTrackedRequestCodecDecodeRejects(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(t *testing.T, codec JWTTrackedRequestCodec) string
		expected string
	}{
		{
			name: "RS512",
			have: func(t *testing.T, codec JWTTrackedRequestCodec) string {
				codec.SigningMethod = jose.RS512
				token, err := codec.Encode(TrackedRequest{Index: "idx", SAMLRequestID: "id-1", URI: "/"})
				require.NoError(t, err)

				return token
			},
			expected: `unexpected signature algorithm "RS512"; expected ["RS256"]`,
		},
		{
			name: "Session",
			have: func(t *testing.T, codec JWTTrackedRequestCodec) string {
				return encodeTestSession(t, JWTSessionCodec{SigningMethod: codec.SigningMethod, Audience: codec.Audience, Issuer: codec.Issuer, MaxAge: codec.MaxAge, Key: codec.Key, Clock: codec.Clock})
			},
			expected: "expected saml-authn-request",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			codec := newTestTrackedRequestCodec(t)

			_, err := codec.Decode(tc.have(t, codec))
			assert.EqualError(t, err, tc.expected)
		})
	}
}

func newTestTrackedRequestCodec(t *testing.T) JWTTrackedRequestCodec {
	test := NewMiddlewareTest(t)

	return DefaultTrackedRequestCodec(Options{
		URL: mustParseURL("https://15661444.ngrok.io/"),
		Key: test.JWTKey,
	})
}
