// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/saml"
)

func TestJWTSessionCodecRoundTrip(t *testing.T) {
	codec := newTestSessionCodec(t)

	session, err := codec.Decode(t.Context(), encodeTestSession(t, codec))
	require.NoError(t, err)
	assert.Equal(t, "alice", session.(JWTSessionClaims).Subject)
}

func TestJWTSessionCodecAttributes(t *testing.T) {
	nameID := &saml.NameID{Format: string(saml.PersistentNameIDFormat), NameQualifier: idp1, Value: "abc"}

	testCases := []struct {
		name     string
		have     []saml.AttributeValue
		expected []string
	}{
		{name: "Text", have: []saml.AttributeValue{{Value: "one"}, {Value: " two "}}, expected: []string{"one", " two "}},
		{name: "NameID", have: []saml.AttributeValue{{NameID: nameID}}, expected: []string{"abc"}},
		{name: "IndentedNameID", have: []saml.AttributeValue{{Value: "\n  ", NameID: nameID}}, expected: []string{"abc"}},
		{name: "TextAndNameID", have: []saml.AttributeValue{{Value: "one", NameID: nameID}, {NameID: nameID}}, expected: []string{"one", "abc"}},
		{name: "Empty", have: []saml.AttributeValue{{}}, expected: []string{""}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			session, err := newTestSessionCodec(t).New(t.Context(), &saml.Assertion{AttributeStatements: []saml.AttributeStatement{{
				Attributes: []saml.Attribute{{Name: saml.EduPersonTargetedIDAttributeName, FriendlyName: "eduPersonTargetedID", Values: tc.have}},
			}}})
			require.NoError(t, err)
			assert.Equal(t, tc.expected, session.(JWTSessionClaims).Attributes["eduPersonTargetedID"])
		})
	}
}

func TestJWTSessionCodecDecodeRejects(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(t *testing.T, codec JWTSessionCodec) string
		expected string
	}{
		{
			name: "RS512",
			have: func(t *testing.T, codec JWTSessionCodec) string {
				codec.SigningMethod = jose.RS512
				return encodeTestSession(t, codec)
			},
			expected: `unexpected signature algorithm "RS512"; expected ["RS256"]`,
		},
		{
			name: "PS256",
			have: func(t *testing.T, codec JWTSessionCodec) string {
				codec.SigningMethod = jose.PS256
				return encodeTestSession(t, codec)
			},
			expected: `unexpected signature algorithm "PS256"; expected ["RS256"]`,
		},
		{
			name: "WrongAudience",
			have: func(t *testing.T, codec JWTSessionCodec) string {
				codec.Audience = "https://other.example.com/"
				return encodeTestSession(t, codec)
			},
			expected: "go-jose/go-jose/jwt: validation failed, invalid audience claim (aud)",
		},
		{
			name: "WrongIssuer",
			have: func(t *testing.T, codec JWTSessionCodec) string {
				codec.Issuer = "https://other.example.com/"
				return encodeTestSession(t, codec)
			},
			expected: "go-jose/go-jose/jwt: validation failed, invalid issuer claim (iss)",
		},
		{
			name: "TrackedRequest",
			have: func(t *testing.T, codec JWTSessionCodec) string {
				token, err := JWTTrackedRequestCodec{SigningMethod: codec.SigningMethod, Audience: codec.Audience, Issuer: codec.Issuer, MaxAge: codec.MaxAge, Key: codec.Key, Clock: codec.Clock}.Encode(TrackedRequest{Index: "alice", SAMLRequestID: "id-1", URI: "/"})
				require.NoError(t, err)

				return token
			},
			expected: "expected saml-session",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			codec := newTestSessionCodec(t)

			_, err := codec.Decode(t.Context(), tc.have(t, codec))
			assert.EqualError(t, err, tc.expected)
		})
	}
}

func newTestSessionCodec(t *testing.T) JWTSessionCodec {
	test := NewMiddlewareTest(t)

	return DefaultSessionCodec(Options{
		URL: mustParseURL("https://15661444.ngrok.io/"),
		Key: test.JWTKey,
	}, nil)
}

func encodeTestSession(t *testing.T, codec JWTSessionCodec) string {
	session, err := codec.New(t.Context(), &saml.Assertion{
		Issuer:  saml.Issuer{Value: "https://idp.testshib.org/idp/shibboleth"},
		Subject: &saml.Subject{NameID: &saml.NameID{Value: "alice"}},
	})
	require.NoError(t, err)
	token, err := codec.Encode(session)
	require.NoError(t, err)

	return token
}
