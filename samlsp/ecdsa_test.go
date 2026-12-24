// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultCodecsRoundTripWithECDSA(t *testing.T) {
	for _, tc := range ecdsaTestCurves {
		for name, signer := range ecdsaTestSigners(t, tc.curve) {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				u, err := url.Parse("https://sp.example.com/")
				require.NoError(t, err)

				opts := Options{URL: *u, Key: signer}

				sessions := DefaultSessionCodec(opts)
				assert.Equal(t, tc.algorithm, sessions.SigningMethod)
				session, err := sessions.Decode(encodeTestSession(t, sessions))
				require.NoError(t, err)
				assert.Equal(t, "alice", session.(JWTSessionClaims).Subject)

				requests := DefaultTrackedRequestCodec(opts)
				assert.Equal(t, tc.algorithm, requests.SigningMethod)
				token, err := requests.Encode(TrackedRequest{Index: "idx", SAMLRequestID: "id-1", URI: "/"})
				require.NoError(t, err)
				tracked, err := requests.Decode(token)
				require.NoError(t, err)
				assert.Equal(t, "id-1", tracked.SAMLRequestID)
			})
		}
	}
}

func TestDefaultServiceProviderSigningMethodWithECDSA(t *testing.T) {
	for _, tc := range ecdsaTestCurves {
		for name, signer := range ecdsaTestSigners(t, tc.curve) {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				u, err := url.Parse("https://sp.example.com/")
				require.NoError(t, err)

				sp := DefaultServiceProvider(Options{URL: *u, Key: signer, SignRequest: true})
				assert.Equal(t, tc.method, sp.SignatureMethod)
			})
		}
	}
}

type opaqueSigner struct {
	crypto.Signer
}

func ecdsaTestSigners(t *testing.T, curve elliptic.Curve) map[string]crypto.Signer {
	t.Helper()

	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)

	return map[string]crypto.Signer{"key": key, "opaque signer": opaqueSigner{key}}
}
