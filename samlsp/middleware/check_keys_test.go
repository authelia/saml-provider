// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/testcert"
)

func TestNewRefusesAMissingKey(t *testing.T) {
	pair := newEncryptionPair(t)
	key := pair.Key.(crypto.Signer)
	sessionKey := testcert.ECDSA(t, elliptic.P256())

	testCases := []struct {
		name     string
		have     Options
		expected string
	}{
		{name: "Key", have: Options{Key: key, Certificate: pair.Certificate}},
		{name: "BothKeys", have: Options{Key: key, Certificate: pair.Certificate, SessionKey: sessionKey}},
		{name: "OnlyASessionKey", have: Options{SessionKey: sessionKey}},
		{name: "None", expected: "Options.Key is not set"},
		{name: "NilRSAKey", have: Options{Key: (*rsa.PrivateKey)(nil)}, expected: "Options.Key is not set"},
		{name: "NilECDSAKey", have: Options{Key: (*ecdsa.PrivateKey)(nil)}, expected: "Options.Key is not set"},
		{name: "NilEd25519Key", have: Options{Key: ed25519.PrivateKey(nil)}, expected: "Options.Key is not set"},
		{name: "NilSessionKey", have: Options{Key: key, Certificate: pair.Certificate, SessionKey: (*rsa.PrivateKey)(nil)}, expected: "Options.SessionKey is a nil *rsa.PrivateKey"},
		{name: "OnlyACertificate", have: Options{Certificate: pair.Certificate}, expected: "Options.Key is not set"},
		{name: "OnlyACertificateAndASessionKey", have: Options{Certificate: pair.Certificate, SessionKey: sessionKey}, expected: "Options.Certificate is set without its Key"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tc.have.URL = mustParseURL("https://sp.example.com/")

			m, err := New(tc.have)
			if tc.expected != "" {
				require.ErrorContains(t, err, tc.expected)
				assert.Nil(t, m)

				return
			}

			require.NoError(t, err)
			assert.NotNil(t, m)
		})
	}
}

func TestNewRefusesAKeyThatCannotSign(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	rsaKey, ecKey, smallCurveKey := testcert.RSA(t), testcert.ECDSA(t, elliptic.P384()), testcert.ECDSA(t, elliptic.P224())

	testCases := []struct {
		name     string
		have     Options
		expected string
	}{
		{name: "RSA", have: Options{Key: rsaKey}},
		{name: "ECDSA", have: Options{Key: ecKey}},
		{name: "Ed25519", have: Options{Key: edKey}, expected: "which is neither an RSA nor an ECDSA key"},
		{name: "Ed25519WithASessionKey", have: Options{Key: edKey, SessionKey: ecKey}, expected: "which is neither an RSA nor an ECDSA key"},
		{name: "Ed25519WithoutSignedRequests", have: Options{Key: edKey, SendUnsignedAuthnRequests: true}, expected: "which is neither an RSA nor an ECDSA key"},
		{name: "Ed25519SessionKey", have: Options{Key: rsaKey, SessionKey: edKey}},
		{name: "MLDSA", have: Options{Key: mldsaKey, SignatureMethod: dsig.MLDSA65SignatureMethod}, expected: "set another Options.SessionKey"},
		{name: "MLDSAWithoutASignatureMethod", have: Options{Key: mldsaKey, SessionKey: ecKey}, expected: "SignatureMethod must be set"},
		{name: "MLDSAWithASessionKey", have: Options{Key: mldsaKey, SessionKey: ecKey, SignatureMethod: dsig.MLDSA65SignatureMethod}},
		{name: "SessionKeyOnASmallCurve", have: Options{Key: rsaKey, SessionKey: smallCurveKey}, expected: "is not on P-256, P-384 or P-521"},
		{name: "SignatureMethodOfAnotherKey", have: Options{Key: rsaKey, SignatureMethod: dsig.ECDSASHA256SignatureMethod}, expected: "requires an ECDSA key"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tc.have.URL, tc.have.Certificate = mustParseURL("https://sp.example.com/"), testcert.New(t, tc.have.Key)

			_, err := New(tc.have)
			if tc.expected != "" {
				require.ErrorContains(t, err, tc.expected)
				return
			}

			require.NoError(t, err)
		})
	}

	_, err = New(Options{URL: mustParseURL("https://sp.example.com/"), Key: rsaKey, Certificate: testcert.New(t, testcert.RSA(t))})
	require.ErrorContains(t, err, "is not the private key of")

	_, err = New(Options{URL: mustParseURL("https://sp.example.com/"), Key: rsaKey})
	assert.ErrorContains(t, err, "Certificate is not set")
}

func TestCodecsWithoutAKeyReturnAnError(t *testing.T) {
	testCases := []struct {
		name string
		have crypto.Signer
	}{
		{name: "Nil"},
		{name: "NilRSAKey", have: (*rsa.PrivateKey)(nil)},
		{name: "NilECDSAKey", have: (*ecdsa.PrivateKey)(nil)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{URL: mustParseURL("https://sp.example.com/"), Key: tc.have}
			tracked, sessions := DefaultTrackedRequestCodec(opts), DefaultSessionCodec(opts, nil)

			_, err := tracked.Encode(TrackedRequest{})
			require.ErrorIs(t, err, errNoCookieKey)

			_, err = tracked.Decode("a.b.c")
			require.ErrorIs(t, err, errNoCookieKey)

			_, err = sessions.Encode(JWTSessionClaims{})
			require.ErrorIs(t, err, errNoCookieKey)

			_, err = sessions.Decode(t.Context(), "a.b.c")
			assert.ErrorIs(t, err, errNoCookieKey)
		})
	}
}
