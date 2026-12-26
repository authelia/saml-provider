// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dsig

import (
	"crypto"
	"crypto/rsa"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/rsakey"
	"authelia.com/provider/saml/internal/testcert"
)

func TestVerifyBoundsRSAKeySize(t *testing.T) {
	method, ok := LookupSignatureMethod(RSASHA256SignatureMethod)
	require.True(t, ok)

	testCases := []struct {
		name     string
		have     int
		expected string
	}{
		{name: "ShouldTryTheMaximum", have: rsakey.MaximumSize, expected: "crypto/rsa: verification error"},
		{name: "ShouldRefuseOneBitMore", have: rsakey.MaximumSize + 1, expected: "cannot verify signature: the RSA key is 16385-bit, longer than the maximum of 16384 bits"},
		{name: "ShouldRefuseAHugeKey", have: 1 << 20, expected: "cannot verify signature: the RSA key is 1048576-bit, longer than the maximum of 16384 bits"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			signature := make([]byte, (tc.have+7)/8)

			assert.EqualError(t, Verify(testcert.RSAPublicKeyOfSize(tc.have), method, []byte("content"), signature, false), tc.expected)
		})
	}
}

func TestSignBoundsRSAKeySize(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(t *testing.T) *SigningContext
		expected string
	}{
		{
			name: "ShouldRefuseASigner",
			have: func(t *testing.T) *SigningContext {
				ctx, err := NewSigningContext(fixedSigner{crypto.PublicKey(testcert.RSAPublicKeyOfSize(rsakey.MaximumSize + 1)), []byte("signature")}, nil)
				require.NoError(t, err)

				return ctx
			},
			expected: "the RSA key is 16385-bit, longer than the maximum of 16384 bits",
		},
		{
			name: "ShouldRefuseAKeyStore",
			have: func(_ *testing.T) *SigningContext {
				return NewDefaultSigningContext(&MemoryX509KeyStore{privateKey: &rsa.PrivateKey{PublicKey: *testcert.RSAPublicKeyOfSize(rsakey.MaximumSize + 1)}})
			},
			expected: "the RSA key is 16385-bit, longer than the maximum of 16384 bits",
		},
		{
			name: "ShouldAllowTheMaximum",
			have: func(t *testing.T) *SigningContext {
				ctx, err := NewSigningContext(fixedSigner{crypto.PublicKey(testcert.RSAPublicKeyOfSize(rsakey.MaximumSize)), []byte("signature")}, nil)
				require.NoError(t, err)

				return ctx
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.have(t).SignString("content")

			if tc.expected == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.expected)
			}
		})
	}
}
