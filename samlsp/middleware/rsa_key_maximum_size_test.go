// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"crypto/rsa"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/jwt"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/testcert"
)

func TestJWTBoundsRSAKeySize(t *testing.T) {
	key := &rsa.PrivateKey{PublicKey: *testcert.RSAPublicKeyOfSize(saml.MaximumRSAKeySize + 1)}

	testCases := []struct {
		name     string
		have     func() error
		expected string
	}{
		{
			name: "ShouldNotSign",
			have: func() error {
				_, err := signJWT(jose.RS256, key, jwt.Claims{})

				return err
			},
			expected: "the RSA key is 16385-bit, longer than the maximum of 16384 bits",
		},
		{
			name: "ShouldNotVerify",
			have: func() error {
				return verifyJWT(time.Now(), "token", jose.RS256, key, "audience", "issuer", &jwt.Claims{}, &jwt.Claims{})
			},
			expected: "the RSA key is 16385-bit, longer than the maximum of 16384 bits",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.EqualError(t, tc.have(), tc.expected)
		})
	}
}
