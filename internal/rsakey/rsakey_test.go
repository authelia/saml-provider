// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package rsakey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheck(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	testCases := []struct {
		name     string
		have     crypto.PublicKey
		expected string
	}{
		{name: "ShouldAllowTheMaximum", have: publicKeyOfSize(MaximumSize)},
		{name: "ShouldAllowASmallKey", have: publicKeyOfSize(2048)},
		{name: "ShouldRefuseOneBitMore", have: publicKeyOfSize(MaximumSize + 1), expected: "the RSA key is 16385-bit, longer than the maximum of 16384 bits"},
		{name: "ShouldRefuseAHugeKey", have: publicKeyOfSize(1 << 20), expected: "the RSA key is 1048576-bit, longer than the maximum of 16384 bits"},
		{name: "ShouldNotCheckAnotherType", have: &ec.PublicKey},
		{name: "ShouldNotCheckNil", have: nil},
		{name: "ShouldNotCheckATypedNil", have: (*rsa.PublicKey)(nil)},
		{name: "ShouldNotCheckAKeyWithoutAModulus", have: &rsa.PublicKey{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := Check(tc.have)

			if tc.expected == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.expected)
			}
		})
	}
}

func TestCheckPrivate(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	testCases := []struct {
		name     string
		have     crypto.PrivateKey
		expected string
	}{
		{name: "ShouldAllowTheMaximum", have: &rsa.PrivateKey{PublicKey: *publicKeyOfSize(MaximumSize)}},
		{name: "ShouldRefuseOneBitMore", have: &rsa.PrivateKey{PublicKey: *publicKeyOfSize(MaximumSize + 1)}, expected: "the RSA key is 16385-bit, longer than the maximum of 16384 bits"},
		{name: "ShouldRefuseAnOpaqueKey", have: opaqueKey{public: publicKeyOfSize(MaximumSize + 1)}, expected: "the RSA key is 16385-bit, longer than the maximum of 16384 bits"},
		{name: "ShouldAllowAnOpaqueKey", have: opaqueKey{public: publicKeyOfSize(MaximumSize)}},
		{name: "ShouldNotCheckAnotherType", have: ec},
		{name: "ShouldNotCheckNil", have: nil},
		{name: "ShouldNotCheckATypedNil", have: (*rsa.PrivateKey)(nil)},
		{name: "ShouldNotCheckAKeyWithoutAPublicKey", have: []byte("secret")},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckPrivate(tc.have)

			if tc.expected == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.expected)
			}
		})
	}
}

type opaqueKey struct {
	public crypto.PublicKey
}

func (k opaqueKey) Public() crypto.PublicKey {
	return k.public
}

func (k opaqueKey) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, nil
}

func publicKeyOfSize(bits int) *rsa.PublicKey {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))

	return &rsa.PublicKey{N: n.SetBit(n, 0, 1), E: 65537}
}

var (
	_ crypto.Signer = opaqueKey{}
)
