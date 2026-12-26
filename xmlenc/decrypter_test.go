// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlenc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecryptWithOpaqueDecrypter(t *testing.T) {
	key, cert := newDigestTestKey(t)

	testCases := []struct {
		name            string
		have            RSA
		expectedHash    crypto.Hash
		expectedMgfHash crypto.Hash
	}{
		{"RSAOAEPMgf1p", OAEP(), crypto.SHA256, crypto.SHA1},
		{"RSAOAEP", OAEP_SHA512(), crypto.SHA512, crypto.SHA512},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			el, err := tc.have.Encrypt(cert, []byte("plaintext"), nil)
			require.NoError(t, err)

			decrypter := &opaqueDecrypter{key: key, public: key.Public()}

			plaintext, err := Decrypt(decrypter, el)
			require.NoError(t, err)
			assert.Equal(t, "plaintext", string(plaintext))

			require.Len(t, decrypter.opts, 1)
			opts, ok := decrypter.opts[0].(*rsa.OAEPOptions)
			require.True(t, ok)
			assert.Equal(t, tc.expectedHash, opts.Hash)
			assert.Equal(t, tc.expectedMgfHash, opts.MGFHash)
			assert.Len(t, opts.Label, 0)
		})
	}
}

func TestDecryptRefusesKeyThatIsNotRSA(t *testing.T) {
	key, cert := newDigestTestKey(t)

	el, err := OAEP().Encrypt(cert, []byte("plaintext"), nil)
	require.NoError(t, err)

	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	var nilKey *rsa.PrivateKey

	testCases := []struct {
		name string
		have any
	}{
		{name: "DecrypterWithAnotherPublicKey", have: &opaqueDecrypter{key: key, public: ecdsaKey.Public()}},
		{name: "ECDSAKey", have: ecdsaKey},
		{name: "NilRSAKey", have: nilKey},
		{name: "NoKey", have: nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Decrypt(tc.have, el)
			assert.EqualError(t, err, "expected key to be a *rsa.PrivateKey")

			if decrypter, ok := tc.have.(*opaqueDecrypter); ok {
				assert.Len(t, decrypter.opts, 0)
			}
		})
	}
}

type opaqueDecrypter struct {
	key    *rsa.PrivateKey
	public crypto.PublicKey
	opts   []crypto.DecrypterOpts
}

func (d *opaqueDecrypter) Public() crypto.PublicKey { return d.public }

func (d *opaqueDecrypter) Decrypt(rand io.Reader, msg []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	d.opts = append(d.opts, opts)

	return d.key.Decrypt(rand, msg, opts)
}
