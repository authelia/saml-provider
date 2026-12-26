// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlenc

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/testcert"
)

func TestGCMRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{7}, AES128GCM.KeySize())
	plaintext := []byte("<saml:Assertion>secret</saml:Assertion>")

	testCases := []struct {
		name string
		have []byte
	}{
		{name: "GeneratedNonce", have: nil},
		{name: "SuppliedNonce", have: bytes.Repeat([]byte{9}, 12)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			el, err := AES128GCM.Encrypt(key, plaintext, tc.have)
			require.NoError(t, err)

			decrypted, err := AES128GCM.Decrypt(key, el)
			require.NoError(t, err)
			assert.Equal(t, plaintext, decrypted)
		})
	}
}

func TestGCMEncryptUsesThePlaintextAndAFreshNonce(t *testing.T) {
	key := bytes.Repeat([]byte{7}, AES128GCM.KeySize())

	first, err := AES128GCM.Encrypt(key, []byte("first message!!!"), nil)
	require.NoError(t, err)
	again, err := AES128GCM.Encrypt(key, []byte("first message!!!"), nil)
	require.NoError(t, err)
	assert.True(t, gcmCipherValue(t, first) != gcmCipherValue(t, again), "a nonce must not repeat")

	nonce := bytes.Repeat([]byte{9}, 12)
	a, err := AES128GCM.Encrypt(key, []byte("first message!!!"), nonce)
	require.NoError(t, err)
	b, err := AES128GCM.Encrypt(key, []byte("other message!!!"), nonce)
	require.NoError(t, err)
	assert.True(t, gcmCipherValue(t, a) != gcmCipherValue(t, b), "the ciphertext must depend on the plaintext")
}

func TestGCMEncryptRejectsAWrongNonceLength(t *testing.T) {
	key := bytes.Repeat([]byte{7}, AES128GCM.KeySize())
	_, err := AES128GCM.Encrypt(key, []byte("message"), []byte{1, 2, 3})
	assert.ErrorContains(t, err, "nonce")
}

func TestGCMEncryptDoesNotModifyTheNonce(t *testing.T) {
	key := bytes.Repeat([]byte{7}, AES128GCM.KeySize())
	nonce := bytes.Repeat([]byte{9}, 12)
	withSpareCapacity := append(make([]byte, 0, 64), nonce...)
	_, err := AES128GCM.Encrypt(key, []byte("message"), withSpareCapacity)
	require.NoError(t, err)
	assert.Equal(t, nonce, withSpareCapacity)
}

func TestGCMRoundTripThroughOAEP(t *testing.T) {
	key := testcert.RSA(t)

	encrypter := OAEP()
	encrypter.BlockCipher = AES128GCM
	encrypter.DigestMethod = &SHA1

	plaintext := []byte("<saml:Assertion>secret</saml:Assertion>")
	certificate := testcert.New(t, key)

	el, err := encrypter.Encrypt(certificate, plaintext, nil)
	require.NoError(t, err)

	decrypted, err := Decrypt(key, el)
	require.NoError(t, err)
	assert.Equal(t, plaintext, decrypted)
}

func TestGCMDecryptRejectsShortCiphertext(t *testing.T) {
	key := make([]byte, AES128GCM.KeySize())
	for _, size := range []int{0, 1, 11, 12, 27} {
		el, err := AES128GCM.Encrypt(key, []byte("plaintext"), nil)
		require.NoError(t, err)

		el.FindElement("./CipherData/CipherValue").SetText(base64.StdEncoding.EncodeToString(make([]byte, size)))

		_, err = AES128GCM.Decrypt(key, el)
		assert.Error(t, err, "a ciphertext of %d bytes", size)
	}
}

func gcmCipherValue(t *testing.T, el *etree.Element) string {
	t.Helper()

	value := el.FindElement("./CipherData/CipherValue")
	require.NotNil(t, value)

	return value.Text()
}
