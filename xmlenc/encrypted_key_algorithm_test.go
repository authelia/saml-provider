// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlenc

import (
	"crypto/elliptic"
	"encoding/base64"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecryptRefusesBlockCipherForEncryptedKey(t *testing.T) {
	key, cert := newDigestTestKey(t)

	encrypter := OAEP()
	encrypter.BlockCipher = AES128GCM

	legit, err := encrypter.Encrypt(cert, []byte("<x/>"), nil)
	require.NoError(t, err)

	plaintext, err := Decrypt(key, legit)
	require.NoError(t, err)
	assert.Equal(t, "<x/>", string(plaintext))

	captured := legit.FindElement("./KeyInfo/EncryptedKey")
	require.NotNil(t, captured)

	for _, cipher := range []BlockCipher{AES128CBC, AES192CBC, AES256CBC, TripleDES, AES128GCM, AES256GCM} {
		t.Run(cipher.Algorithm(), func(t *testing.T) {
			forged := etree.NewElement("xenc:EncryptedKey")
			forged.CreateAttr("xmlns:xenc", "http://www.w3.org/2001/04/xmlenc#")
			forged.CreateElement("xenc:EncryptionMethod").CreateAttr("Algorithm", cipher.Algorithm())
			forged.CreateElement("ds:KeyInfo").AddChild(captured.Copy())
			forged.CreateElement("xenc:CipherData").CreateElement("xenc:CipherValue").SetText(base64.StdEncoding.EncodeToString(make([]byte, 48)))

			t.Run("given to Decrypt", func(t *testing.T) {
				decrypter := &opaqueDecrypter{key: key, public: key.Public()}

				_, err := Decrypt(decrypter, forged.Copy())

				var notAllowed ErrKeyAlgorithmNotAllowed
				require.ErrorAs(t, err, &notAllowed)
				assert.Equal(t, cipher.Algorithm(), string(notAllowed))
				assert.Empty(t, decrypter.opts, "the captured key was decrypted")
			})

			t.Run("in the KeyInfo of an EncryptedData", func(t *testing.T) {
				data := legit.Copy()
				keyInfo := data.FindElement("./KeyInfo")
				keyInfo.RemoveChild(keyInfo.FindElement("./EncryptedKey"))
				keyInfo.AddChild(forged.Copy())

				decrypter := &opaqueDecrypter{key: key, public: key.Public()}

				_, err := Decrypt(decrypter, data)

				var notAllowed ErrKeyAlgorithmNotAllowed
				require.ErrorAs(t, err, &notAllowed)
				assert.Empty(t, decrypter.opts, "the captured key was decrypted")
			})
		})
	}
}

func TestDecryptAcceptsKeyAlgorithmsForEncryptedKey(t *testing.T) {
	t.Run("rsa-oaep", func(t *testing.T) {
		key, cert := newDigestTestKey(t)

		el, err := OAEP_SHA256().Encrypt(cert, []byte("<x/>"), nil)
		require.NoError(t, err)

		plaintext, err := Decrypt(key, el)
		require.NoError(t, err)
		assert.Equal(t, "<x/>", string(plaintext))
	})

	t.Run("rsa-oaep registered as a pointer", func(t *testing.T) {
		key, cert := newDigestTestKey(t)

		oaep := OAEP()
		previous := decrypters[oaep.Algorithm()]

		t.Cleanup(func() { RegisterDecrypter(previous) })
		RegisterDecrypter(&oaep)

		el, err := OAEP().Encrypt(cert, []byte("<x/>"), nil)
		require.NoError(t, err)

		plaintext, err := Decrypt(key, el)
		require.NoError(t, err)
		assert.Equal(t, "<x/>", string(plaintext))
	})

	t.Run("ecdh-es with aes key wrap", func(t *testing.T) {
		key, cert := ecTestCertificate(t, elliptic.P256())

		encrypter := ECDH_ES()
		encrypter.BlockCipher = AES128GCM

		el, err := encrypter.Encrypt(cert, []byte("<x/>"), nil)
		require.NoError(t, err)

		plaintext, err := Decrypt(key, el)
		require.NoError(t, err)
		assert.Equal(t, "<x/>", string(plaintext))
	})
}
