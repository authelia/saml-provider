package xmlenc

import (
	"crypto/elliptic"
	"encoding/base64"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An EncryptedKey carries a key, which is transported with RSA-OAEP or wrapped with a key wrap algorithm under an
// agreed key. One that names a block cipher would have the recipient follow the EncryptedKey in its KeyInfo, which
// may be a captured one that legitimately holds a content key, and then decrypt ciphertext of the sender's choosing
// under that content key: a CBC padding oracle, also when the data the captured key belongs to is in GCM mode. It is
// refused before any private key operation.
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

// The algorithms that carry a key are still followed for an EncryptedKey: key transport, and a key wrap under a key
// that is agreed with ECDH-ES.
func TestDecryptAcceptsKeyAlgorithmsForEncryptedKey(t *testing.T) {
	t.Run("rsa-oaep", func(t *testing.T) {
		key, cert := newDigestTestKey(t)

		el, err := OAEP_SHA256().Encrypt(cert, []byte("<x/>"), nil)
		require.NoError(t, err)

		plaintext, err := Decrypt(key, el)
		require.NoError(t, err)
		assert.Equal(t, "<x/>", string(plaintext))
	})

	// RSA implements Decrypter with value receivers, so a pointer to one can be registered too.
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
