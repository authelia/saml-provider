package xmlenc

import (
	"crypto"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/base64"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMLKEMEncrypt(t *testing.T) {
	key768, err := mlkem.GenerateKey768()
	require.NoError(t, err)

	key1024, err := mlkem.GenerateKey1024()
	require.NoError(t, err)

	for _, tc := range []struct {
		key       crypto.Decapsulator
		algorithm string
	}{
		{key768, "http://www.w3.org/2026/08/xmldsig-more#ml-kem-768"},
		{key1024, "http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024"},
	} {
		t.Run(tc.algorithm, func(t *testing.T) {
			el, err := MLKEM{}.Encrypt(tc.key.Encapsulator(), []byte("hello"), nil)
			require.NoError(t, err)

			doc := etree.NewDocument()
			doc.SetRoot(el)

			buf, err := doc.WriteToString()
			require.NoError(t, err)
			require.NoError(t, doc.ReadFromString(buf))

			dataEl := doc.Root()
			keyEl := dataEl.FindElement("./KeyInfo/EncryptedKey")
			require.NotNil(t, keyEl)

			assert.Equal(t, "http://www.w3.org/2009/xmlenc11#aes256-gcm", dataEl.FindElement("./EncryptionMethod").SelectAttrValue("Algorithm", ""))
			assert.Equal(t, tc.algorithm, keyEl.FindElement("./EncryptionMethod").SelectAttrValue("Algorithm", ""))

			derivationEl := keyEl.FindElement("./EncryptionMethod/KeyDerivationMethod")
			require.NotNil(t, derivationEl)
			assert.Equal(t, "http://www.w3.org/2009/xmlenc11#", derivationEl.NamespaceURI())
			assert.Equal(t, "http://www.w3.org/2021/04/xmldsig-more#hkdf", derivationEl.SelectAttrValue("Algorithm", ""))
			assert.Equal(t, "http://www.w3.org/2021/04/xmldsig-more#", derivationEl.FindElement("./HKDFParams").NamespaceURI())
			assert.Equal(t, "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384", derivationEl.FindElement("./HKDFParams/PRF").SelectAttrValue("Algorithm", ""))
			assert.Equal(t, "32", derivationEl.FindElement("./HKDFParams/KeyLength").Text())

			info, err := base64.StdEncoding.DecodeString(derivationEl.FindElement("./HKDFParams/Info").Text())
			require.NoError(t, err)
			assert.Equal(t, "github.com/crewjam/saml/xmlenc experimental ML-KEM 1\x00"+tc.algorithm+"\x00http://www.w3.org/2009/xmlenc11#aes256-gcm", string(info))

			ciphertext, err := base64.StdEncoding.DecodeString(keyEl.FindElement("./CipherData/CipherValue").Text())
			require.NoError(t, err)

			shared, err := tc.key.Decapsulate(ciphertext)
			require.NoError(t, err)

			contentKey, err := hkdf.Key(sha512.New384, shared, nil, string(info), 32)
			require.NoError(t, err)

			keyEl.Parent().Parent().RemoveChild(keyEl.Parent())

			plaintext, err := AES256GCM.Decrypt(contentKey, dataEl)
			require.NoError(t, err)
			assert.Equal(t, "hello", string(plaintext))

			// Each message has its own shared secret, and so its own key.
			other, err := MLKEM{}.Encrypt(tc.key.Encapsulator(), []byte("hello"), nil)
			require.NoError(t, err)
			assert.NotEqual(t, base64.StdEncoding.EncodeToString(ciphertext), other.FindElement("./KeyInfo/EncryptedKey/CipherData/CipherValue").Text())
		})
	}
}

func TestMLKEMRefusesOtherKeys(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	for _, key := range []any{nil, &rsaKey.PublicKey, (*mlkem.EncapsulationKey768)(nil), (*mlkem.EncapsulationKey1024)(nil)} {
		el, err := MLKEM{}.Encrypt(key, []byte("hello"), nil)
		assert.Error(t, err)
		assert.Nil(t, el)
	}
}
