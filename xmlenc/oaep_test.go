// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlenc

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"hash"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/golden"
)

func TestGCMKeySizes(t *testing.T) {
	testCases := []struct {
		name              string
		have              BlockCipher
		expectedKeySize   int
		expectedAlgorithm string
	}{
		{"AES128GCM", AES128GCM, 16, "http://www.w3.org/2009/xmlenc11#aes128-gcm"},
		{"AES192GCM", AES192GCM, 24, "http://www.w3.org/2009/xmlenc11#aes192-gcm"},
		{"AES256GCM", AES256GCM, 32, "http://www.w3.org/2009/xmlenc11#aes256-gcm"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expectedKeySize, tc.have.KeySize())
			assert.Equal(t, tc.expectedAlgorithm, tc.have.Algorithm())

			key, cert := newDigestTestKey(t)
			encrypter := OAEP()
			encrypter.BlockCipher = tc.have
			el, err := encrypter.Encrypt(cert, []byte("plaintext"), nil)
			require.NoError(t, err)
			assert.Equal(t, tc.expectedAlgorithm, el.FindElement("./EncryptionMethod").SelectAttrValue("Algorithm", ""))

			plaintext, err := Decrypt(key, el)
			require.NoError(t, err)
			assert.Equal(t, "plaintext", string(plaintext))
		})
	}
}

func TestOAEPMGF1PAlwaysMasksWithSHA1(t *testing.T) {
	key, cert := newDigestTestKey(t)

	testCases := []struct {
		name     string
		have     DigestMethod
		expected crypto.Hash
	}{
		{"SHA1", SHA1, crypto.SHA1},
		{"SHA256", SHA256, crypto.SHA256},
		{"SHA384", SHA384, crypto.SHA384},
		{"XMLEncSHA384", XMLEncSHA384, crypto.SHA384},
		{"SHA512", SHA512, crypto.SHA512},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encrypter := OAEP()
			encrypter.BlockCipher = AES128CBC
			encrypter.DigestMethod = tc.have
			encrypter.MGFHash = crypto.SHA512
			el, err := encrypter.Encrypt(cert, []byte("plaintext"), nil)
			require.NoError(t, err)
			assert.Nil(t, el.FindElement("./KeyInfo/EncryptedKey/EncryptionMethod/MGF"))

			_, err = key.Decrypt(nil, encryptedKeyCiphertext(t, el), &rsa.OAEPOptions{Hash: tc.expected, MGFHash: crypto.SHA1})
			require.NoError(t, err)

			plaintext, err := Decrypt(key, el)
			require.NoError(t, err)
			assert.Equal(t, "plaintext", string(plaintext))
		})
	}
}

func TestOAEP11RoundTrip(t *testing.T) {
	key, cert := newDigestTestKey(t)

	testCases := []struct {
		name     string
		have     DigestMethod
		expected crypto.Hash
	}{
		{"NoDigest", nil, crypto.SHA1},
		{"SHA1", SHA1, crypto.SHA1},
		{"SHA256", SHA256, crypto.SHA256},
		{"SHA384", SHA384, crypto.SHA384},
		{"XMLEncSHA384", XMLEncSHA384, crypto.SHA384},
		{"SHA512", SHA512, crypto.SHA512},
	}

	mgfTestCases := []struct {
		name              string
		have              crypto.Hash
		expected          crypto.Hash
		expectedAlgorithm string
	}{
		{"NoMGF", 0, crypto.SHA1, "http://www.w3.org/2009/xmlenc11#mgf1sha1"},
		{"MGF1SHA1", crypto.SHA1, crypto.SHA1, "http://www.w3.org/2009/xmlenc11#mgf1sha1"},
		{"MGF1SHA224", crypto.SHA224, crypto.SHA224, "http://www.w3.org/2009/xmlenc11#mgf1sha224"},
		{"MGF1SHA256", crypto.SHA256, crypto.SHA256, "http://www.w3.org/2009/xmlenc11#mgf1sha256"},
		{"MGF1SHA384", crypto.SHA384, crypto.SHA384, "http://www.w3.org/2009/xmlenc11#mgf1sha384"},
		{"MGF1SHA512", crypto.SHA512, crypto.SHA512, "http://www.w3.org/2009/xmlenc11#mgf1sha512"},
	}

	for _, tc := range testCases {
		for _, mgf := range mgfTestCases {
			t.Run(tc.name+"/"+mgf.name, func(t *testing.T) {
				encrypter := OAEP_SHA256()
				encrypter.BlockCipher = AES256GCM
				encrypter.DigestMethod = tc.have
				encrypter.MGFHash = mgf.have
				el, err := encrypter.Encrypt(cert, []byte("plaintext"), nil)
				require.NoError(t, err)

				method := el.FindElement("./KeyInfo/EncryptedKey/EncryptionMethod")
				assert.Equal(t, "http://www.w3.org/2009/xmlenc11#rsa-oaep", method.SelectAttrValue("Algorithm", ""))
				mgfEl := method.FindElement("./MGF")
				require.NotNil(t, mgfEl)
				assert.Equal(t, "http://www.w3.org/2009/xmlenc11#", mgfEl.NamespaceURI())
				assert.Equal(t, mgf.expectedAlgorithm, mgfEl.SelectAttrValue("Algorithm", ""))

				_, err = key.Decrypt(nil, encryptedKeyCiphertext(t, el), &rsa.OAEPOptions{Hash: tc.expected, MGFHash: mgf.expected})
				require.NoError(t, err)

				doc := etree.NewDocument()
				doc.SetRoot(el)
				buf, err := doc.WriteToBytes()
				require.NoError(t, err)

				parsed := etree.NewDocument()
				require.NoError(t, parsed.ReadFromBytes(buf))

				plaintext, err := Decrypt(key, parsed.Root())
				require.NoError(t, err)
				assert.Equal(t, "plaintext", string(plaintext))
			})
		}
	}
}

func TestOAEPConstructorsMaskAsTheyDeclare(t *testing.T) {
	assert.Equal(t, crypto.SHA256, OAEP_SHA256().MGFHash)
	assert.Equal(t, crypto.SHA512, OAEP_SHA512().MGFHash)
}

func TestOAEP11DecryptRejectsAnUnknownMaskGenerationFunction(t *testing.T) {
	key, cert := newDigestTestKey(t)
	encrypter := OAEP_SHA256()
	encrypter.BlockCipher = AES128CBC
	el, err := encrypter.Encrypt(cert, []byte("plaintext"), nil)
	require.NoError(t, err)

	el.FindElement("./KeyInfo/EncryptedKey/EncryptionMethod/MGF").SelectAttr("Algorithm").Value = "http://www.w3.org/2009/xmlenc11#mgf1md5"

	_, err = Decrypt(key, el)
	assert.ErrorContains(t, err, "algorithm is not implemented: http://www.w3.org/2009/xmlenc11#mgf1md5")
}

func TestOAEPEncryptRejectsAMaskHashWithNoIdentifier(t *testing.T) {
	_, cert := newDigestTestKey(t)
	encrypter := OAEP_SHA256()
	encrypter.MGFHash = crypto.MD5
	_, err := encrypter.Encrypt(cert, []byte("plaintext"), nil)
	assert.ErrorContains(t, err, "MGF1")
}

func TestOAEPDecryptsXMLSec1Ciphertexts(t *testing.T) {
	block, _ := pem.Decode(golden.Get(t, "xmlsec1-rsa2048.key"))
	require.NotNil(t, block)
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)

	for _, name := range []string{
		"xmlsec1-mgf1p-sha256-aes256gcm.xml",
		"xmlsec1-oaep11-sha256-mgf1sha512-aes192gcm.xml",
		"xmlsec1-oaep11-defaults-aes128cbc.xml",
		"xmlsec1-mgf1p-sha384-aes128gcm.xml",
		"xmlsec1-oaep11-sha384-mgf1sha384-aes256gcm.xml",
	} {
		t.Run(name, func(t *testing.T) {
			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromBytes(golden.Get(t, name)))
			el := doc.FindElement("//EncryptedData")
			require.NotNil(t, el)

			plaintext, err := Decrypt(key, el)
			require.NoError(t, err)
			assert.Equal(t, "<secret>hello</secret>", string(plaintext))
		})
	}
}

func TestOAEPDecryptsWithARegisteredDigestMethod(t *testing.T) {
	digest := sha224DigestMethod{}
	RegisterDigestMethod(digest)
	t.Cleanup(func() { delete(digestMethods, digest.Algorithm()) })

	key, cert := newDigestTestKey(t)
	encrypter := OAEP_SHA256()
	encrypter.BlockCipher = AES128CBC
	encrypter.DigestMethod = digest
	el, err := encrypter.Encrypt(cert, []byte("plaintext"), nil)
	require.NoError(t, err)

	opts := &rsa.OAEPOptions{Hash: crypto.SHA224, MGFHash: crypto.SHA256}
	_, err = key.Decrypt(nil, encryptedKeyCiphertext(t, el), opts)
	assert.NoError(t, err, "the key must be encrypted with SHA-224")

	plaintext, err := Decrypt(key, el)
	require.NoError(t, err)
	assert.Equal(t, "plaintext", string(plaintext))
}

func TestOAEPDecryptsWithARegisteredDigestMethodWithoutCryptoHash(t *testing.T) {
	digest := plainSHA224DigestMethod{}
	RegisterDigestMethod(digest)
	t.Cleanup(func() { delete(digestMethods, digest.Algorithm()) })

	key, cert := newDigestTestKey(t)
	encrypter := OAEP_SHA256()
	encrypter.BlockCipher = AES128CBC
	encrypter.DigestMethod = digest
	el, err := encrypter.Encrypt(cert, []byte("plaintext"), nil)
	require.NoError(t, err)

	opts := &rsa.OAEPOptions{Hash: crypto.SHA224, MGFHash: crypto.SHA256}
	_, err = key.Decrypt(nil, encryptedKeyCiphertext(t, el), opts)
	assert.NoError(t, err, "the key must be encrypted with SHA-224")

	plaintext, err := Decrypt(key, el)
	require.NoError(t, err)
	assert.Equal(t, "plaintext", string(plaintext))
}

func TestOAEPEncryptsWithAStandardIdentifierOfADigestMethodWithoutCryptoHash(t *testing.T) {
	key, cert := newDigestTestKey(t)

	for _, algorithm := range []string{"http://www.w3.org/2001/04/xmldsig-more#sha384", "http://www.w3.org/2001/04/xmlenc#sha384"} {
		t.Run(algorithm, func(t *testing.T) {
			encrypter := OAEP()
			encrypter.BlockCipher = AES128GCM
			encrypter.DigestMethod = plainSHA384DigestMethod(algorithm)
			el, err := encrypter.Encrypt(cert, []byte("plaintext"), nil)
			require.NoError(t, err)

			_, err = key.Decrypt(nil, encryptedKeyCiphertext(t, el), &rsa.OAEPOptions{Hash: crypto.SHA384, MGFHash: crypto.SHA1})
			assert.NoError(t, err)
		})
	}
}

func TestOAEPRefusesADigestMethodWithAnUnknownHash(t *testing.T) {
	_, cert := newDigestTestKey(t)
	encrypter := OAEP_SHA256()
	encrypter.BlockCipher = AES128CBC
	encrypter.DigestMethod = unknownDigestMethod{}
	_, err := encrypter.Encrypt(cert, []byte("plaintext"), nil)
	assert.ErrorContains(t, err, "urn:example:digest")
}

func encryptedKeyCiphertext(t *testing.T, el *etree.Element) []byte {
	t.Helper()

	value := el.FindElement("./KeyInfo/EncryptedKey/CipherData/CipherValue")
	require.NotNil(t, value)
	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value.Text()))
	require.NoError(t, err)

	return ciphertext
}

type sha224DigestMethod struct{}

func (sha224DigestMethod) Algorithm() string { return "http://www.w3.org/2001/04/xmldsig-more#sha224" }

func (sha224DigestMethod) Hash() hash.Hash { return sha256.New224() }

func (sha224DigestMethod) CryptoHash() crypto.Hash { return crypto.SHA224 }

type plainSHA224DigestMethod struct{}

func (plainSHA224DigestMethod) Algorithm() string {
	return "http://www.w3.org/2001/04/xmldsig-more#sha224"
}

func (plainSHA224DigestMethod) Hash() hash.Hash { return sha256.New224() }

type plainSHA384DigestMethod string

func (m plainSHA384DigestMethod) Algorithm() string { return string(m) }

func (plainSHA384DigestMethod) Hash() hash.Hash { return sha512.New384() }

type unknownDigestMethod struct{}

func (unknownDigestMethod) Algorithm() string { return "urn:example:digest" }

func (unknownDigestMethod) Hash() hash.Hash { return sha256.New224() }
