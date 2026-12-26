// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlenc

import (
	"crypto/rsa"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/testcert"
)

func TestDigestMethodsUseStandardAlgorithmIdentifiers(t *testing.T) {
	assert.Equal(t, "http://www.w3.org/2000/09/xmldsig#sha1", SHA1.Algorithm())
	assert.Equal(t, "http://www.w3.org/2001/04/xmlenc#sha256", SHA256.Algorithm())
	assert.Equal(t, "http://www.w3.org/2001/04/xmldsig-more#sha384", SHA384.Algorithm())
	assert.Equal(t, "http://www.w3.org/2001/04/xmlenc#sha384", XMLEncSHA384.Algorithm())
	assert.Equal(t, "http://www.w3.org/2001/04/xmlenc#sha512", SHA512.Algorithm())
	assert.Equal(t, "http://www.w3.org/2001/04/xmlenc#ripemd160", RIPEMD160.Algorithm())
}

func TestDefaultEncryptersDoNotUseLegacyDigestIdentifiers(t *testing.T) {
	assert.Equal(t, SHA256.Algorithm(), OAEP().DigestMethod.Algorithm())
	assert.Equal(t, SHA256.Algorithm(), OAEP_SHA256().DigestMethod.Algorithm())
	assert.Equal(t, SHA512.Algorithm(), OAEP_SHA512().DigestMethod.Algorithm())
}

func TestEncryptWritesLegacyDigestIdentifiersOnRequest(t *testing.T) {
	key, cert := newDigestTestKey(t)

	testCases := []struct {
		name     string
		have     DigestMethod
		expected string
	}{
		{"SHA256", LegacySHA256, "http://www.w3.org/2000/09/xmldsig#sha256"},
		{"SHA512", LegacySHA512, "http://www.w3.org/2000/09/xmldsig#sha512"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encrypter := OAEP()
			encrypter.BlockCipher = AES128GCM
			encrypter.DigestMethod = tc.have
			el, err := encrypter.Encrypt(cert, []byte("plaintext"), nil)
			require.NoError(t, err)

			digestEl := el.FindElement("./KeyInfo/EncryptedKey/EncryptionMethod/DigestMethod")
			require.NotNil(t, digestEl)
			assert.Equal(t, tc.expected, digestEl.SelectAttrValue("Algorithm", ""))

			plaintext, err := Decrypt(key, el)
			require.NoError(t, err)
			assert.Equal(t, "plaintext", string(plaintext))
		})
	}
}

func TestDecryptDigestIdentifiers(t *testing.T) {
	key, cert := newDigestTestKey(t)

	testCases := []struct {
		name           string
		haveDigest     DigestMethod
		haveIdentifier string
		expected       string
	}{
		{"StandardSHA256", SHA256, "http://www.w3.org/2001/04/xmlenc#sha256", ""},
		{"XMLSignatureSHA384", SHA384, "http://www.w3.org/2001/04/xmldsig-more#sha384", ""},
		{"XMLEncryptionSHA384", SHA384, "http://www.w3.org/2001/04/xmlenc#sha384", ""},
		{"StandardSHA512", SHA512, "http://www.w3.org/2001/04/xmlenc#sha512", ""},
		{"StandardRipemd160", RIPEMD160, "http://www.w3.org/2001/04/xmlenc#ripemd160", ""},
		{"LegacySHA256", SHA256, "http://www.w3.org/2000/09/xmldsig#sha256", ""},
		{"LegacySHA512", SHA512, "http://www.w3.org/2000/09/xmldsig#sha512", ""},
		{"NonstandardRipemd160", RIPEMD160, "http://www.w3.org/2000/09/xmldsig#ripemd160", "algorithm is not implemented"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encrypter := OAEP()
			encrypter.BlockCipher = AES128GCM
			encrypter.DigestMethod = tc.haveDigest
			el, err := encrypter.Encrypt(cert, []byte("plaintext"), nil)
			require.NoError(t, err)

			digestEl := el.FindElement("./KeyInfo/EncryptedKey/EncryptionMethod/DigestMethod")
			require.NotNil(t, digestEl)
			digestEl.SelectAttr("Algorithm").Value = tc.haveIdentifier

			plaintext, err := Decrypt(key, el)
			if tc.expected != "" {
				assert.ErrorContains(t, err, tc.expected)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, "plaintext", string(plaintext))
		})
	}
}

func newDigestTestKey(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()

	key := testcert.RSA(t)

	return key, testcert.New(t, key)
}
