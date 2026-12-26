// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlenc

import (
	"crypto/rsa"
	"encoding/base64"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/rsakey"
	"authelia.com/provider/saml/internal/testcert"
)

func TestEncryptBoundsRSAKeySize(t *testing.T) {
	signer := testcert.RSA(t)

	testCases := []struct {
		name     string
		have     any
		expected string
	}{
		{name: "ShouldAllowTheMaximum", have: testcert.RSAPublicKeyOfSize(rsakey.MaximumSize)},
		{name: "ShouldAllowACertificateOfTheMaximum", have: testcert.NewFor(t, testcert.RSAPublicKeyOfSize(rsakey.MaximumSize), signer)},
		{name: "ShouldRefuseOneBitMore", have: testcert.RSAPublicKeyOfSize(rsakey.MaximumSize + 1), expected: "the RSA key is 16385-bit, longer than the maximum of 16384 bits"},
		{name: "ShouldRefuseACertificateOfOneBitMore", have: testcert.NewFor(t, testcert.RSAPublicKeyOfSize(rsakey.MaximumSize+1), signer), expected: "the RSA key is 16385-bit, longer than the maximum of 16384 bits"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := OAEP().Encrypt(tc.have, []byte("plaintext"), nil)

			if tc.expected == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.expected)
			}
		})
	}
}

func TestDecryptBoundsRSAKeySize(t *testing.T) {
	key := testcert.RSA(t)

	encryptedKeyWith := func(bits int) *etree.Element {
		el := etree.NewElement("EncryptedKey")
		el.CreateElement("KeyInfo").CreateElement("X509Data").CreateElement("X509Certificate").SetText(base64.StdEncoding.EncodeToString(testcert.NewFor(t, testcert.RSAPublicKeyOfSize(bits), key).Raw))

		return el
	}

	testCases := []struct {
		name         string
		have         any
		encryptedKey *etree.Element
		expected     string
	}{
		{name: "ShouldAllowAKey", have: key, encryptedKey: etree.NewElement("EncryptedKey")},
		{name: "ShouldAllowTheMaximum", have: &rsa.PrivateKey{PublicKey: *testcert.RSAPublicKeyOfSize(rsakey.MaximumSize)}, encryptedKey: etree.NewElement("EncryptedKey")},
		{name: "ShouldRefuseOneBitMore", have: &rsa.PrivateKey{PublicKey: *testcert.RSAPublicKeyOfSize(rsakey.MaximumSize + 1)}, encryptedKey: etree.NewElement("EncryptedKey"), expected: "the RSA key is 16385-bit, longer than the maximum of 16384 bits"},
		{name: "ShouldNotMatchACertificateOfTheMaximum", have: key, encryptedKey: encryptedKeyWith(rsakey.MaximumSize), expected: "certificate does not match provided key"},
		{name: "ShouldRefuseACertificateOfOneBitMore", have: key, encryptedKey: encryptedKeyWith(rsakey.MaximumSize + 1), expected: "the RSA key is 16385-bit, longer than the maximum of 16384 bits"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			decrypter, err := validateRSAKeyIfPresent(tc.have, tc.encryptedKey)

			if tc.expected == "" {
				require.NoError(t, err)
				assert.NotNil(t, decrypter)
			} else {
				assert.EqualError(t, err, tc.expected)
			}
		})
	}
}
