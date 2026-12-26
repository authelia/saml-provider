// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlenc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEncryptReferencesEncryptedData(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	kemKey, err := mlkem.GenerateKey768()
	require.NoError(t, err)

	testCases := []struct {
		name      string
		have      Encrypter
		recipient any
	}{
		// SAMLCore §6.2 (errata E43).
		{name: "ShouldReferenceWithRSA", have: OAEP(), recipient: &rsaKey.PublicKey},
		{name: "ShouldReferenceWithECDHES", have: ECDH_ES(), recipient: &ecKey.PublicKey},
		{name: "ShouldReferenceWithMLKEM", have: MLKEM{}, recipient: kemKey.EncapsulationKey()},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encrypted, err := tc.have.Encrypt(tc.recipient, []byte("plaintext"), nil)
			require.NoError(t, err)

			id := encrypted.SelectAttrValue("Id", "")
			require.NotEmpty(t, id)

			key := encrypted.FindElement("./KeyInfo/EncryptedKey")
			require.NotNil(t, key)

			references := key.FindElements("./ReferenceList/DataReference")
			require.Len(t, references, 1)
			assert.Equal(t, "#"+id, references[0].SelectAttrValue("URI", ""))
			assert.Equal(t, key.FindElement("./CipherData").Index()+1, references[0].Parent().Index())
		})
	}
}
