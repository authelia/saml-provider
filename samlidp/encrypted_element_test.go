// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestElementDecrypterRejects(t *testing.T) {
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	gcmOnly, err := (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, ContentEncryptionMethods: []string{aes128GCM}}}).encryptionPolicy(context.Background())
	require.NoError(t, err)

	sha256Only, err := (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, KeyTransportDigestMethods: []string{digestSHA256}}}).encryptionPolicy(context.Background())
	require.NoError(t, err)

	flip := func(path string) func(*testing.T, *etree.Element) {
		return func(t *testing.T, el *etree.Element) { flipCipherValueBit(t, el, path, -1) }
	}

	for _, tc := range []struct {
		name      string
		content   string
		decrypter func(*samlcore.ElementDecrypter)
		mutate    func(*testing.T, *etree.Element)
		plaintext *etree.Element
		err       string
	}{
		{name: "wrong key", content: aes128GCM, decrypter: func(d *samlcore.ElementDecrypter) { d.Keys = []samlcore.DecryptionKey{{Key: otherKey}} }, err: "certificate does not match provided key"},
		{name: "no key", content: aes128GCM, decrypter: func(d *samlcore.ElementDecrypter) { d.Keys = nil }, err: "there is no private key to decrypt with"},
		{name: "tampered gcm ciphertext", content: aes128GCM, mutate: flip("./EncryptedData/CipherData/CipherValue"), err: "xmlenc: decryption failed"},
		{
			name: "tampered cbc initialization vector", content: aes128CBC,
			mutate: func(t *testing.T, el *etree.Element) {
				flipCipherValueBit(t, el, "./EncryptedData/CipherData/CipherValue", 0)
			},
			err: "xmlenc: decryption failed",
		},
		{name: "tampered key", content: aes128GCM, mutate: flip("./EncryptedData/KeyInfo/EncryptedKey/CipherData/CipherValue"), err: "decryption error"},
		{
			name: "type is content", content: aes128GCM,
			mutate: func(_ *testing.T, el *etree.Element) {
				el.FindElement("./EncryptedData").CreateAttr("Type", "http://www.w3.org/2001/04/xmlenc#Content")
			},
			err: "which is not an element",
		},
		{
			name: "no encrypted data", content: aes128GCM,
			mutate: func(_ *testing.T, el *etree.Element) { el.RemoveChild(el.FindElement("./EncryptedData")) },
			err:    "cannot find http://www.w3.org/2001/04/xmlenc#:EncryptedData element",
		},
		{name: "content algorithm outside the policy", content: aes128CBC, decrypter: func(d *samlcore.ElementDecrypter) { d.Policy = gcmOnly }, err: `the content encryption algorithm "http://www.w3.org/2001/04/xmlenc#aes128-cbc" is not allowed`},
		{name: "digest outside the policy", content: aes128GCM, decrypter: func(d *samlcore.ElementDecrypter) { d.Policy = sha256Only }, err: `the key transport digest "http://www.w3.org/2000/09/xmldsig#sha1" is not allowed`},
		{
			name: "plaintext is not a name id", content: aes128GCM,
			plaintext: func() *etree.Element {
				el := etree.NewElement("saml:Issuer")
				el.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)
				el.SetText("p-1234")

				return el
			}(),
			err: "the EncryptedID holds a Issuer element, not a NameID of the SAML assertion namespace",
		},
		{
			name: "cbc plaintext is not a name id", content: aes128CBC,
			plaintext: func() *etree.Element {
				el := etree.NewElement("saml:Issuer")
				el.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)
				el.SetText("p-1234")

				return el
			}(),
			err: "xmlenc: decryption failed",
		},
		{
			name: "plaintext is a name id of another namespace", content: aes128GCM,
			plaintext: func() *etree.Element {
				el := etree.NewElement("NameID")
				el.CreateAttr("xmlns", "urn:example:other")
				el.SetText("p-1234")

				return el
			}(),
			err: "the EncryptedID holds a NameID element, not a NameID of the SAML assertion namespace",
		},
		{
			name: "plaintext does not declare its namespace", content: aes128GCM,
			plaintext: func() *etree.Element {
				el := etree.NewElement("saml:NameID")
				el.SetText("p-1234")

				return el
			}(),
			err: "not a NameID of the SAML assertion namespace",
		},
		{
			name: "name id has no value", content: aes128GCM,
			plaintext: func() *etree.Element {
				el := etree.NewElement("saml:NameID")
				el.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)

				return el
			}(),
			err: "the EncryptedID holds a NameID with no value",
		},
		{
			name: "name id has the encrypted format", content: aes128GCM,
			plaintext: func() *etree.Element {
				el := etree.NewElement("saml:NameID")
				el.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)
				el.CreateAttr("Format", string(saml.EncryptedNameIDFormat))
				el.SetText("p-1234")

				return el
			}(),
			err: "which is not a format of an identifier",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encrypter := testElementEncrypter(t, method(tc.content))

			var (
				encryptedID *etree.Element
				err         error
			)

			if tc.plaintext != nil {
				encryptedID, err = encrypter.Encrypt("EncryptedID", tc.plaintext)
			} else {
				encryptedID, err = encrypter.EncryptNameID(&testEncryptedNameID)
			}

			require.NoError(t, err)

			encryptedID = reparse(t, encryptedID)
			if tc.mutate != nil {
				tc.mutate(t, encryptedID)
			}

			decrypter := testElementDecrypter()
			if tc.decrypter != nil {
				tc.decrypter(&decrypter)
			}

			nameID, err := decrypter.DecryptNameID(encryptedID)
			assert.Nil(t, nameID)

			assert.ErrorContains(t, err, tc.err)
		})
	}
}

func testElementEncrypter(t *testing.T, methods ...saml.EncryptionMethod) *samlcore.ElementEncrypter {
	t.Helper()

	_, cert := negotiationKey()

	policy, err := samlcore.NewEncryptionPolicy("samlidp.Config", false, nil, nil, nil, nil)
	require.NoError(t, err)

	encrypter, err := policy.Encrypter(methods)
	require.NoError(t, err)

	return &samlcore.ElementEncrypter{Certificate: cert, Encrypter: encrypter, Recipient: encryptedElementRecipient}
}

func testElementDecrypter() samlcore.ElementDecrypter {
	key, cert := negotiationKey()

	return samlcore.ElementDecrypter{Keys: []samlcore.DecryptionKey{{Certificate: cert, Key: key}}, Recipient: encryptedElementRecipient}
}

func reparse(t *testing.T, el *etree.Element) *etree.Element {
	t.Helper()

	doc := etree.NewDocument()
	doc.SetRoot(el.Copy())

	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	parsed := etree.NewDocument()
	require.NoError(t, parsed.ReadFromBytes(buf))

	return parsed.Root()
}

func flipCipherValueBit(t *testing.T, el *etree.Element, path string, index int) {
	t.Helper()

	value := el.FindElement(path)
	require.NotNil(t, value)

	buf, err := base64.StdEncoding.DecodeString(value.Text())
	require.NoError(t, err)

	if index < 0 {
		index += len(buf)
	}

	buf[index] ^= 0x01
	value.SetText(base64.StdEncoding.EncodeToString(buf))
}
