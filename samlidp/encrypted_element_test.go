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

	testCases := []struct {
		name          string
		haveContent   string
		haveDecrypter func(*samlcore.ElementDecrypter)
		haveMutate    func(*testing.T, *etree.Element)
		havePlaintext *etree.Element
		expected      string
	}{
		{name: "WrongKey", haveContent: aes128GCM, haveDecrypter: func(d *samlcore.ElementDecrypter) { d.Keys = []samlcore.DecryptionKey{{Key: otherKey}} }, expected: "certificate does not match provided key"},
		{name: "NoKey", haveContent: aes128GCM, haveDecrypter: func(d *samlcore.ElementDecrypter) { d.Keys = nil }, expected: "there is no private key to decrypt with"},
		{name: "TamperedGCMCiphertext", haveContent: aes128GCM, haveMutate: flip("./EncryptedData/CipherData/CipherValue"), expected: "xmlenc: decryption failed"},
		{
			name: "TamperedCBCInitializationVector", haveContent: aes128CBC,
			haveMutate: func(t *testing.T, el *etree.Element) {
				flipCipherValueBit(t, el, "./EncryptedData/CipherData/CipherValue", 0)
			},
			expected: "xmlenc: decryption failed",
		},
		{name: "TamperedKey", haveContent: aes128GCM, haveMutate: flip("./EncryptedData/KeyInfo/EncryptedKey/CipherData/CipherValue"), expected: "decryption error"},
		{
			name: "TypeIsContent", haveContent: aes128GCM,
			haveMutate: func(_ *testing.T, el *etree.Element) {
				el.FindElement("./EncryptedData").CreateAttr("Type", "http://www.w3.org/2001/04/xmlenc#Content")
			},
			expected: "which is not an element",
		},
		{
			name: "NoEncryptedData", haveContent: aes128GCM,
			haveMutate: func(_ *testing.T, el *etree.Element) { el.RemoveChild(el.FindElement("./EncryptedData")) },
			expected:   "cannot find http://www.w3.org/2001/04/xmlenc#:EncryptedData element",
		},
		{name: "ContentAlgorithmOutsideThePolicy", haveContent: aes128CBC, haveDecrypter: func(d *samlcore.ElementDecrypter) { d.Policy = gcmOnly }, expected: `the content encryption algorithm "http://www.w3.org/2001/04/xmlenc#aes128-cbc" is not allowed`},
		{name: "DigestOutsideThePolicy", haveContent: aes128GCM, haveDecrypter: func(d *samlcore.ElementDecrypter) { d.Policy = sha256Only }, expected: `the key transport digest "http://www.w3.org/2000/09/xmldsig#sha1" is not allowed`},
		{
			name: "PlaintextIsNotANameID", haveContent: aes128GCM,
			havePlaintext: func() *etree.Element {
				el := etree.NewElement("saml:Issuer")
				el.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)
				el.SetText("p-1234")

				return el
			}(),
			expected: "the EncryptedID holds a Issuer element, not a NameID of the SAML assertion namespace",
		},
		{
			name: "CBCPlaintextIsNotANameID", haveContent: aes128CBC,
			havePlaintext: func() *etree.Element {
				el := etree.NewElement("saml:Issuer")
				el.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)
				el.SetText("p-1234")

				return el
			}(),
			expected: "xmlenc: decryption failed",
		},
		{
			name: "PlaintextIsANameIDOfAnotherNamespace", haveContent: aes128GCM,
			havePlaintext: func() *etree.Element {
				el := etree.NewElement("NameID")
				el.CreateAttr("xmlns", "urn:example:other")
				el.SetText("p-1234")

				return el
			}(),
			expected: "the EncryptedID holds a NameID element, not a NameID of the SAML assertion namespace",
		},
		{
			name: "PlaintextDoesNotDeclareItsNamespace", haveContent: aes128GCM,
			havePlaintext: func() *etree.Element {
				el := etree.NewElement("saml:NameID")
				el.SetText("p-1234")

				return el
			}(),
			expected: "not a NameID of the SAML assertion namespace",
		},
		{
			name: "NameIDHasNoValue", haveContent: aes128GCM,
			havePlaintext: func() *etree.Element {
				el := etree.NewElement("saml:NameID")
				el.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)

				return el
			}(),
			expected: "the EncryptedID holds a NameID with no value",
		},
		{
			name: "NameIDHasTheEncryptedFormat", haveContent: aes128GCM,
			havePlaintext: func() *etree.Element {
				el := etree.NewElement("saml:NameID")
				el.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)
				el.CreateAttr("Format", string(saml.EncryptedNameIDFormat))
				el.SetText("p-1234")

				return el
			}(),
			expected: "which is not a format of an identifier",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encrypter := testElementEncrypter(t, method(tc.haveContent))

			var (
				encryptedID *etree.Element
				err         error
			)

			if tc.havePlaintext != nil {
				encryptedID, err = encrypter.Encrypt("EncryptedID", tc.havePlaintext)
			} else {
				encryptedID, err = encrypter.EncryptNameID(&testEncryptedNameID)
			}

			require.NoError(t, err)

			encryptedID = reparse(t, encryptedID)
			if tc.haveMutate != nil {
				tc.haveMutate(t, encryptedID)
			}

			decrypter := testElementDecrypter()
			if tc.haveDecrypter != nil {
				tc.haveDecrypter(&decrypter)
			}

			nameID, err := decrypter.DecryptNameID(encryptedID)
			assert.Nil(t, nameID)

			assert.ErrorContains(t, err, tc.expected)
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
