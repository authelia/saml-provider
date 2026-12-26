// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlutil"
	"authelia.com/provider/saml/xmlenc"
)

func TestElementDecrypterCBCFailuresAreIndistinguishable(t *testing.T) {
	nameID := testEncryptedNameID.Element()
	nameID.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)

	doc := etree.NewDocument()
	doc.SetRoot(nameID)

	plaintext, err := doc.WriteToBytes()
	require.NoError(t, err)
	require.Equal(t, 0, len(plaintext)%16, "the last block must hold only padding")

	key, cert := negotiationKey()
	sp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: key, Certificate: cert, EntityID: encryptedElementRecipient}}

	testCases := []struct {
		name          string
		havePlaintext []byte
		haveMutate    func(*testing.T, *etree.Element)
	}{
		{"PaddingOfZeroBytes", plaintext, func(t *testing.T, el *etree.Element) { xorCipherValue(t, el, -17, 16) }},
		{"PaddingLongerThanABlock", plaintext, func(t *testing.T, el *etree.Element) { xorCipherValue(t, el, -17, 48) }},
		{"ValidPaddingOfJunk", plaintext, func(t *testing.T, el *etree.Element) { xorCipherValue(t, el, 0, 0x01) }},
		{"ValidPaddingAfterArbitraryBytes", plaintext, func(t *testing.T, el *etree.Element) { xorCipherValue(t, el, -17, 17) }},
		{"NotXML", []byte("<a>\x01</a>"), nil},
		{"Unbalanced", []byte("<a>"), nil},
		{"NoElement", []byte("<!-- nothing -->"), nil},
		{"AnotherElement", []byte(`<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">p-1234</saml:Issuer>`), nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encryptedID := encryptRawCBC(t, "EncryptedID", tc.havePlaintext)
			encryptedAssertion := encryptRawCBC(t, "EncryptedAssertion", tc.havePlaintext)

			if tc.haveMutate != nil {
				tc.haveMutate(t, encryptedID)
				tc.haveMutate(t, encryptedAssertion)
			}

			nameID, err := testElementDecrypter().DecryptNameID(encryptedID)
			assert.Nil(t, nameID)
			assert.ErrorIs(t, err, xmlenc.ErrDecryptionFailed)
			assert.EqualError(t, err, "xmlenc: decryption failed")

			nameID, err = sp.DecryptNameID(context.Background(), encryptedID)
			assert.Nil(t, nameID)
			assert.ErrorIs(t, err, xmlenc.ErrDecryptionFailed)
			assert.EqualError(t, err, "xmlenc: decryption failed")

			assertion, err := sp.parseEncryptedAssertion(context.Background(), encryptedAssertion, nil, testNow(), signatureRequired, true)
			assert.Nil(t, assertion)
			assert.ErrorIs(t, err, xmlenc.ErrDecryptionFailed)
			assert.EqualError(t, err, "failed to decrypt EncryptedAssertion: xmlenc: decryption failed")

			assertion, err = sp.parseEncryptedAssertion(context.Background(), encryptedAssertion, nil, testNow(), signatureRequired, false)
			assert.Nil(t, assertion)
			assert.ErrorContains(t, err, "not covered by a verified signature")
		})
	}
}

func TestElementDecrypterCBCFailuresIgnoreForeignElements(t *testing.T) {
	foreign := func(parentEl *etree.Element, tag, algorithm string) {
		el := etree.NewElement("decoy:" + tag)
		el.CreateAttr("xmlns:decoy", "urn:example:decoy")

		if tag == "EncryptedData" {
			el.CreateElement("decoy:EncryptionMethod").CreateAttr("Algorithm", algorithm)
		} else {
			el.CreateAttr("Algorithm", algorithm)
		}

		parentEl.InsertChildAt(0, el)
	}

	key, cert := negotiationKey()
	sp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: key, Certificate: cert, EntityID: encryptedElementRecipient}}

	for _, tag := range []string{"EncryptedData", "EncryptionMethod"} {
		testCases := []struct {
			name string
			have string
		}{
			{name: "Unbalanced", have: "<a>"},
			{name: "AnotherElement", have: `<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">p-1234</saml:Issuer>`},
			{name: "EmptyNameID", have: `<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>`},
		}

		for _, tc := range testCases {
			t.Run(tag+"/"+tc.name, func(t *testing.T) {
				el := encryptRawCBC(t, "EncryptedID", []byte(tc.have))

				parentEl := el
				if tag == "EncryptionMethod" {
					parentEl = el.FindElement("./EncryptedData")
				}

				foreign(parentEl, tag, aes128GCM)

				el = reparse(t, el)

				_, err := testElementDecrypter().DecryptNameID(el)
				assert.EqualError(t, err, "xmlenc: decryption failed")

				_, err = sp.DecryptNameID(context.Background(), el)
				assert.EqualError(t, err, "xmlenc: decryption failed")
			})
		}
	}

	issuer := etree.NewElement("saml:Issuer")
	issuer.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)
	issuer.SetText("p-1234")

	el, err := testElementEncrypter(t, method(aes128GCM)).Encrypt("EncryptedID", issuer)
	require.NoError(t, err)

	foreign(el, "EncryptedData", aes128CBC)

	_, err = testElementDecrypter().DecryptNameID(reparse(t, el))
	assert.ErrorContains(t, err, "the EncryptedID holds a Issuer element")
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

func encryptRawCBC(t *testing.T, tag string, plaintext []byte) *etree.Element {
	t.Helper()

	encrypter := testElementEncrypter(t, method(aes128CBC))

	encryptedDataEl, err := encrypter.Encrypter.Encrypt(encrypter.Certificate, plaintext, nil)
	require.NoError(t, err)

	encryptedDataEl.CreateAttr("Type", samlcore.XmlencElementType)

	el := etree.NewElement("saml:" + tag)
	el.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)
	el.AddChild(encryptedDataEl)

	return reparse(t, el)
}

func xorCipherValue(t *testing.T, el *etree.Element, index int, mask byte) {
	t.Helper()

	value := el.FindElement("./EncryptedData/CipherData/CipherValue")
	require.NotNil(t, value)

	buf, err := base64.StdEncoding.DecodeString(value.Text())
	require.NoError(t, err)

	if index < 0 {
		index += len(buf)
	}

	buf[index] ^= mask
	value.SetText(base64.StdEncoding.EncodeToString(buf))
}
