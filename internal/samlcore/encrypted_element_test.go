// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestElementEncrypterNameIDRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name    string
		methods []saml.EncryptionMethod
		content string
		key     string
	}{
		{"defaults", nil, aes128GCM, rsaOAEP},
		{"aes-128-gcm", []saml.EncryptionMethod{method(aes128GCM)}, aes128GCM, rsaOAEP},
		{"aes-192-gcm", []saml.EncryptionMethod{method(aes192GCM)}, aes192GCM, rsaOAEP},
		{"aes-256-gcm", []saml.EncryptionMethod{method(aes256GCM)}, aes256GCM, rsaOAEP},
		{"aes-192-cbc", []saml.EncryptionMethod{method(aes192CBC)}, aes192CBC, rsaOAEP},
		{"aes-256-cbc", []saml.EncryptionMethod{method(aes256CBC)}, aes256CBC, rsaOAEP},
		{"oaep 1.1 sha-256", []saml.EncryptionMethod{method(aes128GCM), oaepMethod(rsaOAEP11, digestSHA256, mgf1SHA256)}, aes128GCM, rsaOAEP11},
		{"oaep 1.1 sha-384", []saml.EncryptionMethod{oaepMethod(rsaOAEP11, digestSHA384, mgf1SHA384)}, aes128GCM, rsaOAEP11},
		{"oaep mgf1p xml encryption sha-384", []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestXMLEnc384, "")}, aes128GCM, rsaOAEP},
		{"oaep mgf1p sha-512", []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestSHA512, "")}, aes128GCM, rsaOAEP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encryptedID, err := testElementEncrypter(t, tc.methods...).EncryptNameID(&testEncryptedNameID)
			require.NoError(t, err)

			encryptedID = reparse(t, encryptedID)
			assert.Equal(t, "EncryptedID", encryptedID.Tag)
			assert.Equal(t, xmlutil.SAMLAssertionNamespace, encryptedID.NamespaceURI())

			data := encryptedID.FindElement("./EncryptedData")
			require.NotNil(t, data)
			assert.Equal(t, XmlencElementType, data.SelectAttrValue("Type", ""))
			assert.Equal(t, tc.content, data.FindElement("./EncryptionMethod").SelectAttrValue("Algorithm", ""))

			key := data.FindElement("./KeyInfo/EncryptedKey")
			require.NotNil(t, key)
			assert.Equal(t, encryptedElementRecipient, key.SelectAttrValue("Recipient", ""))
			assert.Equal(t, tc.key, key.FindElement("./EncryptionMethod").SelectAttrValue("Algorithm", ""))

			assert.False(t, strings.Contains(ElementToString(encryptedID), testEncryptedNameID.Value))

			nameID, err := testElementDecrypter().DecryptNameID(encryptedID)
			require.NoError(t, err)
			assert.Equal(t, testEncryptedNameID, *nameID)
		})
	}
}

func TestElementEncrypterAttributeRoundTrip(t *testing.T) {
	attribute := saml.Attribute{
		FriendlyName: "mail",
		Name:         "urn:oid:0.9.2342.19200300.100.1.3",
		NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
		Values:       []saml.AttributeValue{{Type: "xs:string", Value: "alice@example.com"}, {Type: "xs:string", Value: "a@example.com"}},
	}

	encrypted, err := testElementEncrypter(t, method(aes128GCM)).EncryptAttribute(&attribute)
	require.NoError(t, err)

	encrypted = reparse(t, encrypted)
	assert.Equal(t, "EncryptedAttribute", encrypted.Tag)
	assert.False(t, strings.Contains(ElementToString(encrypted), "alice@example.com"))

	el, err := testElementDecrypter().DecryptElement(encrypted, "Attribute")
	require.NoError(t, err)

	var got saml.Attribute

	require.NoError(t, UnmarshalElement(el, &got))
	assert.Equal(t, attribute, got)
}

func TestElementEncrypterCiphertextIsUnique(t *testing.T) {
	encrypter := testElementEncrypter(t, method(aes128GCM))

	seen := map[string]bool{}

	for range 4 {
		el, err := encrypter.EncryptNameID(&testEncryptedNameID)
		require.NoError(t, err)

		for _, value := range el.FindElements(".//CipherValue") {
			assert.False(t, seen[value.Text()], "a cipher value was repeated")

			seen[value.Text()] = true
		}
	}

	assert.Len(t, seen, 8)
}

func TestElementDecrypterTamperedCBCPadding(t *testing.T) {
	el := testEncryptedNameID.Element()
	el.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)

	doc := etree.NewDocument()
	doc.SetRoot(el)

	plaintext, err := doc.WriteToBytes()
	require.NoError(t, err)
	require.Equal(t, 0, len(plaintext)%16, "the last block must hold only padding")

	for range 64 {
		encryptedID, err := testElementEncrypter(t, method(aes128CBC)).EncryptNameID(&testEncryptedNameID)
		require.NoError(t, err)

		encryptedID = reparse(t, encryptedID)
		flipCipherValueBit(t, encryptedID, "./EncryptedData/CipherData/CipherValue", -1)

		nameID, err := testElementDecrypter().DecryptNameID(encryptedID)
		if err != nil {
			assert.Nil(t, nameID)

			continue
		}

		assert.Equal(t, testEncryptedNameID, *nameID)
	}
}

func TestElementDecrypterSiblingKeys(t *testing.T) {
	encrypt := func(t *testing.T) *etree.Element {
		t.Helper()

		el, err := testElementEncrypter(t, method(aes128GCM)).EncryptNameID(&testEncryptedNameID)
		require.NoError(t, err)

		return el
	}

	decoy := func(t *testing.T, recipient string) *etree.Element {
		t.Helper()

		key := encrypt(t).FindElement("./EncryptedData/KeyInfo/EncryptedKey")
		key.RemoveAttr("Recipient")

		if recipient != "" {
			key.CreateAttr("Recipient", recipient)
		}

		value := key.FindElement("./CipherData/CipherValue")

		buf, err := base64.StdEncoding.DecodeString(value.Text())
		require.NoError(t, err)

		buf[0] ^= 0x01
		value.SetText(base64.StdEncoding.EncodeToString(buf))

		return key
	}

	t.Run("referenced key", func(t *testing.T) {
		el := encrypt(t)
		siblingKey(t, el)

		nameID, err := testElementDecrypter().DecryptNameID(reparse(t, el))
		require.NoError(t, err)
		assert.Equal(t, testEncryptedNameID.Value, nameID.Value)
	})

	t.Run("key for this recipient among others", func(t *testing.T) {
		el := encrypt(t)
		key := siblingKey(t, el)
		el.RemoveChild(key)

		keyInfo := el.FindElement("./EncryptedData/KeyInfo")
		keyInfo.RemoveChild(keyInfo.FindElement("./RetrievalMethod"))

		el.AddChild(decoy(t, "https://other.example.com/"))
		el.AddChild(decoy(t, ""))
		el.AddChild(key)

		decrypter := testElementDecrypter()

		ordered, err := decrypter.encryptedKeys(el, el.FindElement("./EncryptedData"))
		require.NoError(t, err)
		require.Len(t, ordered, 3)
		assert.Equal(t, encryptedElementRecipient, ordered[0].SelectAttrValue("Recipient", ""))
		assert.Equal(t, "", ordered[1].SelectAttrValue("Recipient", ""))

		nameID, err := decrypter.DecryptNameID(reparse(t, el))
		require.NoError(t, err)
		assert.Equal(t, testEncryptedNameID.Value, nameID.Value)
	})

	t.Run("first key understood is used", func(t *testing.T) {
		el := encrypt(t)
		key := siblingKey(t, el)
		el.RemoveChild(key)
		key.RemoveAttr("Recipient")

		keyInfo := el.FindElement("./EncryptedData/KeyInfo")
		keyInfo.RemoveChild(keyInfo.FindElement("./RetrievalMethod"))

		el.AddChild(decoy(t, ""))
		el.AddChild(key)

		nameID, err := testElementDecrypter().DecryptNameID(reparse(t, el))
		require.NoError(t, err)
		assert.Equal(t, testEncryptedNameID.Value, nameID.Value)
	})

	t.Run("key inside the data after that of another recipient", func(t *testing.T) {
		el := encrypt(t)
		keyInfo := el.FindElement("./EncryptedData/KeyInfo")
		keyInfo.InsertChildAt(0, decoy(t, "https://other.example.com/"))
		keyInfo.InsertChildAt(0, decoy(t, ""))

		nameID, err := testElementDecrypter().DecryptNameID(reparse(t, el))
		require.NoError(t, err)
		assert.Equal(t, testEncryptedNameID.Value, nameID.Value)
	})

	t.Run("key beside the data that has the key of another recipient", func(t *testing.T) {
		el := encrypt(t)
		siblingKey(t, el)
		el.FindElement("./EncryptedData/KeyInfo").AddChild(decoy(t, "https://other.example.com/"))

		nameID, err := testElementDecrypter().DecryptNameID(reparse(t, el))
		require.NoError(t, err)
		assert.Equal(t, testEncryptedNameID.Value, nameID.Value)
	})

	t.Run("referenced key after that of another recipient", func(t *testing.T) {
		el := encrypt(t)
		siblingKey(t, el)

		other := decoy(t, "https://other.example.com/")
		other.CreateAttr("Id", "other-key")
		el.AddChild(other)

		reference := el.FindElement("./EncryptedData/KeyInfo/RetrievalMethod").Copy()
		reference.CreateAttr("URI", "#other-key")
		el.FindElement("./EncryptedData/KeyInfo").InsertChildAt(0, reference)

		nameID, err := testElementDecrypter().DecryptNameID(reparse(t, el))
		require.NoError(t, err)
		assert.Equal(t, testEncryptedNameID.Value, nameID.Value)
	})

	t.Run("escaped reference beside that of another recipient", func(t *testing.T) {
		el := encrypt(t)
		key := siblingKey(t, el)
		key.CreateAttr("Id", "own-key")

		other := decoy(t, "https://other.example.com/")
		other.CreateAttr("Id", "other-key")
		el.AddChild(other)

		reference := el.FindElement("./EncryptedData/KeyInfo/RetrievalMethod")
		reference.CreateAttr("URI", "#own%2Dkey")

		second := reference.Copy()
		second.CreateAttr("URI", "#other-key")
		el.FindElement("./EncryptedData/KeyInfo").AddChild(second)

		nameID, err := testElementDecrypter().DecryptNameID(reparse(t, el))
		require.NoError(t, err)
		assert.Equal(t, testEncryptedNameID.Value, nameID.Value)
	})

	t.Run("too many keys inside the data", func(t *testing.T) {
		el := encrypt(t)
		keyInfo := el.FindElement("./EncryptedData/KeyInfo")
		keyInfo.FindElement("./EncryptedKey").RemoveAttr("Recipient")

		for range maxEncryptedKeys {
			keyInfo.InsertChildAt(0, decoy(t, ""))
		}

		_, err := testElementDecrypter().DecryptNameID(reparse(t, el))
		assert.ErrorContains(t, err, "failed to decrypt key from response")
	})

	t.Run("too many keys", func(t *testing.T) {
		el := encrypt(t)
		key := siblingKey(t, el)
		el.RemoveChild(key)
		key.RemoveAttr("Recipient")

		keyInfo := el.FindElement("./EncryptedData/KeyInfo")
		keyInfo.RemoveChild(keyInfo.FindElement("./RetrievalMethod"))

		for range maxEncryptedKeys {
			el.AddChild(decoy(t, ""))
		}

		el.AddChild(key)

		_, err := testElementDecrypter().DecryptNameID(reparse(t, el))
		assert.ErrorContains(t, err, "failed to decrypt key from response")
	})

	t.Run("no key", func(t *testing.T) {
		el := encrypt(t)
		el.RemoveChild(siblingKey(t, el))

		_, err := testElementDecrypter().DecryptNameID(reparse(t, el))
		assert.NotNil(t, err)
	})
}

func TestEncryptedIDReplacesNameIDWhenSerialized(t *testing.T) {
	encryptedID, err := testElementEncrypter(t).EncryptNameID(&testEncryptedNameID)
	require.NoError(t, err)

	nameID := testEncryptedNameID

	subject := saml.Subject{NameID: &nameID, EncryptedID: encryptedID}
	el := subject.Element()
	assert.Nil(t, el.FindElement("./NameID"))
	assert.NotNil(t, el.FindElement("./EncryptedID"))

	confirmation := saml.SubjectConfirmation{Method: BearerSubjectConfirmationMethod, NameID: &nameID, EncryptedID: encryptedID}
	el = confirmation.Element()
	assert.Nil(t, el.FindElement("./NameID"))
	assert.NotNil(t, el.FindElement("./EncryptedID"))

	request := saml.LogoutRequest{ID: "id-1", Version: "2.0", NameID: &nameID, EncryptedID: encryptedID, SessionIndexes: []saml.SessionIndex{{Value: "1"}}}
	el = request.Element()
	assert.Nil(t, el.FindElement("./NameID"))
	assert.False(t, strings.Contains(ElementToString(el), nameID.Value))

	children := el.ChildElements()
	require.Len(t, children, 2)
	assert.Equal(t, "EncryptedID", children[0].Tag)

	encryptedAttribute, err := testElementEncrypter(t).EncryptAttribute(&saml.Attribute{Name: "secret", Values: []saml.AttributeValue{{Value: "s3cret"}}})
	require.NoError(t, err)

	statement := saml.AttributeStatement{
		Attributes:          []saml.Attribute{{Name: "public", Values: []saml.AttributeValue{{Value: "p"}}}},
		EncryptedAttributes: []*etree.Element{encryptedAttribute},
	}
	el = statement.Element()
	require.Len(t, el.ChildElements(), 2)
	assert.Equal(t, "Attribute", el.ChildElements()[0].Tag)
	assert.Equal(t, "EncryptedAttribute", el.ChildElements()[1].Tag)
	assert.False(t, strings.Contains(ElementToString(el), "s3cret"))
}

func testElementEncrypter(t *testing.T, methods ...saml.EncryptionMethod) *ElementEncrypter {
	t.Helper()

	_, cert := negotiationKey()

	policy, err := NewEncryptionPolicy("samlidp.Config", false, nil, nil, nil, nil)
	require.NoError(t, err)

	encrypter, err := policy.Encrypter(methods)
	require.NoError(t, err)

	return &ElementEncrypter{Certificate: cert, Encrypter: encrypter, Recipient: encryptedElementRecipient}
}

func testElementDecrypter() ElementDecrypter {
	key, cert := negotiationKey()

	return ElementDecrypter{Keys: []DecryptionKey{{Certificate: cert, Key: key}}, Recipient: encryptedElementRecipient}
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

func siblingKey(t *testing.T, encryptedEl *etree.Element) *etree.Element {
	t.Helper()

	data := encryptedEl.FindElement("./EncryptedData")
	keyInfo := data.FindElement("./KeyInfo")
	key := keyInfo.FindElement("./EncryptedKey")
	require.NotNil(t, key)

	keyInfo.RemoveChild(key)

	retrieval := keyInfo.CreateElement("ds:RetrievalMethod")
	retrieval.CreateAttr("URI", "#"+key.SelectAttrValue("Id", ""))
	retrieval.CreateAttr("Type", "http://www.w3.org/2001/04/xmlenc#EncryptedKey")

	encryptedEl.AddChild(key)

	return key
}
