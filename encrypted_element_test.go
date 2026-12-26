// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/xmlutil"
	"authelia.com/provider/saml/xmlenc"
)

func TestElementEncrypterNameIDRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name    string
		methods []EncryptionMethod
		content string
		key     string
	}{
		{"defaults", nil, aes128GCM, rsaOAEP},
		{"aes-128-gcm", []EncryptionMethod{method(aes128GCM)}, aes128GCM, rsaOAEP},
		{"aes-192-gcm", []EncryptionMethod{method(aes192GCM)}, aes192GCM, rsaOAEP},
		{"aes-256-gcm", []EncryptionMethod{method(aes256GCM)}, aes256GCM, rsaOAEP},
		{"aes-192-cbc", []EncryptionMethod{method(aes192CBC)}, aes192CBC, rsaOAEP},
		{"aes-256-cbc", []EncryptionMethod{method(aes256CBC)}, aes256CBC, rsaOAEP},
		{"oaep 1.1 sha-256", []EncryptionMethod{method(aes128GCM), oaepMethod(rsaOAEP11, digestSHA256, mgf1SHA256)}, aes128GCM, rsaOAEP11},
		{"oaep 1.1 sha-384", []EncryptionMethod{oaepMethod(rsaOAEP11, digestSHA384, mgf1SHA384)}, aes128GCM, rsaOAEP11},
		{"oaep mgf1p xml encryption sha-384", []EncryptionMethod{oaepMethod(rsaOAEP, digestXMLEnc384, "")}, aes128GCM, rsaOAEP},
		{"oaep mgf1p sha-512", []EncryptionMethod{oaepMethod(rsaOAEP, digestSHA512, "")}, aes128GCM, rsaOAEP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encryptedID, err := testElementEncrypter(t, tc.methods...).encryptNameID(&testEncryptedNameID)
			require.NoError(t, err)

			encryptedID = reparse(t, encryptedID)
			assert.Equal(t, "EncryptedID", encryptedID.Tag)
			assert.Equal(t, xmlutil.SAMLAssertionNamespace, encryptedID.NamespaceURI())

			data := encryptedID.FindElement("./EncryptedData")
			require.NotNil(t, data)
			assert.Equal(t, xmlencElementType, data.SelectAttrValue("Type", ""))
			assert.Equal(t, tc.content, data.FindElement("./EncryptionMethod").SelectAttrValue("Algorithm", ""))

			key := data.FindElement("./KeyInfo/EncryptedKey")
			require.NotNil(t, key)
			assert.Equal(t, encryptedElementRecipient, key.SelectAttrValue("Recipient", ""))
			assert.Equal(t, tc.key, key.FindElement("./EncryptionMethod").SelectAttrValue("Algorithm", ""))

			assert.False(t, strings.Contains(elementToString(encryptedID), testEncryptedNameID.Value))

			nameID, err := testElementDecrypter().decryptNameID(encryptedID)
			require.NoError(t, err)
			assert.Equal(t, testEncryptedNameID, *nameID)
		})
	}
}

func TestElementEncrypterAttributeRoundTrip(t *testing.T) {
	attribute := Attribute{
		FriendlyName: "mail",
		Name:         "urn:oid:0.9.2342.19200300.100.1.3",
		NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
		Values:       []AttributeValue{{Type: "xs:string", Value: "alice@example.com"}, {Type: "xs:string", Value: "a@example.com"}},
	}

	encrypted, err := testElementEncrypter(t, method(aes128GCM)).encryptAttribute(&attribute)
	require.NoError(t, err)

	encrypted = reparse(t, encrypted)
	assert.Equal(t, "EncryptedAttribute", encrypted.Tag)
	assert.False(t, strings.Contains(elementToString(encrypted), "alice@example.com"))

	el, err := testElementDecrypter().decryptElement(encrypted, "Attribute")
	require.NoError(t, err)

	var got Attribute

	require.NoError(t, unmarshalElement(el, &got))
	assert.Equal(t, attribute, got)
}

func TestElementEncrypterCiphertextIsUnique(t *testing.T) {
	encrypter := testElementEncrypter(t, method(aes128GCM))

	seen := map[string]bool{}

	for range 4 {
		el, err := encrypter.encryptNameID(&testEncryptedNameID)
		require.NoError(t, err)

		for _, value := range el.FindElements(".//CipherValue") {
			assert.False(t, seen[value.Text()], "a cipher value was repeated")

			seen[value.Text()] = true
		}
	}

	assert.Len(t, seen, 8)
}

func TestElementDecrypterRejects(t *testing.T) {
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	gcmOnly, err := (&IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}, ContentEncryptionMethods: []string{aes128GCM}}}).encryptionPolicy(context.Background())
	require.NoError(t, err)

	sha256Only, err := (&IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}, KeyTransportDigestMethods: []string{digestSHA256}}}).encryptionPolicy(context.Background())
	require.NoError(t, err)

	flip := func(path string) func(*testing.T, *etree.Element) {
		return func(t *testing.T, el *etree.Element) { flipCipherValueBit(t, el, path, -1) }
	}

	for _, tc := range []struct {
		name      string
		content   string
		decrypter func(*elementDecrypter)
		mutate    func(*testing.T, *etree.Element)
		plaintext *etree.Element
		err       string
	}{
		{name: "wrong key", content: aes128GCM, decrypter: func(d *elementDecrypter) { d.keys = []decryptionKey{{key: otherKey}} }, err: "certificate does not match provided key"},
		{name: "no key", content: aes128GCM, decrypter: func(d *elementDecrypter) { d.keys = nil }, err: "there is no private key to decrypt with"},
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
		{name: "content algorithm outside the policy", content: aes128CBC, decrypter: func(d *elementDecrypter) { d.policy = gcmOnly }, err: `the content encryption algorithm "http://www.w3.org/2001/04/xmlenc#aes128-cbc" is not allowed`},
		{name: "digest outside the policy", content: aes128GCM, decrypter: func(d *elementDecrypter) { d.policy = sha256Only }, err: `the key transport digest "http://www.w3.org/2000/09/xmldsig#sha1" is not allowed`},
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
				el.CreateAttr("Format", string(EncryptedNameIDFormat))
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
				encryptedID, err = encrypter.encrypt("EncryptedID", tc.plaintext)
			} else {
				encryptedID, err = encrypter.encryptNameID(&testEncryptedNameID)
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

			nameID, err := decrypter.decryptNameID(encryptedID)
			assert.Nil(t, nameID)

			assert.ErrorContains(t, err, tc.err)
		})
	}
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
		encryptedID, err := testElementEncrypter(t, method(aes128CBC)).encryptNameID(&testEncryptedNameID)
		require.NoError(t, err)

		encryptedID = reparse(t, encryptedID)
		flipCipherValueBit(t, encryptedID, "./EncryptedData/CipherData/CipherValue", -1)

		nameID, err := testElementDecrypter().decryptNameID(encryptedID)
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

		el, err := testElementEncrypter(t, method(aes128GCM)).encryptNameID(&testEncryptedNameID)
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

		nameID, err := testElementDecrypter().decryptNameID(reparse(t, el))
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

		nameID, err := decrypter.decryptNameID(reparse(t, el))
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

		nameID, err := testElementDecrypter().decryptNameID(reparse(t, el))
		require.NoError(t, err)
		assert.Equal(t, testEncryptedNameID.Value, nameID.Value)
	})

	t.Run("key inside the data after that of another recipient", func(t *testing.T) {
		el := encrypt(t)
		keyInfo := el.FindElement("./EncryptedData/KeyInfo")
		keyInfo.InsertChildAt(0, decoy(t, "https://other.example.com/"))
		keyInfo.InsertChildAt(0, decoy(t, ""))

		nameID, err := testElementDecrypter().decryptNameID(reparse(t, el))
		require.NoError(t, err)
		assert.Equal(t, testEncryptedNameID.Value, nameID.Value)
	})

	t.Run("key beside the data that has the key of another recipient", func(t *testing.T) {
		el := encrypt(t)
		siblingKey(t, el)
		el.FindElement("./EncryptedData/KeyInfo").AddChild(decoy(t, "https://other.example.com/"))

		nameID, err := testElementDecrypter().decryptNameID(reparse(t, el))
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

		nameID, err := testElementDecrypter().decryptNameID(reparse(t, el))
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

		nameID, err := testElementDecrypter().decryptNameID(reparse(t, el))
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

		_, err := testElementDecrypter().decryptNameID(reparse(t, el))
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

		_, err := testElementDecrypter().decryptNameID(reparse(t, el))
		assert.ErrorContains(t, err, "failed to decrypt key from response")
	})

	t.Run("no key", func(t *testing.T) {
		el := encrypt(t)
		el.RemoveChild(siblingKey(t, el))

		_, err := testElementDecrypter().decryptNameID(reparse(t, el))
		assert.NotNil(t, err)
	})
}

func TestEncryptedIDReplacesNameIDWhenSerialized(t *testing.T) {
	encryptedID, err := testElementEncrypter(t).encryptNameID(&testEncryptedNameID)
	require.NoError(t, err)

	nameID := testEncryptedNameID

	subject := Subject{NameID: &nameID, EncryptedID: encryptedID}
	el := subject.Element()
	assert.Nil(t, el.FindElement("./NameID"))
	assert.NotNil(t, el.FindElement("./EncryptedID"))

	confirmation := SubjectConfirmation{Method: bearerSubjectConfirmationMethod, NameID: &nameID, EncryptedID: encryptedID}
	el = confirmation.Element()
	assert.Nil(t, el.FindElement("./NameID"))
	assert.NotNil(t, el.FindElement("./EncryptedID"))

	request := LogoutRequest{ID: "id-1", Version: "2.0", NameID: &nameID, EncryptedID: encryptedID, SessionIndexes: []SessionIndex{{Value: "1"}}}
	el = request.Element()
	assert.Nil(t, el.FindElement("./NameID"))
	assert.False(t, strings.Contains(elementToString(el), nameID.Value))

	children := el.ChildElements()
	require.Len(t, children, 2)
	assert.Equal(t, "EncryptedID", children[0].Tag)

	encryptedAttribute, err := testElementEncrypter(t).encryptAttribute(&Attribute{Name: "secret", Values: []AttributeValue{{Value: "s3cret"}}})
	require.NoError(t, err)

	statement := AttributeStatement{
		Attributes:          []Attribute{{Name: "public", Values: []AttributeValue{{Value: "p"}}}},
		EncryptedAttributes: []*etree.Element{encryptedAttribute},
	}
	el = statement.Element()
	require.Len(t, el.ChildElements(), 2)
	assert.Equal(t, "Attribute", el.ChildElements()[0].Tag)
	assert.Equal(t, "EncryptedAttribute", el.ChildElements()[1].Tag)
	assert.False(t, strings.Contains(elementToString(el), "s3cret"))
}

func TestElementDecrypterCBCFailuresAreIndistinguishable(t *testing.T) {
	nameID := testEncryptedNameID.Element()
	nameID.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)

	doc := etree.NewDocument()
	doc.SetRoot(nameID)

	plaintext, err := doc.WriteToBytes()
	require.NoError(t, err)
	require.Equal(t, 0, len(plaintext)%16, "the last block must hold only padding")

	key, cert := negotiationKey()
	sp := &ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{Clock: testClock{}, Key: key, Certificate: cert, EntityID: encryptedElementRecipient}}

	for _, tc := range []struct {
		name      string
		plaintext []byte
		mutate    func(*testing.T, *etree.Element)
	}{
		{"padding of zero bytes", plaintext, func(t *testing.T, el *etree.Element) { xorCipherValue(t, el, -17, 16) }},
		{"padding longer than a block", plaintext, func(t *testing.T, el *etree.Element) { xorCipherValue(t, el, -17, 48) }},
		{"valid padding of junk", plaintext, func(t *testing.T, el *etree.Element) { xorCipherValue(t, el, 0, 0x01) }},
		{"valid padding after arbitrary bytes", plaintext, func(t *testing.T, el *etree.Element) { xorCipherValue(t, el, -17, 17) }},
		{"not xml", []byte("<a>\x01</a>"), nil},
		{"unbalanced", []byte("<a>"), nil},
		{"no element", []byte("<!-- nothing -->"), nil},
		{"another element", []byte(`<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">p-1234</saml:Issuer>`), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encryptedID := encryptRawCBC(t, "EncryptedID", tc.plaintext)
			encryptedAssertion := encryptRawCBC(t, "EncryptedAssertion", tc.plaintext)

			if tc.mutate != nil {
				tc.mutate(t, encryptedID)
				tc.mutate(t, encryptedAssertion)
			}

			nameID, err := testElementDecrypter().decryptNameID(encryptedID)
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
	sp := &ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{Clock: testClock{}, Key: key, Certificate: cert, EntityID: encryptedElementRecipient}}

	for _, tag := range []string{"EncryptedData", "EncryptionMethod"} {
		for name, plaintext := range map[string]string{
			"unbalanced":      "<a>",
			"another element": `<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">p-1234</saml:Issuer>`,
			"empty name id":   `<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>`,
		} {
			t.Run(tag+"/"+name, func(t *testing.T) {
				el := encryptRawCBC(t, "EncryptedID", []byte(plaintext))

				parentEl := el
				if tag == "EncryptionMethod" {
					parentEl = el.FindElement("./EncryptedData")
				}

				foreign(parentEl, tag, aes128GCM)

				el = reparse(t, el)

				_, err := testElementDecrypter().decryptNameID(el)
				assert.EqualError(t, err, "xmlenc: decryption failed")

				_, err = sp.DecryptNameID(context.Background(), el)
				assert.EqualError(t, err, "xmlenc: decryption failed")
			})
		}
	}

	issuer := etree.NewElement("saml:Issuer")
	issuer.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)
	issuer.SetText("p-1234")

	el, err := testElementEncrypter(t, method(aes128GCM)).encrypt("EncryptedID", issuer)
	require.NoError(t, err)

	foreign(el, "EncryptedData", aes128CBC)

	_, err = testElementDecrypter().decryptNameID(reparse(t, el))
	assert.ErrorContains(t, err, "the EncryptedID holds a Issuer element")
}

func testElementEncrypter(t *testing.T, methods ...EncryptionMethod) *elementEncrypter {
	t.Helper()

	_, cert := negotiationKey()

	policy, err := newEncryptionPolicy("IdentityProviderConfig", false, nil, nil, nil, nil)
	require.NoError(t, err)

	encrypter, err := policy.encrypter(methods)
	require.NoError(t, err)

	return &elementEncrypter{certificate: cert, encrypter: encrypter, recipient: encryptedElementRecipient}
}

func testElementDecrypter() elementDecrypter {
	key, cert := negotiationKey()

	return elementDecrypter{keys: []decryptionKey{{certificate: cert, key: key}}, recipient: encryptedElementRecipient}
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

func encryptRawCBC(t *testing.T, tag string, plaintext []byte) *etree.Element {
	t.Helper()

	encrypter := testElementEncrypter(t, method(aes128CBC))

	encryptedDataEl, err := encrypter.encrypter.Encrypt(encrypter.certificate, plaintext, nil)
	require.NoError(t, err)

	encryptedDataEl.CreateAttr("Type", xmlencElementType)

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
