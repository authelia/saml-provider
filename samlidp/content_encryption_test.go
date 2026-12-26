// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
	"authelia.com/provider/saml/xmlenc"
)

func TestIDPChoosesContentEncryptionFromMetadata(t *testing.T) {
	testCases := []struct {
		name     string
		have     []string
		expected string
	}{
		{"NothingAdvertised", nil, aes128GCM},
		{"OnlyKeyTransportAdvertised", []string{rsaOAEP}, aes128GCM},
		{"GCMAdvertised", []string{aes128GCM, rsaOAEP}, aes128GCM},
		{"GCMPreferred", []string{aes128GCM, aes128CBC}, aes128GCM},
		{"CBCPreferredOverGCM", []string{aes128CBC, aes128GCM}, aes128CBC},
		{"LargerCBCPreferred", []string{aes256CBC, aes128CBC}, aes256CBC},
		{"AES192CBC", []string{aes192CBC}, aes192CBC},
		{"AES256GCM", []string{aes256GCM, aes128GCM}, aes256GCM},
		{"UnsupportedSkipped", []string{tripleDES, aes128GCM}, aes128GCM},
		{"N3desIsNotChosen", []string{tripleDES, aes128CBC}, aes128CBC},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			descriptor := saml.KeyDescriptor{Use: "encryption"}

			descriptor.KeyInfo.X509Data.X509Certificates = []saml.X509Certificate{{Data: base64Certificate(test)}}
			for _, method := range tc.have {
				descriptor.EncryptionMethods = append(descriptor.EncryptionMethods, saml.EncryptionMethod{Algorithm: method})
			}

			el := encryptedAssertionFor(t, test, []saml.KeyDescriptor{descriptor})
			encryptedData := el.FindElement("./EncryptedData")
			require.NotNil(t, encryptedData)
			assert.Equal(t, tc.expected, encryptedData.FindElement("./EncryptionMethod").SelectAttrValue("Algorithm", ""))

			plaintext, err := xmlenc.Decrypt(test.SPKey, encryptedData)
			require.NoError(t, err)
			assert.True(t, strings.Contains(string(plaintext), sessionFor))
		})
	}
}

func TestIDPUsesEncryptionMethodsOfKeyItEncryptsTo(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	certificate := []saml.X509Certificate{{Data: base64Certificate(test)}}
	other := saml.KeyDescriptor{Use: "signing", EncryptionMethods: []saml.EncryptionMethod{{Algorithm: aes256CBC}}}
	other.KeyInfo.X509Data.X509Certificates = certificate
	encryption := saml.KeyDescriptor{Use: "encryption", EncryptionMethods: []saml.EncryptionMethod{{Algorithm: aes128GCM}}}
	encryption.KeyInfo.X509Data.X509Certificates = certificate
	unspecified := saml.KeyDescriptor{EncryptionMethods: []saml.EncryptionMethod{{Algorithm: aes256CBC}}}
	unspecified.KeyInfo.X509Data.X509Certificates = certificate

	el := encryptedAssertionFor(t, test, []saml.KeyDescriptor{other, unspecified, encryption})
	assert.Equal(t, aes128GCM, el.FindElement("./EncryptedData/EncryptionMethod").SelectAttrValue("Algorithm", ""))
}

func TestSPOfThisLibraryReceivesAndDecryptsGCM(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	sp := samlsp.Provider{Store: &samlsp.Store{}, Config: &samlsp.Config{
		Clock:       testClock{},
		Key:         test.SPKey,
		Certificate: test.SPCertificate,
		MetadataURL: mustParseURL("https://sp.example.com/saml2/metadata"),
		AcsURL:      mustParseURL("https://sp.example.com/saml2/acs"),
	}}
	metadata := sp.Metadata(context.Background())

	el := encryptedAssertionFor(t, test, metadata.SPSSODescriptors[0].KeyDescriptors)
	assert.Equal(t, aes128GCM, el.FindElement("./EncryptedData/EncryptionMethod").SelectAttrValue("Algorithm", ""))

	assertion, err := spDecryptElement(context.Background(), &sp, el)
	require.NoError(t, err)
	assert.Equal(t, sessionFor, assertion.FindElement("./Subject/NameID").Text())
}

func encryptedAssertionFor(t *testing.T, test *IdentityProviderTest, descriptors []saml.KeyDescriptor) *etree.Element {
	t.Helper()

	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: sessionFor, NameIDFormat: string(saml.EmailAddressNameIDFormat)}))
	req.spSSODescriptor.KeyDescriptors = descriptors
	require.NoError(t, req.MakeAssertionEl())

	doc := etree.NewDocument()
	doc.SetRoot(req.assertionEl)
	serialized, err := doc.WriteToBytes()
	require.NoError(t, err)

	parsed := etree.NewDocument()
	require.NoError(t, parsed.ReadFromBytes(serialized))

	return parsed.Root()
}

func base64Certificate(test *IdentityProviderTest) string {
	return base64.StdEncoding.EncodeToString(test.SPCertificate.Raw)
}
