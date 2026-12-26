// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/xmlenc"
)

func TestSPDecryptsLegacyAlgorithmsOnRequest(t *testing.T) {
	testCases := []struct {
		name       string
		content    xmlenc.BlockCipher
		transport  xmlenc.RSA
		ciphers    []string
		transports []string
		unsigned   bool
		expected   string
	}{
		// SAMLConformance §4.2.
		{name: "ShouldRefuseTripleDESByDefault", content: xmlenc.TripleDES, transport: xmlenc.OAEP(), expected: "is not allowed"},
		{name: "ShouldRefuseTripleDESThatIsNotListed", content: xmlenc.TripleDES, transport: xmlenc.OAEP(), ciphers: []string{aes128GCM}, expected: "is not allowed"},
		{name: "ShouldDecryptTripleDESWhenListed", content: xmlenc.TripleDES, transport: xmlenc.OAEP(), ciphers: []string{aes128GCM, tripleDES}},
		{name: "ShouldRefusePKCS1v15ByDefault", content: xmlenc.AES128GCM, transport: xmlenc.PKCS1v15(), expected: "is not allowed"},
		{name: "ShouldRefusePKCS1v15ThatIsNotListed", content: xmlenc.AES128GCM, transport: xmlenc.PKCS1v15(), transports: []string{rsaOAEP}, expected: "is not allowed"},
		{name: "ShouldDecryptPKCS1v15WhenListed", content: xmlenc.AES128GCM, transport: xmlenc.PKCS1v15(), transports: []string{rsaOAEP, rsaPKCS1v15}},
		{name: "ShouldDecryptBothWhenListed", content: xmlenc.TripleDES, transport: xmlenc.PKCS1v15(), ciphers: []string{tripleDES}, transports: []string{rsaPKCS1v15}},
		{name: "ShouldDecryptOthersWhenListed", content: xmlenc.AES128GCM, transport: xmlenc.OAEP(), ciphers: []string{aes128GCM, tripleDES}, transports: []string{rsaOAEP, rsaPKCS1v15}},
		// SAMLProf §4.1.3.5 (errata E93).
		{name: "ShouldRefuseTripleDESWithoutSignature", content: xmlenc.TripleDES, transport: xmlenc.OAEP(), ciphers: []string{tripleDES}, unsigned: true, expected: "not covered by a verified signature"},
		{name: "ShouldRefusePKCS1v15WithoutSignature", content: xmlenc.AES128GCM, transport: xmlenc.PKCS1v15(), transports: []string{rsaPKCS1v15}, unsigned: true, expected: "not covered by a verified signature"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, key, plaintext := decryptionPolicyResponse(t, SignAssertion, aes128GCM, false, true)
			spConfig(&test.SP).ContentEncryptionMethods, spConfig(&test.SP).KeyTransportMethods = tc.ciphers, tc.transports

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromString(plaintext))

			tc.transport.BlockCipher = tc.content
			assertionEl := doc.Root().FindElement("./Assertion")
			encryptedEl, err := (&elementEncrypter{certificate: spConfig(&test.SP).Certificate, encrypter: tc.transport}).encrypt("EncryptedAssertion", assertionEl.Copy())
			require.NoError(t, err)

			doc.Root().RemoveChild(assertionEl)
			doc.Root().AddChild(encryptedEl)

			responseEl := doc.Root()
			if !tc.unsigned {
				responseEl = signedByIDP(t, &test.IDP, responseEl)
			}

			assertion, err := test.SP.ParseXMLResponse(context.Background(), elementBytes(t, responseEl), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			if tc.expected != "" {
				require.Error(t, err)
				assert.ErrorContains(t, privateError(err), tc.expected)
				assert.Equal(t, 0, key.decryptions)

				return
			}

			require.NoError(t, privateError(err))
			assert.Equal(t, "alice@example.com", assertion.Assertion().Subject.NameID.Value)
		})
	}
}

func TestSPMetadataListsLegacyAlgorithmsLast(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	spConfig(&test.SP).ContentEncryptionMethods = []string{tripleDES, aes128CBC, aes128GCM}
	spConfig(&test.SP).KeyTransportMethods = []string{rsaPKCS1v15, rsaOAEP}
	spConfig(&test.SP).KeyTransportDigestMethods = []string{digestSHA256}

	descriptor := encryptionKeyDescriptor(test.SP.Metadata(context.Background()))
	require.NotNil(t, descriptor)
	assert.Equal(t, []string{aes128GCM, aes128CBC, tripleDES, rsaOAEP, rsaPKCS1v15}, encryptionMethodAlgorithms(descriptor))
	assert.NotNil(t, descriptor.EncryptionMethods[3].DigestMethod)
	assert.Nil(t, descriptor.EncryptionMethods[4].DigestMethod)
}

func TestIDPRefusesLegacyAlgorithms(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(config *IdentityProviderConfig)
		expected string
	}{
		{name: "ShouldRefuseTripleDES", have: func(config *IdentityProviderConfig) { config.ContentEncryptionMethods = []string{tripleDES} }, expected: "unsupported algorithm"},
		{name: "ShouldRefusePKCS1v15", have: func(config *IdentityProviderConfig) { config.KeyTransportMethods = []string{rsaPKCS1v15} }, expected: "unsupported algorithm"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			tc.have(test.Config())

			_, err := test.IDP.encryptionPolicy(t.Context())
			assert.ErrorContains(t, err, tc.expected)
		})
	}
}
