// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"html"
	"io"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestSPRequestsEncryptedNameID(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	spConfig(&test.SP).AuthnNameIDFormat = PersistentNameIDFormat

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/saml/sso", HTTPRedirectBinding, HTTPPostBinding)
	require.NoError(t, err)
	assert.Equal(t, string(PersistentNameIDFormat), *request.NameIDPolicy.Format)

	spConfig(&test.SP).EncryptNameID = true

	request, err = test.SP.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/saml/sso", HTTPRedirectBinding, HTTPPostBinding)
	require.NoError(t, err)
	assert.Equal(t, "urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted", *request.NameIDPolicy.Format)

	assert.Equal(t, []NameIDFormat{PersistentNameIDFormat}, test.SP.Metadata(context.Background()).SPSSODescriptors[0].NameIDFormats)
}

func TestIDPEncryptsFormatOfSPMetadataForSPOfThisLibrary(t *testing.T) {
	test, req := encryptedPartsRequest(t)
	test.Config().NameIDProvider = DefaultNameIDProvider{Formats: []string{string(TransientNameIDFormat), string(EmailAddressNameIDFormat)}}
	spConfig(&test.SP).AuthnNameIDFormat = EmailAddressNameIDFormat
	spConfig(&test.SP).EncryptNameID = true

	metadata := test.SP.Metadata(context.Background())
	req.serviceProviderMetadata, req.spSSODescriptor = metadata, &metadata.SPSSODescriptors[0]
	req.acsEndpoint = &metadata.SPSSODescriptors[0].AssertionConsumerServices[0]

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/saml/sso", HTTPRedirectBinding, HTTPPostBinding)
	require.NoError(t, err)

	req.Request.NameIDPolicy = request.NameIDPolicy

	assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(respond(t, req)), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, err)
	assert.Equal(t, string(EmailAddressNameIDFormat), assertion.Assertion().Subject.NameID.Format)
	assert.Equal(t, "alice@example.com", assertion.Assertion().Subject.NameID.Value)
	assert.True(t, req.nameIDEncrypted)
}

func TestSPMakesLogoutRequestWithEncryptedID(t *testing.T) {
	test, _ := logoutTestIDP(t)
	spConfig(&test.SP).EncryptNameID = true
	spConfig(&test.SP).AuthnNameIDFormat = PersistentNameIDFormat

	decrypter, err := test.IDP.elementDecrypter(context.Background())
	require.NoError(t, err)

	check := func(t *testing.T, el *etree.Element) {
		t.Helper()

		assert.Nil(t, el.FindElement("./NameID"))
		assert.False(t, strings.Contains(elementToString(el), "alice"))

		encryptedID, err := xmlutil.FindOneChild(el, xmlutil.SAMLAssertionNamespace, "EncryptedID")
		require.NoError(t, err)

		assert.Equal(t, aes128GCM, encryptedID.FindElement("./EncryptedData/EncryptionMethod").SelectAttrValue("Algorithm", ""))
		assert.Equal(t, test.IDP.Metadata(context.Background()).EntityID, encryptedID.FindElement("./EncryptedData/KeyInfo/EncryptedKey").SelectAttrValue("Recipient", ""))

		nameID, err := decrypter.decryptNameID(encryptedID)
		require.NoError(t, err)
		assert.Equal(t, NameID{
			Format:          string(PersistentNameIDFormat),
			NameQualifier:   test.IDP.Metadata(context.Background()).EntityID,
			SPNameQualifier: spConfig(&test.SP).MetadataURL.String(),
			Value:           "alice",
		}, *nameID)
	}

	t.Run("signed", func(t *testing.T) {
		request, err := test.SP.MakeLogoutRequest(context.Background(), logoutTestSLOURL, "alice")
		require.NoError(t, err)
		assert.Nil(t, request.NameID)

		keys, err := serviceProviderSigningKeys(test.SP.Metadata(context.Background()))
		require.NoError(t, err)

		verified, err := sigverify.VerifyEnveloped(reparse(t, request.Element()), keys, anySignaturePolicy)
		require.NoError(t, err)
		check(t, verified)
	})

	t.Run("post", func(t *testing.T) {
		form, err := spPostLogoutRequest(context.Background(), &test.SP, "alice", "relay")
		require.NoError(t, err)

		const marker = `name="SAMLRequest" value="`

		_, rest, found := strings.Cut(string(form), marker)
		require.True(t, found)

		encoded, _, _ := strings.Cut(rest, `"`)
		buf, err := base64.StdEncoding.DecodeString(html.UnescapeString(encoded))
		require.NoError(t, err)

		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromBytes(buf))
		check(t, doc.Root())
	})

	t.Run("redirect", func(t *testing.T) {
		u, err := spRedirectLogoutRequest(context.Background(), &test.SP, "alice", "relay")
		require.NoError(t, err)

		compressed, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
		require.NoError(t, err)

		buf, err := io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
		require.NoError(t, err)

		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromBytes(buf))
		check(t, doc.Root())
	})
}

func TestSPDoesNotSendNameIDItCannotEncrypt(t *testing.T) {
	keyDescriptor := func(use string, certificate []byte, methods ...EncryptionMethod) KeyDescriptor {
		descriptor := KeyDescriptor{Use: use, EncryptionMethods: methods}
		descriptor.KeyInfo.X509Data.X509Certificates = []X509Certificate{{Data: base64.StdEncoding.EncodeToString(certificate)}}

		return descriptor
	}

	_, rsaCertificate := negotiationKey()
	_, ecdsaCertificate := newECDSATestKey(t, elliptic.P224())

	for name, tc := range map[string]struct {
		metadata *EntityDescriptor
		err      string
		content  string
	}{
		"no metadata": {nil, "cannot encrypt to the identity provider without its metadata", ""},
		"signing key only": {
			&EntityDescriptor{EntityID: "https://idp.example.com", IDPSSODescriptors: []IDPSSODescriptor{{SSODescriptor: SSODescriptor{RoleDescriptor: RoleDescriptor{
				KeyDescriptors: []KeyDescriptor{keyDescriptor("signing", rsaCertificate.Raw)},
			}}}}},
			`the identity provider "https://idp.example.com" has no encryption key in its metadata that can be encrypted to`, "",
		},
		"ecdsa key on another curve": {
			&EntityDescriptor{EntityID: "https://idp.example.com", IDPSSODescriptors: []IDPSSODescriptor{{SSODescriptor: SSODescriptor{RoleDescriptor: RoleDescriptor{
				KeyDescriptors: []KeyDescriptor{keyDescriptor("encryption", ecdsaCertificate.Raw), keyDescriptor("", ecdsaCertificate.Raw)},
			}}}}},
			"has no encryption key in its metadata that can be encrypted to", "",
		},
		"only algorithms that are not supported": {
			&EntityDescriptor{EntityID: "https://idp.example.com", IDPSSODescriptors: []IDPSSODescriptor{{SSODescriptor: SSODescriptor{RoleDescriptor: RoleDescriptor{
				KeyDescriptors: []KeyDescriptor{keyDescriptor("encryption", rsaCertificate.Raw, method(tripleDES))},
			}}}}},
			"the encryption key lists no content encryption algorithm", "",
		},
		"key with no use": {
			&EntityDescriptor{EntityID: "https://idp.example.com", IDPSSODescriptors: []IDPSSODescriptor{{SSODescriptor: SSODescriptor{RoleDescriptor: RoleDescriptor{
				KeyDescriptors: []KeyDescriptor{keyDescriptor("signing", rsaCertificate.Raw), keyDescriptor("", rsaCertificate.Raw)},
			}}}}},
			"", aes128GCM,
		},
		"encryption key is preferred to one with no use": {
			&EntityDescriptor{EntityID: "https://idp.example.com", IDPSSODescriptors: []IDPSSODescriptor{{SSODescriptor: SSODescriptor{RoleDescriptor: RoleDescriptor{
				KeyDescriptors: []KeyDescriptor{keyDescriptor("", rsaCertificate.Raw), keyDescriptor("encryption", rsaCertificate.Raw, method(aes256GCM))},
			}}}}},
			"", aes256GCM,
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			spConfig(&test.SP).EncryptNameID = true
			spStore(&test.SP).IDPMetadata = tc.metadata

			if tc.metadata == nil {
				_, err := test.SP.idpElementEncrypter(context.Background())
				assert.ErrorContains(t, err, tc.err)

				return
			}

			request, err := test.SP.MakeLogoutRequest(context.Background(), "https://idp.example.com/slo", "alice")
			if tc.err != "" {
				assert.Nil(t, request)
				assert.ErrorContains(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Nil(t, request.NameID)
			assert.Equal(t, tc.content, request.EncryptedID.FindElement("./EncryptedData/EncryptionMethod").SelectAttrValue("Algorithm", ""))

			nameID, err := testElementDecrypter().decryptNameID(reparse(t, request.EncryptedID))
			require.NoError(t, err)
			assert.Equal(t, "alice", nameID.Value)
		})
	}
}

func TestSPDecryptNameID(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	_, err := test.SP.DecryptNameID(context.Background(), nil)
	assert.ErrorContains(t, err, "there is no EncryptedID")

	encrypter := &elementEncrypter{certificate: test.SPCertificate, encrypter: testElementEncrypter(t, method(aes128GCM)).encrypter}

	encryptedID, err := encrypter.encryptNameID(&testEncryptedNameID)
	require.NoError(t, err)

	nameID, err := test.SP.DecryptNameID(context.Background(), reparse(t, encryptedID))
	require.NoError(t, err)
	assert.Equal(t, testEncryptedNameID, *nameID)
}
