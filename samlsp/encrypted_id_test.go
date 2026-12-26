// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestSPRequestsEncryptedNameID(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	spConfig(&test.SP).AuthnNameIDFormat = saml.PersistentNameIDFormat

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/saml/sso", saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	require.NoError(t, err)
	assert.Equal(t, string(saml.PersistentNameIDFormat), *request.NameIDPolicy.Format)

	spConfig(&test.SP).EncryptNameID = true

	request, err = test.SP.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/saml/sso", saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	require.NoError(t, err)
	assert.Equal(t, "urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted", *request.NameIDPolicy.Format)

	assert.Equal(t, []saml.NameIDFormat{saml.PersistentNameIDFormat}, test.SP.Metadata(context.Background()).SPSSODescriptors[0].NameIDFormats)
}

func TestSPDoesNotSendNameIDItCannotEncrypt(t *testing.T) {
	keyDescriptor := func(use string, certificate []byte, methods ...saml.EncryptionMethod) saml.KeyDescriptor {
		descriptor := saml.KeyDescriptor{Use: use, EncryptionMethods: methods}
		descriptor.KeyInfo.X509Data.X509Certificates = []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(certificate)}}

		return descriptor
	}

	_, rsaCertificate := negotiationKey()
	_, ecdsaCertificate := newECDSATestKey(t, elliptic.P224())

	for name, tc := range map[string]struct {
		metadata *saml.EntityDescriptor
		err      string
		content  string
	}{
		"no metadata": {nil, "cannot encrypt to the identity provider without its metadata", ""},
		"signing key only": {
			&saml.EntityDescriptor{EntityID: "https://idp.example.com", IDPSSODescriptors: []saml.IDPSSODescriptor{{SSODescriptor: saml.SSODescriptor{RoleDescriptor: saml.RoleDescriptor{
				KeyDescriptors: []saml.KeyDescriptor{keyDescriptor("signing", rsaCertificate.Raw)},
			}}}}},
			`the identity provider "https://idp.example.com" has no encryption key in its metadata that can be encrypted to`, "",
		},
		"ecdsa key on another curve": {
			&saml.EntityDescriptor{EntityID: "https://idp.example.com", IDPSSODescriptors: []saml.IDPSSODescriptor{{SSODescriptor: saml.SSODescriptor{RoleDescriptor: saml.RoleDescriptor{
				KeyDescriptors: []saml.KeyDescriptor{keyDescriptor("encryption", ecdsaCertificate.Raw), keyDescriptor("", ecdsaCertificate.Raw)},
			}}}}},
			"has no encryption key in its metadata that can be encrypted to", "",
		},
		"only algorithms that are not supported": {
			&saml.EntityDescriptor{EntityID: "https://idp.example.com", IDPSSODescriptors: []saml.IDPSSODescriptor{{SSODescriptor: saml.SSODescriptor{RoleDescriptor: saml.RoleDescriptor{
				KeyDescriptors: []saml.KeyDescriptor{keyDescriptor("encryption", rsaCertificate.Raw, method(tripleDES))},
			}}}}},
			"the encryption key lists no content encryption algorithm", "",
		},
		"key with no use": {
			&saml.EntityDescriptor{EntityID: "https://idp.example.com", IDPSSODescriptors: []saml.IDPSSODescriptor{{SSODescriptor: saml.SSODescriptor{RoleDescriptor: saml.RoleDescriptor{
				KeyDescriptors: []saml.KeyDescriptor{keyDescriptor("signing", rsaCertificate.Raw), keyDescriptor("", rsaCertificate.Raw)},
			}}}}},
			"", aes128GCM,
		},
		"encryption key is preferred to one with no use": {
			&saml.EntityDescriptor{EntityID: "https://idp.example.com", IDPSSODescriptors: []saml.IDPSSODescriptor{{SSODescriptor: saml.SSODescriptor{RoleDescriptor: saml.RoleDescriptor{
				KeyDescriptors: []saml.KeyDescriptor{keyDescriptor("", rsaCertificate.Raw), keyDescriptor("encryption", rsaCertificate.Raw, method(aes256GCM))},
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

			nameID, err := testElementDecrypter().DecryptNameID(reparse(t, request.EncryptedID))
			require.NoError(t, err)
			assert.Equal(t, "alice", nameID.Value)
		})
	}
}

func TestSPDecryptNameID(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	_, err := test.SP.DecryptNameID(context.Background(), nil)
	assert.ErrorContains(t, err, "there is no EncryptedID")

	encrypter := &samlcore.ElementEncrypter{Certificate: test.SPCertificate, Encrypter: testElementEncrypter(t, method(aes128GCM)).Encrypter}

	encryptedID, err := encrypter.EncryptNameID(&testEncryptedNameID)
	require.NoError(t, err)

	nameID, err := test.SP.DecryptNameID(context.Background(), reparse(t, encryptedID))
	require.NoError(t, err)
	assert.Equal(t, testEncryptedNameID, *nameID)
}
