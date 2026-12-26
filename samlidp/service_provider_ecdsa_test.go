// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/samlsp"
	"authelia.com/provider/saml/xmlenc"
)

func TestIDPSendsPlaintextAssertionToSPWithECDSACertificate(t *testing.T) {
	key, ecdsaCert := newECDSATestKey(t, elliptic.P256())
	s := samlsp.Provider{Store: &samlsp.Store{}, Config: &samlsp.Config{
		Clock:           testClock{},
		Key:             key,
		Certificate:     ecdsaCert,
		MetadataURL:     mustParseURL("https://sp.example.com/saml2/metadata"),
		AcsURL:          mustParseURL("https://sp.example.com/saml2/acs"),
		SignatureMethod: dsig.ECDSASHA256SignatureMethod,
	}}
	metadata := s.Metadata(context.Background())

	test := NewIdentityProviderTest(t, applyKey)
	req := AuthnRequest{IDP: &test.IDP, serviceProviderMetadata: metadata, spSSODescriptor: &metadata.SPSSODescriptors[0]}
	_, err := req.spEncryptionKey(Issuance{})
	assert.True(t, err == os.ErrNotExist, "expected os.ErrNotExist, got %v", err)
}

func TestIDPEncryptsToSPOfferingECDSACertificate(t *testing.T) {
	key, ecdsaCert := newECDSATestKey(t, elliptic.P256())
	for _, use := range []string{"encryption", ""} {
		t.Run("Use="+use, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
			require.NoError(t, err)
			require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: "alice"}))

			descriptor := saml.KeyDescriptor{Use: use}
			descriptor.KeyInfo.X509Data.X509Certificates = []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(ecdsaCert.Raw)}}
			req.spSSODescriptor.KeyDescriptors = []saml.KeyDescriptor{descriptor}
			require.NoError(t, req.MakeAssertionEl())
			require.Equal(t, req.assertionEl.Tag, "EncryptedAssertion")

			encryptedData := req.assertionEl.FindElement("./EncryptedData")
			require.NotNil(t, encryptedData)

			agreement := encryptedData.FindElement("./KeyInfo/EncryptedKey/KeyInfo/AgreementMethod")
			require.NotNil(t, agreement)
			assert.Equal(t, agreement.SelectAttrValue("Algorithm", ""), "http://www.w3.org/2009/xmlenc11#ECDH-ES")

			plaintext, err := xmlenc.Decrypt(key, encryptedData)
			require.NoError(t, err)
			assert.Contains(t, string(plaintext), `<saml:Assertion `)
			assert.Contains(t, string(plaintext), `Recipient="https://sp.example.com/saml2/acs"`)
		})
	}
}
