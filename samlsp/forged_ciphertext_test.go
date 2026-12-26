// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/xmlenc"
)

func TestSPRejectsForgedCBCCiphertextWithoutPanic(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cipher xmlenc.BlockCipher
		size   int
	}{
		{"aes-128 partial block", xmlenc.AES128CBC, 17},
		{"aes-256 partial block", xmlenc.AES256CBC, 33},
		{"3des partial block", xmlenc.TripleDES, 12},
		{"3des shorter than an aes block", xmlenc.TripleDES, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test := NewServiceProviderTest(t)
			sp := Provider{Store: &Store{
				IDPMetadata: &saml.EntityDescriptor{},
			}, Config: &Config{
				Clock:       testClock{},
				Key:         test.Key,
				Certificate: test.Certificate,
				MetadataURL: mustParseURL("https://sp.example.com/saml2/metadata"),
				AcsURL:      mustParseURL("https://sp.example.com/saml2/acs"),
			}}
			require.NoError(t, xml.Unmarshal(test.IDPMetadata, spStore(&sp).IDPMetadata))

			encrypter := xmlenc.OAEP()
			encrypter.BlockCipher = tc.cipher
			encrypter.DigestMethod = &xmlenc.SHA1
			encryptedData, err := encrypter.Encrypt(test.Certificate, []byte("<a/>"), nil)
			require.NoError(t, err)
			encryptedData.FindElement("./CipherData/CipherValue").SetText(base64.StdEncoding.EncodeToString(make([]byte, tc.size)))

			doc := etree.NewDocument()
			response := doc.CreateElement("samlp:Response")
			response.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")
			response.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
			response.CreateAttr("ID", "id-forged")
			response.CreateAttr("InResponseTo", "id-1")
			response.CreateAttr("Version", "2.0")
			response.CreateAttr("IssueInstant", testNow().UTC().Format(time.RFC3339))
			response.CreateAttr("Destination", spConfig(&sp).AcsURL.String())
			response.CreateElement("saml:Issuer").SetText(spStore(&sp).IDPMetadata.EntityID)
			response.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").CreateAttr("Value", saml.StatusSuccess)
			response.CreateElement("saml:EncryptedAssertion").AddChild(encryptedData)

			serialized, err := doc.WriteToBytes()
			require.NoError(t, err)

			_, err = sp.ParseXMLResponse(context.Background(), serialized, []string{"id-1"}, spConfig(&sp).AcsURL)
			require.NotNil(t, err)
		})
	}
}
