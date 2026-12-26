// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"html"
	"io"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestIDPEncryptsFormatOfSPMetadataForSPOfThisLibrary(t *testing.T) {
	test, req := encryptedPartsRequest(t)
	test.Config().NameIDProvider = DefaultNameIDProvider{Formats: []string{string(saml.TransientNameIDFormat), string(saml.EmailAddressNameIDFormat)}}
	spConfig(&test.SP).AuthnNameIDFormat = saml.EmailAddressNameIDFormat
	spConfig(&test.SP).EncryptNameID = true

	metadata := test.SP.Metadata(context.Background())
	req.serviceProviderMetadata, req.spSSODescriptor = metadata, &metadata.SPSSODescriptors[0]
	req.acsEndpoint = &metadata.SPSSODescriptors[0].AssertionConsumerServices[0]

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/saml/sso", saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	req.Request.NameIDPolicy = request.NameIDPolicy

	assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(respond(t, req)), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, err)
	assert.Equal(t, string(saml.EmailAddressNameIDFormat), assertion.Assertion().Subject.NameID.Format)
	assert.Equal(t, "alice@example.com", assertion.Assertion().Subject.NameID.Value)
	assert.True(t, req.nameIDEncrypted)
}

func TestSPMakesLogoutRequestWithEncryptedID(t *testing.T) {
	test, _ := logoutTestIDP(t)
	spConfig(&test.SP).EncryptNameID = true
	spConfig(&test.SP).AuthnNameIDFormat = saml.PersistentNameIDFormat

	decrypter, err := test.IDP.elementDecrypter(context.Background())
	require.NoError(t, err)

	check := func(t *testing.T, el *etree.Element) {
		t.Helper()

		assert.Nil(t, el.FindElement("./NameID"))
		assert.False(t, strings.Contains(samlcore.ElementToString(el), "alice"))

		encryptedID, err := xmlutil.FindOneChild(el, xmlutil.SAMLAssertionNamespace, "EncryptedID")
		require.NoError(t, err)

		assert.Equal(t, aes128GCM, encryptedID.FindElement("./EncryptedData/EncryptionMethod").SelectAttrValue("Algorithm", ""))
		assert.Equal(t, test.IDP.Metadata(context.Background()).EntityID, encryptedID.FindElement("./EncryptedData/KeyInfo/EncryptedKey").SelectAttrValue("Recipient", ""))

		nameID, err := decrypter.DecryptNameID(encryptedID)
		require.NoError(t, err)
		assert.Equal(t, saml.NameID{
			Format:          string(saml.PersistentNameIDFormat),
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
