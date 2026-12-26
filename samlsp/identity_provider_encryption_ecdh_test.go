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
	"authelia.com/provider/saml/xmlenc"
)

func TestIssuanceECDHEndToEnd(t *testing.T) {
	test := issuanceTestIDP(t)

	_, cert := ecdhKey()

	issuanceMetadata(test, issuanceUnencrypted, func(descriptor *saml.SPSSODescriptor) {
		descriptor.KeyDescriptors = append(descriptor.KeyDescriptors, saml.KeyDescriptor{
			Use:     "encryption",
			KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(cert.Raw)}}}},
		})
	})

	responseEl, _, _ := issuanceSSO(t, test)

	encryptedData := responseEl.FindElement("./EncryptedAssertion/EncryptedData")
	require.NotNil(t, encryptedData)

	key, _ := ecdhKey()

	plaintext, err := xmlenc.Decrypt(key, encryptedData)
	require.NoError(t, err)

	assertionDoc := etree.NewDocument()
	require.NoError(t, assertionDoc.ReadFromBytes(plaintext))
	assert.Equal(t, assertionDoc.Root().Tag, "Assertion")
	require.NoError(t, test.SP.validateSignature(context.Background(), assertionDoc.Root()))
}
