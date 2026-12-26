// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"encoding/base64"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml"
)

func TestIDPEncryptionFailsClosed(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	certData := base64.StdEncoding.EncodeToString(test.SPCertificate.Raw)
	withCert := func(use string) saml.KeyDescriptor {
		return saml.KeyDescriptor{Use: use, KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: certData}}}}}
	}
	role := func(keys ...saml.KeyDescriptor) saml.SPSSODescriptor {
		return saml.SPSSODescriptor{KeyDescriptors: keys}
	}

	testCases := []struct {
		name         string
		haveSelected saml.SPSSODescriptor
		haveOthers   []saml.SPSSODescriptor
		expected     string
	}{
		{name: "UnspecifiedUseWithNoCertificate", haveSelected: role(saml.KeyDescriptor{}), expected: "fail"},
		{name: "UnspecifiedUseWithNoCertificateAndSigning", haveSelected: role(saml.KeyDescriptor{}, withCert("signing")), expected: "fail"},
		{name: "UnrecognisedUseWrongCase", haveSelected: role(withCert("Encryption")), expected: "fail"},
		{name: "UnrecognisedUseWhitespace", haveSelected: role(withCert(" encryption")), expected: "fail"},
		{name: "UnrecognisedUseBoth", haveSelected: role(withCert("both")), expected: "fail"},
		{name: "UnrecognisedUseAlongsideAUsableKey", haveSelected: role(withCert("both"), withCert("encryption")), expected: "encrypted"},
		{name: "AnotherDescriptorHasAnEncryptionKey", haveSelected: role(withCert("signing")), haveOthers: []saml.SPSSODescriptor{role(withCert("encryption"))}, expected: "fail"},
		{name: "AnotherDescriptorHasAnUnspecifiedKey", haveSelected: role(), haveOthers: []saml.SPSSODescriptor{role(withCert(""))}, expected: "fail"},
		{name: "AnotherDescriptorHasOnlySigningKeys", haveSelected: role(withCert("signing")), haveOthers: []saml.SPSSODescriptor{role(withCert("signing"))}, expected: "plaintext"},
		{name: "NoKeysAtAll", haveSelected: role(), expected: "plaintext"},
		{name: "SelectedDescriptorHasItsOwnKey", haveSelected: role(withCert("encryption")), haveOthers: []saml.SPSSODescriptor{role()}, expected: "encrypted"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			selected := tc.haveSelected
			req := &AuthnRequest{
				IDP:                     &test.IDP,
				Now:                     testNow(),
				spSSODescriptor:         &selected,
				serviceProviderMetadata: &saml.EntityDescriptor{SPSSODescriptors: append([]saml.SPSSODescriptor{selected}, tc.haveOthers...)},
			}
			cert, err := req.spEncryptionKey(Issuance{})

			switch tc.expected {
			case "encrypted":
				assert.NoError(t, err)
				assert.NotNil(t, cert)
			case "plaintext":
				assert.Equal(t, os.ErrNotExist, err)
			default:
				assert.True(t, err != nil && err != os.ErrNotExist, "err=%v", err)
			}
		})
	}
}
