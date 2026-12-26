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
		return saml.SPSSODescriptor{SSODescriptor: saml.SSODescriptor{RoleDescriptor: saml.RoleDescriptor{KeyDescriptors: keys}}}
	}

	for _, tc := range []struct {
		name     string
		selected saml.SPSSODescriptor
		others   []saml.SPSSODescriptor
		want     string
	}{
		{name: "unspecified use with no certificate", selected: role(saml.KeyDescriptor{}), want: "fail"},
		{name: "unspecified use with no certificate and signing", selected: role(saml.KeyDescriptor{}, withCert("signing")), want: "fail"},
		{name: "unrecognised use, wrong case", selected: role(withCert("Encryption")), want: "fail"},
		{name: "unrecognised use, whitespace", selected: role(withCert(" encryption")), want: "fail"},
		{name: "unrecognised use, both", selected: role(withCert("both")), want: "fail"},
		{name: "unrecognised use alongside a usable key", selected: role(withCert("both"), withCert("encryption")), want: "encrypted"},
		{name: "another descriptor has an encryption key", selected: role(withCert("signing")), others: []saml.SPSSODescriptor{role(withCert("encryption"))}, want: "fail"},
		{name: "another descriptor has an unspecified key", selected: role(), others: []saml.SPSSODescriptor{role(withCert(""))}, want: "fail"},
		{name: "another descriptor has only signing keys", selected: role(withCert("signing")), others: []saml.SPSSODescriptor{role(withCert("signing"))}, want: "plaintext"},
		{name: "no keys at all", selected: role(), want: "plaintext"},
		{name: "selected descriptor has its own key", selected: role(withCert("encryption")), others: []saml.SPSSODescriptor{role()}, want: "encrypted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selected := tc.selected
			req := &AuthnRequest{
				IDP:                     &test.IDP,
				Now:                     testNow(),
				spSSODescriptor:         &selected,
				serviceProviderMetadata: &saml.EntityDescriptor{SPSSODescriptors: append([]saml.SPSSODescriptor{selected}, tc.others...)},
			}
			cert, err := req.spEncryptionKey(Issuance{})

			switch tc.want {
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
