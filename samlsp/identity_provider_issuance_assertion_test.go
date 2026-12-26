// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlutil"
	"authelia.com/provider/saml/samlidp"
)

func TestIssuanceOneTimeUse(t *testing.T) {
	for _, include := range []bool{false, true} {
		t.Run(map[bool]string{false: "Omitted", true: "Included"}[include], func(t *testing.T) {
			test := issuanceTestIDP(t)
			issuanceFor(test, samlidp.ServiceProviderIssuance{IncludeOneTimeUse: include})

			responseEl, responseXML, id := issuanceSSO(t, test)

			_, signature, _ := issuanceSignatures(t, &test.SP, responseEl)
			require.True(t, signature != nil, "the assertion is not signed")

			conditions := signature.Parent().SelectElement("Conditions")
			require.True(t, conditions != nil, "the assertion has no Conditions")

			var found []*etree.Element

			for _, child := range conditions.ChildElements() {
				if child.Tag == "OneTimeUse" {
					found = append(found, child)
				}
			}

			assertion := issuanceAccept(t, &test.SP, responseXML, []string{id})

			if !include {
				assert.Empty(t, found)
				assert.Nil(t, assertion.Conditions.OneTimeUse)

				return
			}

			require.Len(t, found, 1)
			assert.Equal(t, found[0].NamespaceURI(), samlcore.SamlAssertionNS)
			assert.Empty(t, found[0].ChildElements())
			assert.Empty(t, found[0].Attr)
			assert.NotNil(t, assertion.Conditions.OneTimeUse)
		})
	}
}

func TestIssuanceSignatureKeyName(t *testing.T) {
	testCases := []struct {
		name     string
		keyName  saml.SignatureKeyName
		expected func(test *IdentityProviderTest) string
	}{
		{"None", saml.NoSignatureKeyName, func(*IdentityProviderTest) string { return "" }},
		{"KeyID", saml.SignatureKeyNameKeyID, func(*IdentityProviderTest) string { return issuanceKeyID }},
		{"CertificateSubject", saml.SignatureKeyNameCertificateSubject, func(test *IdentityProviderTest) string {
			return test.Certificate.Subject.String()
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := issuanceTestIDP(t)
			test.Config().SigningKeys[0].ID = issuanceKeyID
			issuanceFor(test, samlidp.ServiceProviderIssuance{SignatureKeyName: tc.keyName})

			responseEl, responseXML, id := issuanceSSO(t, test)

			responseSignature, assertionSignature, _ := issuanceSignatures(t, &test.SP, responseEl)

			expected := tc.expected(test)
			require.NotEmpty(t, test.Certificate.Subject.String())

			for _, signature := range []*etree.Element{responseSignature, assertionSignature} {
				assert.Equal(t, issuanceKeyInfo(t, signature), issuanceExpectedKeyInfo(expected))
			}

			if expected != "" {
				keyName := responseSignature.FindElement("./KeyInfo/KeyName")
				assert.Equal(t, keyName.NamespaceURI(), xmlutil.XMLDSigNamespace)
				assert.Equal(t, keyName.Text(), expected)
			}

			issuanceAccept(t, &test.SP, responseXML, []string{id})
		})
	}
}

func issuanceKeyInfo(t *testing.T, signature *etree.Element) []string {
	t.Helper()

	require.True(t, signature != nil, "no signature")

	keyInfo := signature.SelectElement("KeyInfo")
	require.True(t, keyInfo != nil, "the signature has no KeyInfo")

	children := keyInfo.ChildElements()
	tags := make([]string, 0, len(children))

	for _, child := range children {
		tags = append(tags, child.Tag)
	}

	return tags
}

func issuanceExpectedKeyInfo(keyName string) []string {
	if keyName == "" {
		return []string{"X509Data"}
	}

	return []string{"KeyName", "X509Data"}
}
