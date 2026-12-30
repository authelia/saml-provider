// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlutil"
	"authelia.com/provider/saml/samlsp"
	"authelia.com/provider/saml/xmlenc"
)

// Exclusive XML Canonicalization leaves a declaration that the signed content doesn't use out of what is signed, so
// that of a prefix which only the plaintext uses can be changed by anyone, and is not used.
func TestSPReadsTheTypeOfAnAttributeWithAnInheritedPrefix(t *testing.T) {
	encrypt := func(t *testing.T, sp *samlsp.Provider, response, assertion *etree.Element) {
		t.Helper()

		transport := xmlenc.OAEP()
		transport.BlockCipher = xmlenc.AES128GCM

		response.RemoveChild(assertion)

		encrypted, err := (&samlcore.ElementEncrypter{Certificate: spConfig(sp).Certificate, Encrypter: transport}).EncryptAssertion(assertion)
		require.NoError(t, err)
		response.AddChild(encrypted)
	}

	testCases := []struct {
		name      string
		encrypted bool
		enveloped bool
		expected  string
	}{
		{name: "SimpleSign", expected: "xs:string"},
		{name: "SignedResponse", enveloped: true, expected: "xs:string"},
		{name: "EncryptedInASignedResponse", encrypted: true, enveloped: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, response := responseOfUnsignedAssertion(t)
			response.CreateAttr("xmlns:xsi", xmlutil.XSINamespace)

			assertionEl := response.FindElement("./Assertion")
			attribute := assertionEl.CreateElement("saml:AttributeStatement").CreateElement("saml:Attribute")
			attribute.CreateAttr("Name", "mail")

			value := attribute.CreateElement("saml:AttributeValue")
			value.CreateAttr("xsi:type", "xs:string")
			value.SetText("alice@example.com")

			if tc.encrypted {
				encrypt(t, &test.SP, response, assertionEl)
			}

			form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(receivedXML(t, signedByIDP(t, &test.IDP, response)))}}
			if !tc.enveloped {
				form = simpleSignedForm(t, identityProviderAsPeer(test), "SAMLResponse", string(receivedXML(t, response)), "")
			}

			actual, err := parsePostedResponse(t, &test.SP, form)
			require.NoError(t, privateError(err))

			statements := actual.AttributeStatements
			require.Len(t, statements, 1)
			assert.Equal(t, "alice@example.com", statements[0].Attributes[0].Values[0].Value)
			assert.Equal(t, tc.expected, statements[0].Attributes[0].Values[0].Type)
		})
	}
}
