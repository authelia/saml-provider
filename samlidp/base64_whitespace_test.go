// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestSPAcceptsIndentedSignatureAndCipherValues(t *testing.T) {
	test, _, body := decryptionPolicyResponse(t, saml.SignResponseAndAssertion, aes128GCM, false, false)
	body = indentBase64(t, body, "./Signature/SignatureValue")

	assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, privateError(err))
	assert.Equal(t, "alice@example.com", assertion.Assertion().Subject.NameID.Value)

	test, _, body = decryptionPolicyResponse(t, saml.SignAssertion, aes128GCM, false, false)
	body = indentBase64(t, body, ".//CipherValue")

	assertion, err = test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, privateError(err))
	assert.Equal(t, "alice@example.com", assertion.Assertion().Subject.NameID.Value)
}

func TestIDPAcceptsIndentedSignatureValue(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	spConfig(&test.SP).SignatureMethod = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	spConfig(&test.SP).SendUnsignedAuthnRequests = false

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), test.Config().SSOURL.String(), saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	body := indentBase64(t, samlcore.ElementToString(request.Element()), "./Signature/SignatureValue")

	_, err = hardeningValidate(test, []byte(body))
	require.NoError(t, err)
}

func indentBase64(t *testing.T, body, path string) string {
	t.Helper()

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(body))

	els := doc.Root().FindElements(path)
	require.NotEmpty(t, els)

	for _, el := range els {
		text := el.Text()
		el.SetText("\n\t    " + text[:64] + "\n\t    " + text[64:] + "\n\t")
	}

	indented, err := doc.WriteToString()
	require.NoError(t, err)

	return indented
}
