// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/xml"
	"fmt"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/samlsp"
)

func TestParseResponseAcceptsAnyNumberOfAttributeValues(t *testing.T) {
	test, body := signedResponseWithAttributes(t, manyGroups())

	remove := func(t *testing.T, path string) string {
		t.Helper()

		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromString(body))

		signature := doc.FindElement(path)
		require.NotNil(t, signature)
		signature.Parent().RemoveChild(signature)

		out, err := doc.WriteToString()
		require.NoError(t, err)

		return out
	}

	testCases := []struct {
		name         string
		haveBody     string
		haveVerifier samlsp.SignatureVerifier
	}{
		{name: "ResponseAndAssertionSigned", haveBody: body},
		{name: "OnlyAssertionSigned", haveBody: remove(t, "./Response/Signature")},
		{name: "SignatureVerifier", haveBody: body, haveVerifier: recordingVerifier{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp := *cloneSP(&test.SP)
			spConfig(&sp).SignatureVerifier = tc.haveVerifier

			assertion, err := sp.ParseXMLResponse(context.Background(), []byte(tc.haveBody), []string{"id-request"}, spConfig(&sp).AcsURL)
			require.NoError(t, privateError(err))

			require.Len(t, assertion.Assertion().AttributeStatements, 1)
			require.Len(t, assertion.Assertion().AttributeStatements[0].Attributes, 1)

			values := assertion.Assertion().AttributeStatements[0].Attributes[0].Values
			require.Len(t, values, manyElements)
			assert.Equal(t, "group-0", values[0].Value)
			assert.Equal(t, fmt.Sprintf("group-%d", manyElements-1), values[manyElements-1].Value)
		})
	}
}

func TestParseResponseRefusesAlteredResponseWithManyAttributeValues(t *testing.T) {
	test, body := signedResponseWithAttributes(t, manyGroups())

	altered := strings.Replace(body, ">group-4321<", ">admins<", 1)
	require.NotEqual(t, body, altered)

	_, err := test.SP.ParseXMLResponse(context.Background(), []byte(altered), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.Error(t, err)
	assert.ErrorContains(t, privateError(err), "Signature could not be verified")
}

func TestParseResponseRefusesSignedInfoWithManyElements(t *testing.T) {
	test, body := signedResponseForSP(t)

	altered := strings.Replace(body, "</ds:SignedInfo>", strings.Repeat("<ds:Reference/>", manyElements)+"</ds:SignedInfo>", 1)
	require.NotEqual(t, body, altered)

	_, err := test.SP.ParseXMLResponse(context.Background(), []byte(altered), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.Error(t, err)
	assert.ErrorContains(t, privateError(err), "traversal limit reached")
}

func TestIDPAcceptsSignedAuthnRequestWithManyElements(t *testing.T) {
	test := signatureTestIDP(t)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(signedPostBody(t, &test.SP, nil)))

	request := doc.Root()
	request.RemoveChild(request.SelectElement("Signature"))

	extensions := etree.NewElement("samlp:Extensions")
	extension := extensions.CreateElement("x")
	extension.CreateAttr("xmlns", "urn:example:extension")

	for range 1500 {
		extension.CreateElement("x")
	}

	request.InsertChildAt(request.SelectElement("Issuer").Index()+1, extensions)

	signed := signAsTestSP(t, test, request, dsig.RSASHA256SignatureMethod, "http://www.w3.org/2001/04/xmlenc#sha256")
	signature := signed.SelectElement("Signature")
	signed.RemoveChild(signature)
	signed.InsertChildAt(signed.SelectElement("Issuer").Index()+1, signature)

	assert.NoError(t, validatePost(t, test, elementBytes(t, signed)))
}

func TestMetadataVerifierAcceptsAnyNumberOfEntities(t *testing.T) {
	_, verifier := metadataSigningTest(t)

	var b strings.Builder

	b.WriteString(`<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" ID="agg" validUntil="2035-12-10T00:00:00Z">`)

	for i := range manyElements {
		fmt.Fprintf(&b, `<md:EntityDescriptor entityID="https://sp%d.example.org/"/>`, i)
	}

	b.WriteString(`</md:EntitiesDescriptor>`)

	verified, err := verifier.Verify([]byte(signMetadataXML(t, b.String())))
	require.NoError(t, err)

	var entities saml.EntitiesDescriptor
	require.NoError(t, xml.Unmarshal(verified, &entities))
	assert.Len(t, entities.EntityDescriptors, manyElements)
}

func manyGroups() saml.Attribute {
	values := make([]saml.AttributeValue, manyElements)
	for i := range values {
		values[i] = saml.AttributeValue{Type: "xs:string", Value: fmt.Sprintf("group-%d", i)}
	}

	return saml.Attribute{Name: "groups", NameFormat: saml.AttributeNameFormatBasic, Values: values}
}
