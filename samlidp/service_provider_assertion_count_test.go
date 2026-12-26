// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestSPAcceptsSignedResponseWithTwoAssertions(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())

	metadata := test.SP.Metadata(context.Background())
	descriptor := &metadata.SPSSODescriptors[0]
	descriptor.KeyDescriptors = nil
	req := &AuthnRequest{
		IDP:                     &test.IDP,
		HTTPRequest:             httptest.NewRequest("GET", "/", nil),
		Now:                     testNow(),
		serviceProviderMetadata: metadata,
		spSSODescriptor:         descriptor,
		acsEndpoint:             &descriptor.AssertionConsumerServices[0],
	}
	req.Request.ID = "id-request"
	req.Request.Issuer = &saml.Issuer{Value: spConfig(&test.SP).MetadataURL.String()}

	assertionEls := make([]*etree.Element, 0, 2)

	for _, nameID := range []string{"alice", "bob"} {
		require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "session-" + nameID, NameID: nameID}))
		require.NoError(t, req.MakeAssertionEl())

		assertionEls = append(assertionEls, req.assertionEl)
	}

	response := req.newResponse(saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}})
	responseEl := mustElement(response.Element())

	for _, el := range assertionEls {
		responseEl.AddChild(el.Copy())
	}

	signingContext, err := test.IDP.defaultSigningContext(context.Background(), &signingExchange{})
	require.NoError(t, err)

	signedEl, err := signingContext.SignEnveloped(responseEl)
	require.NoError(t, err)

	response.Signature = signedEl.ChildElements()[len(signedEl.ChildElements())-1]
	responseEl = mustElement(response.Element())

	for _, el := range assertionEls {
		responseEl.AddChild(el.Copy())
	}

	doc := etree.NewDocument()
	doc.SetRoot(responseEl)
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	assertion, err := test.SP.ParseXMLResponse(context.Background(), body, []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, err)
	assert.Equal(t, assertionEls[0].SelectAttrValue("ID", ""), assertion.Assertion().ID)
	assert.NotEqual(t, assertionEls[1].SelectAttrValue("ID", ""), assertion.Assertion().ID)

	unsigned := etree.NewDocument()
	unsignedEl := mustElement(req.newResponse(saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}).Element())

	for _, el := range assertionEls {
		unsignedEl.AddChild(el.Copy())
	}

	unsigned.SetRoot(unsignedEl)
	body, err = unsigned.WriteToBytes()
	require.NoError(t, err)

	_, err = test.SP.ParseXMLResponse(context.Background(), body, []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.Error(t, err)
	assert.EqualError(t, privateError(err), unsignedResponseAssertionsError+"2")
}
