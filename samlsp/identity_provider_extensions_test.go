// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"encoding/xml"
	"errors"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlidp"
)

func TestIssuanceResponseExtensions(t *testing.T) {
	test := issuanceTestIDP(t)
	issuanceFor(test, samlidp.ServiceProviderIssuance{ResponseExtensions: extensionsTestValue()})

	responseEl, responseXML, requestID := issuanceSSO(t, test)

	tags := make([]string, 0, len(responseEl.ChildElements()))
	for _, child := range responseEl.ChildElements() {
		tags = append(tags, child.Tag)
	}

	require.True(t, len(tags) >= 3, "children: %v", tags)
	assert.Equal(t, tags[:3], []string{"Issuer", "Signature", "Extensions"})

	issuanceAccept(t, &test.SP, responseXML, []string{requestID})

	var response saml.Response
	require.NoError(t, xml.Unmarshal(responseXML, &response))
	assert.Equal(t, response.Extensions, extensionsTestValue())

	assertExtensionsTamperBreaksSignature(t, &test.SP, responseEl)
}

func TestIssuanceResponseExtensionsSignResponseWhenAssertionOnly(t *testing.T) {
	test := issuanceTestIDP(t)
	issuanceFor(test, samlidp.ServiceProviderIssuance{Sign: saml.SignAssertion, ResponseExtensions: extensionsTestValue()})

	responseEl, responseXML, requestID := issuanceSSO(t, test)

	response, assertion, _ := issuanceSignatures(t, &test.SP, responseEl)
	assert.NotNil(t, response)
	assert.NotNil(t, assertion)

	issuanceAccept(t, &test.SP, responseXML, []string{requestID})
	assertExtensionsTamperBreaksSignature(t, &test.SP, responseEl)
}

func TestIssuanceResponseExtensionsOnErrorResponse(t *testing.T) {
	test := issuanceTestIDP(t)
	issuanceFor(test, samlidp.ServiceProviderIssuance{ResponseExtensions: extensionsTestValue()})

	test.Config().AssertionMaker = assertionMakerFunc(func(*samlidp.AuthnRequest, *saml.Session) error { return errors.New("boom") })

	body := signedPostBody(t, &test.SP, nil)
	w := serveSSO(test, replayPostRequest(body, nil))
	assertRequestStatus(t, w, authnRequestID(t, body), saml.StatusResponder, "")

	doc, _ := postedResponse(t, w.Body.String())
	assert.NotNil(t, doc.Root().FindElement("./Extensions/Hint"))
	require.NoError(t, test.SP.validateSignature(context.Background(), doc.Root()))

	assertExtensionsTamperBreaksSignature(t, &test.SP, doc.Root())
}

func assertExtensionsTamperBreaksSignature(t *testing.T, sp *Provider, responseEl *etree.Element) {
	t.Helper()

	require.NoError(t, sp.validateSignature(context.Background(), responseEl.Copy()))

	tampered := responseEl.Copy()
	hint := tampered.FindElement("./Extensions/Hint")
	require.NotNil(t, hint)
	require.True(t, hint.SelectAttrValue("kind", "") == "a")
	hint.CreateAttr("kind", "b")

	assert.NotNil(t, sp.validateSignature(context.Background(), tampered))
}
