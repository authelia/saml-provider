// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthnRequestForeignAttributes(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req := AuthnRequest{
		Now:         testNow(),
		IDP:         &test.IDP,
		HTTPRequest: &http.Request{},
		RequestBuffer: []byte(`<AuthnRequest xmlns="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:x="urn:x"
			AssertionConsumerServiceURL="https://sp.example.com/saml2/acs" x:AssertionConsumerServiceURL="https://other.example.com/"
			Destination="https://idp.example.com/saml/sso" ID="id-1" x:ID="id-2" xmlns:ID="id-3" x:ForceAuthn="true"
			IssueInstant="2015-12-01T01:57:09Z"
			ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Version="2.0">
			<Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">https://sp.example.com/saml2/metadata</Issuer>
		</AuthnRequest>`),
	}

	require.NoError(t, req.Validate())
	assert.Equal(t, "id-1", req.Request.ID)
	assert.Equal(t, "https://sp.example.com/saml2/acs", req.Request.AssertionConsumerServiceURL)
	assert.Nil(t, req.Request.ForceAuthn)
}
