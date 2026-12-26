// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"encoding/xml"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestIdentityProviderReadsRequestExtensions(t *testing.T) {
	test := issuanceTestIDP(t)

	var got *saml.ProtocolExtensions

	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, req *AuthnRequest) *saml.Session {
			got = req.Request.Extensions

			return &saml.Session{ID: "f00f00", UserName: "alice", NameID: "alice"}
		},
	}

	body := signedPostBody(t, &test.SP, func(request *saml.AuthnRequest) { request.Extensions = extensionsTestValue() })

	w := serveSSO(test, replayPostRequest(body, nil))
	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())
	assert.Equal(t, got, extensionsTestValue())
}

func TestIssuanceResponseExtensionsCheckedOnlyForSSO(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	issuanceFor(test, ServiceProviderIssuance{ResponseExtensions: &saml.ProtocolExtensions{}})

	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)

	_, err = req.Issuance(nil)
	assert.ErrorContains(t, err, "ResponseExtensions")

	req.acsEndpoint = nil
	_, err = req.Issuance(nil)
	assert.NoError(t, err)

	_, err = test.IDP.signingContextFor(req.HTTPRequest, req.serviceProviderMetadata)
	assert.NoError(t, err)
}

func TestIssuanceRefusesInvalidResponseExtensions(t *testing.T) {
	testCases := []struct {
		name string
		have *saml.ProtocolExtensions
	}{
		{name: "Empty", have: &saml.ProtocolExtensions{}},
		{name: "NoNamespace", have: &saml.ProtocolExtensions{Elements: []saml.ExtensionElement{{XMLName: xml.Name{Local: "Hint"}}}}},
		{name: "SAML", have: &saml.ProtocolExtensions{Elements: []saml.ExtensionElement{{XMLName: xml.Name{Space: xmlutil.SAMLProtocolNS, Local: "Hint"}}}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := issuanceTestIDP(t)
			issuanceFor(test, ServiceProviderIssuance{ResponseExtensions: tc.have})

			logs := &bytes.Buffer{}
			test.Config().Observer = logObserver(logs)

			w := serveSSO(test, replayPostRequest(signedPostBody(t, &test.SP, nil), nil))
			assert.Equal(t, w.Code, http.StatusInternalServerError)
			assert.False(t, strings.Contains(w.Body.String(), "SAMLResponse"))
			assert.Contains(t, logs.String(), "ResponseExtensions")
		})
	}
}

func TestIssuanceReleasesAttributeExtensions(t *testing.T) {
	test := issuanceTestIDP(t)
	test.Config().AttributeReleasePolicy = releaseEveryAttribute
	issuanceMetadata(test, issuanceUnencrypted)

	lastModified := time.Date(2008, 10, 31, 12, 46, 2, 0, time.UTC)

	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session {
			return &saml.Session{ID: "f00f00", UserName: "alice", NameID: "alice", CustomAttributes: []saml.Attribute{attributeExtValue()}}
		},
	}

	_, responseXML, requestID := issuanceSSO(t, test)

	assertion := issuanceAccept(t, &test.SP, responseXML, []string{requestID})

	var found *saml.Attribute

	for _, statement := range assertion.AttributeStatements {
		for i := range statement.Attributes {
			if statement.Attributes[i].Name == "urn:oid:2.5.4.42" {
				found = &statement.Attributes[i]
			}
		}
	}

	require.True(t, found != nil, "the attribute was not released")
	assert.Equal(t, found.OriginalIssuer, "https://idp.example.com/saml")
	assert.True(t, found.LastModified.Equal(lastModified))
	assert.Equal(t, found.Attrs, attributeExtValue().Attrs)
}
