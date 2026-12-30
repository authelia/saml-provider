// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/testsaml"
	"authelia.com/provider/saml/xmlenc"
)

func TestServiceProviderNameIDPolicy(t *testing.T) {
	testCases := []struct {
		name     string
		have     saml.NameIDFormat
		encrypt  bool
		expected string
		metadata []saml.NameIDFormat
	}{
		// SAML2Int SDP-SP04.
		{name: "ShouldNotRequestFormatByDefault", expected: `<samlp:NameIDPolicy AllowCreate="true"/>`},
		{name: "ShouldNotRequestUnspecifiedFormat", have: saml.UnspecifiedNameIDFormat, expected: `<samlp:NameIDPolicy AllowCreate="true"/>`, metadata: []saml.NameIDFormat{saml.UnspecifiedNameIDFormat}},
		{name: "ShouldRequestFormat", have: saml.EmailAddressNameIDFormat, expected: `<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/>`, metadata: []saml.NameIDFormat{saml.EmailAddressNameIDFormat}},
		// SAMLCore §3.4.1.1 (errata E14).
		{name: "ShouldNotAllowCreateOfTransient", have: saml.TransientNameIDFormat, expected: `<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient"/>`, metadata: []saml.NameIDFormat{saml.TransientNameIDFormat}},
		{name: "ShouldRequestEncryptedFormat", have: saml.TransientNameIDFormat, encrypt: true, expected: `<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted" AllowCreate="true"/>`, metadata: []saml.NameIDFormat{saml.TransientNameIDFormat}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewServiceProviderTest(t)
			sp := Provider{Store: &Store{}, Config: &Config{
				Clock:             testClock{},
				Key:               test.Key,
				Certificate:       test.Certificate,
				MetadataURL:       mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
				AcsURL:            mustParseURL("https://15661444.ngrok.io/saml2/acs"),
				AuthnNameIDFormat: tc.have,
				EncryptNameID:     tc.encrypt,
			}}

			request, err := sp.MakeAuthenticationRequest(context.Background(), "", saml.HTTPRedirectBinding, saml.HTTPPostBinding)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, string(elementBytes(t, request.NameIDPolicy.Element())))
			assert.Equal(t, tc.metadata, sp.Metadata(context.Background()).SPSSODescriptors[0].NameIDFormats)
		})
	}
}

func TestSPCanProduceMetadataWithEncryptionCert(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := Provider{Store: &Store{
		IDPMetadata: &saml.EntityDescriptor{},
	}, Config: &Config{
		Clock:          testClock{},
		Key:            test.Key,
		Certificate:    test.Certificate,
		MetadataURL:    mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:         mustParseURL("https://example.com/saml2/acs"),
		SloURL:         mustParseURL("https://example.com/saml2/slo"),
		LogoutBindings: []string{saml.HTTPPostBinding},
	}}
	err := xml.Unmarshal(test.IDPMetadata, &spStore(&s).IDPMetadata)
	assert.NoError(t, err)

	spMetadata, err := xml.MarshalIndent(s.Metadata(context.Background()), "", "  ")
	assert.NoError(t, err)
	golden.Assert(t, string(spMetadata), "sp/metadata_encryption_certificate.xml")
}

func TestSPCanProduceMetadataWithBothCerts(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := test.serviceProvider(t, test.IDPMetadata, "https://example.com/saml2/metadata", "https://example.com/saml2/acs")
	spConfig(&s).SloURL = mustParseURL("https://example.com/saml2/slo")
	spConfig(&s).AuthnNameIDFormat = saml.TransientNameIDFormat
	spConfig(&s).LogoutBindings = []string{saml.HTTPPostBinding}
	spConfig(&s).SignatureMethod = "not-empty"

	spMetadata, err := xml.MarshalIndent(s.Metadata(context.Background()), "", "  ")
	assert.NoError(t, err)
	golden.Assert(t, string(spMetadata), "sp/metadata_both_certificates.xml")
}

func TestCanProduceMetadataNoCerts(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := Provider{Store: &Store{
		IDPMetadata: &saml.EntityDescriptor{},
	}, Config: &Config{
		Clock:             testClock{},
		MetadataURL:       mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:            mustParseURL("https://example.com/saml2/acs"),
		AuthnNameIDFormat: saml.TransientNameIDFormat,
		LogoutBindings:    []string{saml.HTTPPostBinding},
	}}
	err := xml.Unmarshal(test.IDPMetadata, &spStore(&s).IDPMetadata)
	assert.NoError(t, err)

	spMetadata, err := xml.MarshalIndent(s.Metadata(context.Background()), "", "  ")
	assert.NoError(t, err)
	golden.Assert(t, string(spMetadata), "sp/metadata_no_certificates.xml")
}

func TestCanProduceMetadataEntityID(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := Provider{Store: &Store{
		IDPMetadata: &saml.EntityDescriptor{},
	}, Config: &Config{
		Clock:          testClock{},
		EntityID:       "spn:11111111-2222-3333-4444-555555555555",
		MetadataURL:    mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:         mustParseURL("https://example.com/saml2/acs"),
		LogoutBindings: []string{saml.HTTPPostBinding},
	}}
	err := xml.Unmarshal(test.IDPMetadata, &spStore(&s).IDPMetadata)
	assert.NoError(t, err)

	spMetadata, err := xml.MarshalIndent(s.Metadata(context.Background()), "", "  ")
	assert.NoError(t, err)
	golden.Assert(t, string(spMetadata), "sp/metadata_entity_id.xml")
}

func TestSPCanProduceMetadataWithNoLougoutBindings(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := test.serviceProvider(t, test.IDPMetadata, "https://example.com/saml2/metadata", "https://example.com/saml2/acs")
	spConfig(&s).SloURL = mustParseURL("https://example.com/saml2/slo")

	spMetadata, err := xml.MarshalIndent(s.Metadata(context.Background()), "", "  ")
	assert.NoError(t, err)
	golden.Assert(t, string(spMetadata), "sp/metadata_no_logout_bindings.xml")
}

func TestSPCanProduceMetadataWithBothLougoutBindings(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := test.serviceProvider(t, test.IDPMetadata, "https://example.com/saml2/metadata", "https://example.com/saml2/acs")
	spConfig(&s).SloURL = mustParseURL("https://example.com/saml2/slo")
	spConfig(&s).LogoutBindings = []string{saml.HTTPPostBinding, saml.HTTPRedirectBinding}

	spMetadata, err := xml.MarshalIndent(s.Metadata(context.Background()), "", "  ")
	assert.NoError(t, err)
	golden.Assert(t, string(spMetadata), "sp/metadata_both_logout_bindings.xml")
}

func TestSPCanProduceRedirectRequest(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2015, time.December, 1, 1, 31, 21, 123456789, time.UTC))
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	redirectURL, err := spRedirectAuthenticationRequest(context.Background(), &s, "relayState")
	assert.NoError(t, err)

	decodedRequest, err := testsaml.ParseRedirectRequest(redirectURL)
	assert.NoError(t, err)
	assert.Equal(t, "idp.testshib.org",
		redirectURL.Host)
	assert.Equal(t, "/idp/profile/SAML2/Redirect/SSO",
		redirectURL.Path)
	golden.Assert(t, string(decodedRequest), "sp/authn_request_redirect.xml")
}

func TestSPCanProducePostRequest(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2015, time.December, 1, 1, 31, 21, 0, time.UTC))
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	form, err := spPostAuthenticationRequest(context.Background(), &s, "relayState")
	assert.NoError(t, err)
	golden.Assert(t, string(form), "sp/authn_request_post.html")
}

func TestSPCanProduceSignedRequestRedirectBinding(t *testing.T) {
	for _, alg := range []string{
		dsig.RSASHA1SignatureMethod,
		dsig.RSASHA256SignatureMethod,
		dsig.RSASHA384SignatureMethod,
		dsig.RSASHA512SignatureMethod,
	} {
		testName := strings.Split(alg, "#")[1]
		t.Run(testName, func(t *testing.T) {
			test := NewServiceProviderTest(t)
			setTestNow(t, time.Date(2015, time.December, 1, 1, 31, 21, 123456789, time.UTC))
			s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")
			spConfig(&s).SignatureMethod = alg

			redirectURL, err := spRedirectAuthenticationRequest(context.Background(), &s, "relayState")
			require.NoError(t, err)
			signed, signature := signedRedirectQuery(t, redirectURL.RawQuery)
			assert.NoError(t, test.Certificate.CheckSignature(map[string]x509.SignatureAlgorithm{
				dsig.RSASHA1SignatureMethod:   x509.SHA1WithRSA,
				dsig.RSASHA256SignatureMethod: x509.SHA256WithRSA,
				dsig.RSASHA384SignatureMethod: x509.SHA384WithRSA,
				dsig.RSASHA512SignatureMethod: x509.SHA512WithRSA,
			}[alg], []byte(signed), signature))
			golden.Assert(t, redirectURL.RawQuery, "sp/authn_request_redirect_"+strings.ReplaceAll(testName, "-", "_")+".query")

			decodedRequest, err := testsaml.ParseRedirectRequest(redirectURL)
			assert.NoError(t, err)
			assert.Equal(t, "idp.testshib.org",
				redirectURL.Host)
			assert.Equal(t, "/idp/profile/SAML2/Redirect/SSO",
				redirectURL.Path)
			golden.Assert(t, string(decodedRequest), "sp/authn_request_redirect.xml")
		})
	}
}

func TestSPCanProduceSignedRequestPostBinding(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2015, time.December, 1, 1, 31, 21, 123456789, time.UTC))
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")
	spConfig(&s).SignatureMethod = dsig.RSASHA1SignatureMethod

	htmlForm, err := spPostAuthenticationRequest(context.Background(), &s, "relayState")
	assert.NoError(t, err)

	rgx := regexp.MustCompile(`\"SAMLRequest\" value=\"(.*?)\" /><input`)
	rs := rgx.FindStringSubmatch(string(htmlForm))
	assert.True(t, len(rs) == 2)

	decodedRequest, err := base64.StdEncoding.DecodeString(html.UnescapeString(rs[1]))
	assert.NoError(t, err)
	golden.Assert(t, string(decodedRequest), "sp/authn_request_post_signed.xml")
}

func TestSPFailToProduceSignedRequestWithBogusSignatureMethod(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2015, time.December, 1, 1, 31, 21, 123456789, time.UTC))
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")
	spConfig(&s).SignatureMethod = "bogus"

	_, err := spRedirectAuthenticationRequest(context.Background(), &s, "relayState")
	assert.ErrorContains(t, err, "invalid signing method bogus")
}

func TestSPCanProducePostLogoutRequest(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2015, time.December, 1, 1, 31, 21, 0, time.UTC))
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	form, err := spPostLogoutRequest(context.Background(), &s, "ros@octolabs.io", "relayState")
	assert.NoError(t, err)
	golden.Assert(t, string(form), "sp/logout_request_post.html")
}

func TestSPCanProduceRedirectLogoutRequest(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2015, time.December, 1, 1, 31, 21, 123456789, time.UTC))
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	redirectURL, err := spRedirectLogoutRequest(context.Background(), &s, "ross@octolabs.io", "relayState")
	assert.NoError(t, err)

	decodedRequest, err := testsaml.ParseRedirectRequest(redirectURL)
	assert.NoError(t, err)
	assert.Equal(t, "idp.testshib.org",
		redirectURL.Host)
	assert.Equal(t, "/idp/profile/SAML2/Redirect/SLO",
		redirectURL.Path)
	golden.Assert(t, string(decodedRequest), "sp/logout_request_redirect.xml")
}

func TestSPCanProducePostLogoutResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2015, time.December, 1, 1, 31, 21, 0, time.UTC))
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	form, err := spPostLogoutResponse(context.Background(), &s, "id-d40c15c104b52691eccf0a2a5c8a15595be75423", "relayState")
	assert.NoError(t, err)
	golden.Assert(t, string(form), "sp/logout_response_post.html")
}

func TestSPCanProduceRedirectLogoutResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2015, time.December, 1, 1, 31, 21, 123456789, time.UTC))
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	redirectURL, err := spRedirectLogoutResponse(context.Background(), &s, "id-d40c15c104b52691eccf0a2a5c8a15595be75423", "relayState")
	assert.NoError(t, err)

	decodedResponse, err := testsaml.ParseRedirectResponse(redirectURL)
	assert.NoError(t, err)
	golden.Assert(t, string(decodedResponse), "sp/logout_response_redirect.xml")
}

func TestSPCanHandleOneloginResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2016, time.January, 5, 17, 53, 12, 0, time.UTC))

	SamlResponse := golden.Get(t, "responses/onelogin/response.b64")
	test.IDPMetadata = golden.Get(t, "responses/onelogin/idp_metadata.xml")

	s := test.serviceProvider(t, test.IDPMetadata, "https://29ee6d2e.ngrok.io/saml/metadata", "https://29ee6d2e.ngrok.io/saml/acs")
	spConfig(&s).SignatureMethods = sha1SignatureFixtureMethods
	spConfig(&s).DigestMethods = sha1DigestFixtureMethods

	req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
	req.PostForm.Set("SAMLResponse", string(SamlResponse))
	assertion, err := s.ParseResponse(&req, []string{"id-d40c15c104b52691eccf0a2a5c8a15595be75423"})
	assert.NoError(t, err)

	assert.Equal(t, "ross@kndr.org", assertion.Assertion().Subject.NameID.Value)
	assert.Equal(t, []saml.Attribute{
		{
			Name:       "User.email",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "ross@kndr.org",
				},
			},
		},
		{
			Name:       "memberOf",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "",
				},
			},
		},
		{
			Name:       "User.LastName",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "Kinder",
				},
			},
		},
		{
			Name:       "PersonImmutableID",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "",
				},
			},
		},
		{
			Name:       "User.FirstName",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "Ross",
				},
			},
		},
	},
		assertion.Assertion().AttributeStatements[0].Attributes)
}

func TestSPCanHandleOktaSignedResponseEncryptedAssertion(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2020, time.March, 3, 19, 24, 28, 0, time.UTC))
	SamlResponse := golden.Get(t, "responses/okta/signed_response_encrypted_assertion_response.b64")
	test.IDPMetadata = golden.Get(t, "responses/okta/idp_metadata.xml")
	s := test.serviceProvider(t, test.IDPMetadata, "http://localhost:8000/saml/metadata", "http://localhost:8000/saml/acs")

	req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
	req.PostForm.Set("SAMLResponse", string(SamlResponse))
	assertion, err := s.ParseResponse(&req, []string{"id-a7364d1e4432aa9085a7a8bd824ea2fa8fa8f684"})
	assert.NoError(t, err)

	assert.Equal(t, "testuser@testrsc.com", assertion.Assertion().Subject.NameID.Value)
	assert.Equal(t, []saml.Attribute{
		{
			Name:       "Username",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "FixedValue",
				},
			},
		},
	}, assertion.Assertion().AttributeStatements[0].Attributes)
}

func TestSPRefusesOktaResponseEncryptedSignedAssertion(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2020, time.March, 3, 19, 31, 55, 0, time.UTC))
	SamlResponse := golden.Get(t, "responses/okta/encrypted_signed_assertion_response.b64")
	test.IDPMetadata = golden.Get(t, "responses/okta/idp_metadata.xml")

	s := test.serviceProvider(t, test.IDPMetadata, "http://localhost:8000/saml/metadata", "http://localhost:8000/saml/acs")

	for _, content := range [][]string{nil, {"http://www.w3.org/2001/04/xmlenc#aes256-cbc"}} {
		spConfig(&s).ContentEncryptionMethods = content

		req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
		req.PostForm.Set("SAMLResponse", string(SamlResponse))
		assertion, err := s.ParseResponse(&req, []string{"id-6d976cdde8e76df5df0a8ff58148fc0b7ec6796d"})
		require.Error(t, err)
		assert.Nil(t, assertion)
		assert.ErrorContains(t, privateError(err), "not covered by a verified signature")
	}
}

func TestSPCanHandleOktaResponseEncryptedAssertionBothSigned(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2020, time.March, 3, 19, 40, 54, 0, time.UTC))
	SamlResponse := golden.Get(t, "responses/okta/encrypted_assertion_both_signed_response.b64")
	test.IDPMetadata = golden.Get(t, "responses/okta/idp_metadata.xml")

	s := test.serviceProvider(t, test.IDPMetadata, "http://localhost:8000/saml/metadata", "http://localhost:8000/saml/acs")

	req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
	req.PostForm.Set("SAMLResponse", string(SamlResponse))
	assertion, err := s.ParseResponse(&req, []string{"id-953d4cab69ff475c5901d12e585b0bb15a7b85fe"})
	assert.NoError(t, err)

	assert.Equal(t, "testuser@testrsc.com", assertion.Assertion().Subject.NameID.Value)
	assert.Equal(t, []saml.Attribute{
		{
			Name:       "Username",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "FixedValue",
				},
			},
		},
	}, assertion.Assertion().AttributeStatements[0].Attributes)
}

func TestSPCanHandlePlaintextResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2016, time.January, 5, 16, 55, 39, 0, time.UTC))
	SamlResponse := golden.Get(t, "responses/google/response.b64")
	test.IDPMetadata = golden.Get(t, "responses/google/idp_metadata.xml")

	s := test.serviceProvider(t, test.IDPMetadata, "https://29ee6d2e.ngrok.io/saml/metadata", "https://29ee6d2e.ngrok.io/saml/acs")

	req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
	req.PostForm.Set("SAMLResponse", string(SamlResponse))
	assertion, err := s.ParseResponse(&req, []string{"id-fd419a5ab0472645427f8e07d87a3a5dd0b2e9a6"})
	assert.NoError(t, err)

	assert.Equal(t, "ross@octolabs.io", assertion.Assertion().Subject.NameID.Value)
	assert.Equal(t, []saml.Attribute{
		{
			Name:   "phone",
			Values: nil,
		},
		{
			Name:   "address",
			Values: nil,
		},
		{
			Name:   "jobTitle",
			Values: nil,
		},
		{
			Name: "firstName",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:anyType",
					Value: "Ross",
				},
			},
		},
		{
			Name: "lastName",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:anyType",
					Value: "Kinder",
				},
			},
		},
	}, assertion.Assertion().AttributeStatements[0].Attributes)
}

func TestSPRejectsInjectedComment(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2016, time.January, 5, 16, 55, 39, 0, time.UTC))

	SamlResponse := golden.Get(t, "responses/google/response.b64")
	test.IDPMetadata = golden.Get(t, "responses/google/idp_metadata.xml")

	s := test.serviceProvider(t, test.IDPMetadata, "https://29ee6d2e.ngrok.io/saml/metadata", "https://29ee6d2e.ngrok.io/saml/acs")
	spStore(&s).ReplayStore = acceptingReplayStore{}

	{
		req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
		req.PostForm.Set("SAMLResponse", string(SamlResponse))
		assertion, err := s.ParseResponse(&req, []string{"id-fd419a5ab0472645427f8e07d87a3a5dd0b2e9a6"})
		assert.NoError(t, err)
		assert.Equal(t, "ross@octolabs.io", assertion.Assertion().Subject.NameID.Value)
	}

	{
		x, _ := base64.StdEncoding.DecodeString(string(SamlResponse))
		y := strings.Replace(string(x), "ross@octolabs.io", "ross@<!-- and a comment -->octolabs.io", 1)
		SamlResponse = []byte(base64.StdEncoding.EncodeToString([]byte(y)))

		req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
		req.PostForm.Set("SAMLResponse", string(SamlResponse))

		assertion, err := s.ParseResponse(&req, []string{"id-fd419a5ab0472645427f8e07d87a3a5dd0b2e9a6"})
		if err == nil {
			assert.Equal(t, "ross@octolabs.io",
				assertion.Assertion().Subject.NameID.Value)
		}
	}

	{
		x, _ := base64.StdEncoding.DecodeString(string(SamlResponse))
		y := strings.Replace(string(x), "ross@<!-- and a comment -->octolabs.io", "ross@octolabs.io<!-- and a comment -->.example.com", 1)
		SamlResponse = []byte(base64.StdEncoding.EncodeToString([]byte(y)))

		req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
		req.PostForm.Set("SAMLResponse", string(SamlResponse))
		_, err := s.ParseResponse(&req, []string{"id-fd419a5ab0472645427f8e07d87a3a5dd0b2e9a6"})
		assert.NotNil(t, err)

		realErr := privateError(err)
		assert.EqualError(t, realErr,
			"cannot validate signature on Response: Signature could not be verified")
	}
}

func TestSPCanParseResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.CapturedSamlResponse))
	_, err := s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	require.Error(t, err)
	assert.ErrorContains(t, privateError(err), "not covered by a verified signature")

	req = http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	assertion, err := s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.NoError(t, err)

	assert.Equal(t, []saml.Attribute{
		{
			FriendlyName: "uid",
			Name:         "urn:oid:0.9.2342.19200300.100.1.1",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "myself",
				},
			},
		},
		{
			FriendlyName: "eduPersonAffiliation",
			Name:         "urn:oid:1.3.6.1.4.1.5923.1.1.1.1",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "Member",
				},
				{
					Type:  "xs:string",
					Value: "Staff",
				},
			},
		},
		{
			FriendlyName: "eduPersonPrincipalName",
			Name:         "urn:oid:1.3.6.1.4.1.5923.1.1.1.6",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "myself@testshib.org",
				},
			},
		},
		{
			FriendlyName: "sn",
			Name:         "urn:oid:2.5.4.4",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "And I",
				},
			},
		},
		{
			FriendlyName: "eduPersonScopedAffiliation",
			Name:         "urn:oid:1.3.6.1.4.1.5923.1.1.1.9",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "Member@testshib.org",
				},
				{
					Type:  "xs:string",
					Value: "Staff@testshib.org",
				},
			},
		},
		{
			FriendlyName: "givenName",
			Name:         "urn:oid:2.5.4.42",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "Me Myself",
				},
			},
		},
		{
			FriendlyName: "eduPersonEntitlement",
			Name:         "urn:oid:1.3.6.1.4.1.5923.1.1.1.7",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "urn:mace:dir:entitlement:common-lib-terms",
				},
			},
		},
		{
			FriendlyName: "cn",
			Name:         "urn:oid:2.5.4.3",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "Me Myself And I",
				},
			},
		},
		{
			FriendlyName: "eduPersonTargetedID",
			Name:         "urn:oid:1.3.6.1.4.1.5923.1.1.1.10",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []saml.AttributeValue{
				{
					NameID: &saml.NameID{Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", NameQualifier: "https://idp.testshib.org/idp/shibboleth", SPNameQualifier: "https://15661444.ngrok.io/saml2/metadata", Value: "8F+M9ovyaYNwCId0pVkVsnZYRDo="},
				},
			},
		},
		{
			FriendlyName: "telephoneNumber",
			Name:         "urn:oid:2.5.4.20",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "555-5555",
				},
			},
		},
	}, assertion.Assertion().AttributeStatements[0].Attributes)
}

func TestSPCanProcessResponseWithoutDestination(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}

	test.replaceDestination("")
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	_, err := s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.NoError(t, err)
}

func TestServiceProviderMismatchedDestinationsWithSignaturePresent(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
	spConfig(&s).AcsURL = mustParseURL("https://wrong/saml2/acs")
	bytes, _ := test.responseDom(t).WriteToBytes()
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(bytes))
	_, err := s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.EqualError(t, privateError(err),
		"`Destination` does not match requested URL or AcsURL (destination \"https://15661444.ngrok.io/saml2/acs\", requested \"https://wrong/saml2/acs\", acs \"https://wrong/saml2/acs\")")
}

func TestDestinationMatchesCurrentUrlButNotAcsUrlWithSignaturePresent(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	currentURL := mustParseURL("https://15661444.ngrok.io/saml2/acs?current=true")
	req := http.Request{PostForm: url.Values{}, URL: &currentURL}
	bytes, _ := overrideDestinationFromDocument(test.responseDom(t), "https://15661444.ngrok.io/saml2/acs?current=true").WriteToBytes()
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(bytes))

	assertion, err := s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	if err != nil {
		t.Logf("%s", privateError(err))
	}

	assert.NoError(t, err)
	assert.Equal(t, "_41bd295976dadd70e1480f318e772841", assertion.Assertion().Subject.NameID.Value)
}

func TestDestinationMatchesAcsUrlButNotCurrentUrlWithSignaturePresent(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	currentURL := mustParseURL("https://15661444.ngrok.io/saml2/acs?query=param")
	req := http.Request{PostForm: url.Values{}, URL: &currentURL}
	bytes, _ := test.responseDom(t).WriteToBytes()
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(bytes))

	assertion, err := s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	if err != nil {
		t.Logf("%s", privateError(err))
	}

	assert.NoError(t, err)
	assert.Equal(t, "_41bd295976dadd70e1480f318e772841", assertion.Assertion().Subject.NameID.Value)
}

func TestSPMismatchedDestinationsWithNoSignaturePresent(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}

	test.replaceDestination("https://wrong/saml2/acs")
	bytes, _ := test.responseDom(t).WriteToBytes()
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(bytes))
	_, err := s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.EqualError(t, privateError(err),
		"`Destination` does not match requested URL or AcsURL (destination \"https://wrong/saml2/acs\", requested \"https://15661444.ngrok.io/saml2/acs\", acs \"https://15661444.ngrok.io/saml2/acs\")")
}

func TestSPInvalidAssertions(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	var assertionBuf []byte
	{
		doc := etree.NewDocument()
		assert.NoError(t, doc.ReadFromBytes(test.SamlResponse))
		encryptedEL := doc.Root().FindElement("//EncryptedAssertion")
		assertionEl, err := spDecryptElement(context.Background(), &s, encryptedEL)
		assert.NoError(t, err)

		doc = etree.NewDocument()
		doc.SetRoot(assertionEl)
		assertionBuf, err = doc.WriteToBytes()
		assert.NoError(t, err)
	}

	assertion := saml.Assertion{}
	err := xml.Unmarshal(assertionBuf, &assertion)
	assert.NoError(t, err)

	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow().Add(time.Hour))
	assert.EqualError(t, err, "assertion expired at 2015-12-01 01:57:51.375 +0000 UTC")

	assertion.Issuer.Value = "bob"
	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
	assert.EqualError(t, err, "issuer is not \"https://idp.testshib.org/idp/shibboleth\"")

	assertion = saml.Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Subject.NameID.NameQualifier = "bob"
	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
	assert.NoError(t, err)

	assertion = saml.Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Subject.NameID.SPNameQualifier = "bob"
	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
	assert.NoError(t, err)

	assertion = saml.Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	err = s.validateAssertion(context.Background(), &assertion, []string{"any request id"}, testNow())
	assert.EqualError(t, err, "assertion SubjectConfirmation one of the possible request IDs ([any request id])")

	assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData.Recipient = "wrong/acs/url"
	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
	assert.EqualError(t, err, "assertion SubjectConfirmation Recipient is not https://15661444.ngrok.io/saml2/acs")

	assertion = saml.Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData.NotOnOrAfter = saml.RelaxedTime{Time: testNow().Add(-1 * time.Hour)}
	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
	assert.EqualError(t, err, "assertion SubjectConfirmationData is expired")

	assertion = saml.Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Conditions.NotBefore = saml.RelaxedTime{Time: testNow().Add(time.Hour)}
	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
	assert.EqualError(t, err, "assertion Conditions is not yet valid")

	assertion = saml.Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Conditions.NotOnOrAfter = saml.RelaxedTime{Time: testNow().Add(-1 * time.Hour)}
	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
	assert.EqualError(t, err, "assertion Conditions is expired")

	assertion = saml.Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Conditions.AudienceRestrictions[0].Audiences[0].Value = "not/our/metadata/url"
	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
	assert.EqualError(t, err, "assertion Conditions AudienceRestriction does not contain \"https://15661444.ngrok.io/saml2/metadata\"")

	assertion = saml.Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Conditions.AudienceRestrictions = []saml.AudienceRestriction{}
	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
	assert.EqualError(t, err, "assertion Conditions does not contain an AudienceRestriction")
}

func TestSPValidateRequestIDAllowIDPInitiated(t *testing.T) {
	testCases := []struct {
		name                   string
		haveAllowIDPInitiated  bool
		haveValidateRequestID  func(response saml.Response, possibleRequestIDs []string) error
		haveInResponseTo       string
		havePossibleRequestIDs []string
		expected               string
	}{
		{
			name:                   "Unsolicited",
			haveAllowIDPInitiated:  true,
			haveInResponseTo:       "",
			havePossibleRequestIDs: []string{""},
		},
		{
			name:                   "UnsolicitedWithoutPossibleRequestIDs",
			haveAllowIDPInitiated:  true,
			haveInResponseTo:       "",
			havePossibleRequestIDs: nil,
		},
		{
			name:                   "Solicited",
			haveAllowIDPInitiated:  true,
			haveInResponseTo:       "id-expected",
			havePossibleRequestIDs: []string{"", "id-expected"},
		},
		{
			name:                   "SolicitedForAnotherRequest",
			haveAllowIDPInitiated:  true,
			haveInResponseTo:       "id-other",
			havePossibleRequestIDs: []string{"", "id-expected"},
			expected:               "`InResponseTo` does not match any of the possible request IDs (expected [ id-expected])",
		},
		{
			name:                  "SolicitedForAnotherRequestWithValidateRequestID",
			haveAllowIDPInitiated: true,
			haveValidateRequestID: func(saml.Response, []string) error {
				return nil
			},
			haveInResponseTo:       "id-other",
			havePossibleRequestIDs: []string{"", "id-expected"},
		},
		{
			name:                   "UnsolicitedWhenNotAllowed",
			haveAllowIDPInitiated:  false,
			haveInResponseTo:       "",
			havePossibleRequestIDs: []string{"id-expected"},
			expected:               "`InResponseTo` does not match any of the possible request IDs (expected [id-expected])",
		},
		{
			name:                   "SolicitedWhenNotAllowed",
			haveAllowIDPInitiated:  false,
			haveInResponseTo:       "id-expected",
			havePossibleRequestIDs: []string{"id-expected"},
		},
		{
			name:                   "SolicitedForAnotherRequestWhenNotAllowed",
			haveAllowIDPInitiated:  false,
			haveInResponseTo:       "id-other",
			havePossibleRequestIDs: []string{"id-expected"},
			expected:               "`InResponseTo` does not match any of the possible request IDs (expected [id-expected])",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := Provider{Store: &Store{}, Config: &Config{
				Clock:             testClock{},
				AllowIDPInitiated: tc.haveAllowIDPInitiated,
				ValidateRequestID: tc.haveValidateRequestID,
			}}

			err := s.validateRequestID(context.Background(), saml.Response{InResponseTo: tc.haveInResponseTo}, tc.havePossibleRequestIDs)
			if tc.expected != "" {
				assert.EqualError(t, err, tc.expected)
				return
			}

			assert.NoError(t, err)
		})
	}
}

func TestSPValidateAssertionInResponseToAllowIDPInitiated(t *testing.T) {
	testCases := []struct {
		name                   string
		haveAllowIDPInitiated  bool
		haveInResponseTo       string
		havePossibleRequestIDs []string
		expected               string
	}{
		{
			name:                   "Unsolicited",
			haveAllowIDPInitiated:  true,
			haveInResponseTo:       "",
			havePossibleRequestIDs: []string{""},
		},
		{
			name:                   "UnsolicitedWithoutPossibleRequestIDs",
			haveAllowIDPInitiated:  true,
			haveInResponseTo:       "",
			havePossibleRequestIDs: nil,
		},
		{
			name:                   "Solicited",
			haveAllowIDPInitiated:  true,
			haveInResponseTo:       "id-expected",
			havePossibleRequestIDs: []string{"", "id-expected"},
		},
		{
			name:                   "SolicitedForAnotherRequest",
			haveAllowIDPInitiated:  true,
			haveInResponseTo:       "id-other",
			havePossibleRequestIDs: []string{"", "id-expected"},
			expected:               "assertion SubjectConfirmation one of the possible request IDs ([ id-expected])",
		},
		{
			name:                   "UnsolicitedWhenNotAllowed",
			haveAllowIDPInitiated:  false,
			haveInResponseTo:       "",
			havePossibleRequestIDs: []string{"id-expected"},
			expected:               "assertion SubjectConfirmation one of the possible request IDs ([id-expected])",
		},
		{
			name:                   "SolicitedWhenNotAllowed",
			haveAllowIDPInitiated:  false,
			haveInResponseTo:       "id-expected",
			havePossibleRequestIDs: []string{"id-expected"},
		},
		{
			name:                   "SolicitedForAnotherRequestWhenNotAllowed",
			haveAllowIDPInitiated:  false,
			haveInResponseTo:       "id-other",
			havePossibleRequestIDs: []string{"id-expected"},
			expected:               "assertion SubjectConfirmation one of the possible request IDs ([id-expected])",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewServiceProviderTest(t)
			s := Provider{Store: &Store{
				IDPMetadata: &saml.EntityDescriptor{},
			}, Config: &Config{
				Clock:             testClock{},
				Key:               test.Key,
				Certificate:       test.Certificate,
				MetadataURL:       mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
				AcsURL:            mustParseURL("https://15661444.ngrok.io/saml2/acs"),
				AllowIDPInitiated: tc.haveAllowIDPInitiated,
			}}
			require.NoError(t, xml.Unmarshal(test.IDPMetadata, &spStore(&s).IDPMetadata))

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromBytes(test.SamlResponse))
			assertionEl, err := spDecryptElement(context.Background(), &s, doc.Root().FindElement("//EncryptedAssertion"))
			require.NoError(t, err)

			doc = etree.NewDocument()
			doc.SetRoot(assertionEl)
			assertionBuf, err := doc.WriteToBytes()
			require.NoError(t, err)

			assertion := saml.Assertion{}
			require.NoError(t, xml.Unmarshal(assertionBuf, &assertion))
			assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData.InResponseTo = tc.haveInResponseTo

			err = s.validateAssertion(context.Background(), &assertion, tc.havePossibleRequestIDs, testNow())
			if tc.expected != "" {
				assert.EqualError(t, err, tc.expected)
				return
			}

			assert.NoError(t, err)
		})
	}
}

func TestSPValidateAudienceRestriction(t *testing.T) {
	testCases := []struct {
		name                            string
		haveAudiences                   string
		haveValidateAudienceRestriction func(assertion *saml.Assertion) error
		expected                        string
	}{
		{
			name:          "Ours",
			haveAudiences: `<saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction>`,
		},
		{
			name:          "OursFirstOfTwo",
			haveAudiences: `<saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience><saml:Audience>https://other.example.com/</saml:Audience></saml:AudienceRestriction>`,
		},
		{
			name:          "OursSecondOfTwo",
			haveAudiences: `<saml:AudienceRestriction><saml:Audience>https://other.example.com/</saml:Audience><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction>`,
		},
		{
			name:          "OursInEveryRestriction",
			haveAudiences: `<saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction><saml:AudienceRestriction><saml:Audience>https://other.example.com/</saml:Audience><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction>`,
		},
		{
			name:          "Other",
			haveAudiences: `<saml:AudienceRestriction><saml:Audience>https://other.example.com/</saml:Audience></saml:AudienceRestriction>`,
			expected:      "assertion Conditions AudienceRestriction does not contain \"https://sp.example.com/saml2/metadata\"",
		},
		{
			name:          "OursThenOtherRestriction",
			haveAudiences: `<saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction><saml:AudienceRestriction><saml:Audience>https://other.example.com/</saml:Audience></saml:AudienceRestriction>`,
			expected:      "assertion Conditions AudienceRestriction does not contain \"https://sp.example.com/saml2/metadata\"",
		},
		{
			name:          "OtherThenOursRestriction",
			haveAudiences: `<saml:AudienceRestriction><saml:Audience>https://other.example.com/</saml:Audience></saml:AudienceRestriction><saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction>`,
			expected:      "assertion Conditions AudienceRestriction does not contain \"https://sp.example.com/saml2/metadata\"",
		},
		{
			name:          "EmptyRestriction",
			haveAudiences: `<saml:AudienceRestriction></saml:AudienceRestriction>`,
			expected:      "assertion Conditions AudienceRestriction does not contain \"https://sp.example.com/saml2/metadata\"",
		},
		{
			name:          "NoRestriction",
			haveAudiences: ``,
			expected:      "assertion Conditions does not contain an AudienceRestriction",
		},
		{
			name:          "NoRestrictionWithValidateAudienceRestriction",
			haveAudiences: ``,
			haveValidateAudienceRestriction: func(*saml.Assertion) error {
				return nil
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := Provider{Store: &Store{}, Config: &Config{
				Clock:                       testClock{},
				MetadataURL:                 mustParseURL("https://sp.example.com/saml2/metadata"),
				ValidateAudienceRestriction: tc.haveValidateAudienceRestriction,
			}}

			conditions := &saml.Conditions{}
			require.NoError(t, xml.Unmarshal([]byte(`<saml:Conditions xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">`+tc.haveAudiences+`</saml:Conditions>`), conditions))

			err := s.validateAudienceRestriction(context.Background(), &saml.Assertion{Conditions: conditions})
			if tc.expected != "" {
				assert.EqualError(t, err, tc.expected)
				return
			}

			assert.NoError(t, err)
		})
	}
}

func TestSPValidateAssertionWithoutConditions(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(assertion *saml.Assertion) error
		expected string
	}{
		{
			name:     "Default",
			expected: "assertion Conditions does not contain an AudienceRestriction",
		},
		{
			name: "WithValidateAudienceRestriction",
			have: func(*saml.Assertion) error {
				return nil
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewServiceProviderTest(t)
			s := Provider{Store: &Store{
				IDPMetadata: &saml.EntityDescriptor{},
			}, Config: &Config{
				Clock:                       testClock{},
				Key:                         test.Key,
				Certificate:                 test.Certificate,
				MetadataURL:                 mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
				AcsURL:                      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
				ValidateAudienceRestriction: tc.have,
			}}
			require.NoError(t, xml.Unmarshal(test.IDPMetadata, &spStore(&s).IDPMetadata))

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromBytes(test.SamlResponse))
			assertionEl, err := spDecryptElement(context.Background(), &s, doc.Root().FindElement("//EncryptedAssertion"))
			require.NoError(t, err)

			doc = etree.NewDocument()
			doc.SetRoot(assertionEl)
			assertionBuf, err := doc.WriteToBytes()
			require.NoError(t, err)

			assertion := saml.Assertion{}
			require.NoError(t, xml.Unmarshal(assertionBuf, &assertion))
			assertion.Conditions = nil

			err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
			if tc.expected != "" {
				assert.EqualError(t, err, tc.expected)
				return
			}

			assert.NoError(t, err)
		})
	}
}

func TestSPValidateAssertionSubjectConfirmations(t *testing.T) {
	const (
		cm        = "urn:oasis:names:tc:SAML:2.0:cm:"
		recipient = "https://15661444.ngrok.io/saml2/acs"
		requestID = "id-9e61753d64e928af5a7a341a97f420c9"
	)

	confirmation := func(method, recipient string) saml.SubjectConfirmation {
		return saml.SubjectConfirmation{
			Method: method,
			SubjectConfirmationData: &saml.SubjectConfirmationData{
				NotOnOrAfter: saml.RelaxedTime{Time: testNow().Add(time.Minute)},
				Recipient:    recipient,
				InResponseTo: requestID,
			},
		}
	}

	expired := func() saml.SubjectConfirmation {
		c := confirmation(cm+"bearer", recipient)
		c.SubjectConfirmationData.NotOnOrAfter = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}

		return c
	}
	otherRequest := func() saml.SubjectConfirmation {
		c := confirmation(cm+"bearer", recipient)
		c.SubjectConfirmationData.InResponseTo = "id-other"

		return c
	}

	testCases := []struct {
		name     string
		have     func(subject *saml.Subject) *saml.Subject
		expected string
	}{
		{
			name: "Bearer",
			have: func(subject *saml.Subject) *saml.Subject {
				return subject
			},
		},
		{
			name: "BearerAndHolderOfKeyForAnotherRecipient",
			have: func(subject *saml.Subject) *saml.Subject {
				subject.SubjectConfirmations = []saml.SubjectConfirmation{
					confirmation(cm+"bearer", recipient),
					confirmation(cm+"holder-of-key", "https://other.example.com/acs"),
				}

				return subject
			},
		},
		{
			name: "BearerForAnotherRecipientThenOurs",
			have: func(subject *saml.Subject) *saml.Subject {
				subject.SubjectConfirmations = []saml.SubjectConfirmation{
					confirmation(cm+"bearer", "https://other.example.com/acs"),
					confirmation(cm+"bearer", recipient),
				}

				return subject
			},
		},
		{
			name: "BearerForOtherRecipients",
			have: func(subject *saml.Subject) *saml.Subject {
				subject.SubjectConfirmations = []saml.SubjectConfirmation{
					confirmation(cm+"bearer", "https://other.example.com/acs"),
					confirmation(cm+"bearer", "https://another.example.com/acs"),
				}

				return subject
			},
			expected: "assertion SubjectConfirmation Recipient is not https://15661444.ngrok.io/saml2/acs",
		},
		{
			name: "ExpiredBearerThenValid",
			have: func(subject *saml.Subject) *saml.Subject {
				subject.SubjectConfirmations = []saml.SubjectConfirmation{expired(), confirmation(cm+"bearer", recipient)}
				return subject
			},
		},
		{
			name: "BearerForAnotherRequestThenValid",
			have: func(subject *saml.Subject) *saml.Subject {
				subject.SubjectConfirmations = []saml.SubjectConfirmation{otherRequest(), confirmation(cm+"bearer", recipient)}
				return subject
			},
		},
		{
			name: "ExpiredBearers",
			have: func(subject *saml.Subject) *saml.Subject {
				subject.SubjectConfirmations = []saml.SubjectConfirmation{expired(), expired()}
				return subject
			},
			expected: "assertion SubjectConfirmationData is expired",
		},
		{
			name: "BearersFailingForDifferentReasons",
			have: func(subject *saml.Subject) *saml.Subject {
				subject.SubjectConfirmations = []saml.SubjectConfirmation{expired(), otherRequest(), expired()}
				return subject
			},
			expected: "assertion SubjectConfirmationData is expired; assertion SubjectConfirmation one of the possible request IDs ([id-9e61753d64e928af5a7a341a97f420c9])",
		},
		{
			name: "HolderOfKeyOnly",
			have: func(subject *saml.Subject) *saml.Subject {
				subject.SubjectConfirmations = []saml.SubjectConfirmation{
					confirmation(cm+"holder-of-key", recipient),
				}

				return subject
			},
			expected: "assertion Subject does not contain a bearer SubjectConfirmation",
		},
		{
			name: "NoSubjectConfirmations",
			have: func(subject *saml.Subject) *saml.Subject {
				subject.SubjectConfirmations = nil
				return subject
			},
			expected: "assertion Subject does not contain a bearer SubjectConfirmation",
		},
		{
			name: "NoSubject",
			have: func(*saml.Subject) *saml.Subject {
				return nil
			},
			expected: "assertion Subject does not contain a bearer SubjectConfirmation",
		},
		{
			name: "BearerWithoutSubjectConfirmationData",
			have: func(subject *saml.Subject) *saml.Subject {
				subject.SubjectConfirmations = []saml.SubjectConfirmation{
					{Method: cm + "bearer"},
				}

				return subject
			},
			expected: "assertion SubjectConfirmation does not contain SubjectConfirmationData",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s, assertion := newTestAssertion(t)
			assertion.Subject = tc.have(assertion.Subject)

			err := s.validateAssertion(context.Background(), assertion, []string{requestID}, testNow())
			if tc.expected != "" {
				assert.EqualError(t, err, tc.expected)
				return
			}

			assert.NoError(t, err)
		})
	}
}

func TestXswPermutationsAreRejected(t *testing.T) {
	onelogin := xswPermutation{
		metadata:  "responses/onelogin/idp_metadata.xml",
		now:       time.Date(2016, time.January, 5, 17, 53, 12, 0, time.UTC),
		base:      "https://29ee6d2e.ngrok.io/saml",
		requestID: "id-d40c15c104b52691eccf0a2a5c8a15595be75423",
	}
	signedAssertions := xswPermutation{
		metadata:  "responses/onelogin/signed_assertion_idp_metadata.xml",
		now:       time.Date(2014, time.July, 17, 1, 2, 59, 0, time.UTC),
		requestID: "ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685",
	}

	testCases := []struct {
		name               string
		haveFrom           xswPermutation
		haveIgnoreValidity bool
		expected           string
	}{
		{"One", onelogin, false, "cannot validate signature on Response: Invalid Signature: the signature has no Reference to \"#_evil_response_ID\""},
		{"Two", onelogin, false, "cannot validate signature on Response: Invalid Signature: the signature has no Reference to \"#_evil_response_ID\""},
		{"Three", signedAssertions, false, "an unsigned Response must contain exactly one Assertion or EncryptedAssertion, not 2"},
		{"Four", signedAssertions, false, "signature element not present"},
		{"Five", signedAssertions, false, "an unsigned Response must contain exactly one Assertion or EncryptedAssertion, not 2"},
		{"Six", signedAssertions, false, "cannot validate signature on Assertion: Invalid Signature: the signature has no Reference to \"#_evil_assertion_ID\""},
		{"Seven", signedAssertions, true, "cannot validate signature on Assertion: crypto/rsa: verification error"},
		{"Eight", signedAssertions, true, "cannot validate signature on Assertion: Invalid Signature: the signature has an Object"},
		{"Nine", signedAssertions, false, "cannot validate signature on Assertion: Invalid Signature: the signature has no Reference to \"#spoofed_assertion_id\""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewServiceProviderTest(t)
			setTestNow(t, tc.haveFrom.now)

			metadataURL, acsURL := "http://sp.example.com/demo1/metadata.php", "http://sp.example.com/demo1/index.php?acs"
			if tc.haveFrom.base != "" {
				metadataURL, acsURL = tc.haveFrom.base+"/metadata", tc.haveFrom.base+"/acs"
			}

			s := test.serviceProvider(t, golden.Get(t, tc.haveFrom.metadata), metadataURL, acsURL)
			spConfig(&s).SignatureMethods = sha1SignatureFixtureMethods
			spConfig(&s).DigestMethods = sha1DigestFixtureMethods
			spConfig(&s).IgnoreSigningCertificateValidityPeriod = tc.haveIgnoreValidity

			req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
			req.PostForm.Set("SAMLResponse", string(golden.Get(t, "xsw/"+strings.ToLower(tc.name)+".b64")))
			_, err := s.ParseResponse(&req, []string{tc.haveFrom.requestID})
			assert.EqualError(t, privateError(err), tc.expected)
		})
	}
}

func TestSPRealWorldKeyInfoHasRSAPublicKeyNotX509Cert(t *testing.T) {
	idpMetadata := golden.Get(t, "responses/secureworks/idp_metadata.xml")
	respStr := golden.Get(t, "responses/secureworks/rsa_key_value_response.xml")
	setTestNow(t, time.Date(2017, time.April, 21, 13, 12, 51, 0, time.UTC))
	test := &ServiceProviderTest{Key: mustParsePrivateKey(golden.Get(t, "keys/sp_2017_key.pem")).(*rsa.PrivateKey), Certificate: mustParseCertificate(golden.Get(t, "keys/sp_2017_cert.pem"))}
	s := test.serviceProvider(t, idpMetadata, "https://preview.docrocket-ross.test.octolabs.io/saml/metadata", "https://preview.docrocket-ross.test.octolabs.io/saml/acs")
	spConfig(&s).SignatureMethods = sha1SignatureFixtureMethods
	spConfig(&s).DigestMethods = sha1DigestFixtureMethods

	req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(respStr))

	_, err := s.ParseResponse(&req, []string{"id-3992f74e652d89c3cf1efd6c7e472abaac9bc917"})
	if err != nil {
		assert.NoError(t, privateError(err))
	}

	assert.NoError(t, err)
}

func TestSPRealWorldAssertionSignedNotResponse(t *testing.T) {
	idpMetadata := golden.Get(t, "responses/secureworks/idp_metadata.xml")
	respStr := golden.Get(t, "responses/secureworks/signed_assertion_response.xml")

	setTestNow(t, time.Date(2017, time.April, 21, 13, 12, 51, 0, time.UTC))

	test := &ServiceProviderTest{Key: mustParsePrivateKey(golden.Get(t, "keys/sp_2017_key.pem")).(*rsa.PrivateKey), Certificate: mustParseCertificate(golden.Get(t, "keys/sp_2017_cert.pem"))}
	s := test.serviceProvider(t, idpMetadata, "https://preview.docrocket-ross.test.octolabs.io/saml/metadata", "https://preview.docrocket-ross.test.octolabs.io/saml/acs")
	spConfig(&s).SignatureMethods = sha1SignatureFixtureMethods
	spConfig(&s).DigestMethods = sha1DigestFixtureMethods

	req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(respStr))

	_, err := s.ParseResponse(&req, []string{"id-3992f74e652d89c3cf1efd6c7e472abaac9bc917"})
	if err != nil {
		assert.NoError(t, privateError(err))
	}

	assert.NoError(t, err)
}

func TestServiceProviderCanHandleSignedAssertionsResponse(t *testing.T) {
	test := NewServiceProviderTest(t)

	setTestNow(t, time.Date(2014, time.July, 17, 1, 2, 59, 0, time.UTC))

	SamlResponse := golden.Get(t, "responses/onelogin/signed_assertion_response.b64")
	test.IDPMetadata = golden.Get(t, "responses/onelogin/signed_assertion_idp_metadata.xml")
	s := Provider{Store: &Store{
		IDPMetadata: &saml.EntityDescriptor{},
	}, Config: &Config{
		Clock:                                  testClock{},
		Key:                                    test.Key,
		Certificate:                            test.Certificate,
		MetadataURL:                            mustParseURL("http://sp.example.com/demo1/metadata.php"),
		AcsURL:                                 mustParseURL("http://sp.example.com/demo1/index.php?acs"),
		SignatureMethods:                       sha1SignatureFixtureMethods,
		DigestMethods:                          sha1DigestFixtureMethods,
		IgnoreSigningCertificateValidityPeriod: true,
	}}
	err := xml.Unmarshal(test.IDPMetadata, &spStore(&s).IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
	req.PostForm.Set("SAMLResponse", string(SamlResponse))

	assertion, err := s.ParseResponse(&req, []string{"ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685"})
	if err != nil {
		t.Logf("%s", privateError(err))
	}

	assert.NoError(t, err)

	assert.Equal(t, "_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7", assertion.Assertion().Subject.NameID.Value)
	assert.Equal(t, []saml.Attribute{
		{
			Name:       "uid",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "test",
				},
			},
		},
		{
			Name:       "mail",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "test@example.com",
				},
			},
		},
		{
			Name:       "eduPersonAffiliation",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "users",
				},
				{
					Type:  "xs:string",
					Value: "examplerole1",
				},
			},
		},
	}, assertion.Assertion().AttributeStatements[0].Attributes)
}

func TestSPResponseWithNoIssuer(t *testing.T) {
	test := NewServiceProviderTest(t)

	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}

	samlResponse := withGCMEncryptedAssertions(t, golden.Get(t, "responses/testshib/response_without_issuer.xml"), test.Key, test.Certificate)
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(samlResponse))
	_, err := s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	require.ErrorIs(t, err, saml.ErrIssuerMismatch)

	spConfig(&s).AllowMissingResponseIssuer = true

	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.NoError(t, err)
}

func TestGetArtifactBindingLocation(t *testing.T) {
	test := NewServiceProviderTest(t)
	test.IDPMetadata = golden.Get(t, "metadata/idp_samltest.xml")

	sp := Provider{Store: &Store{
		IDPMetadata: &saml.EntityDescriptor{},
	}, Config: &Config{
		Clock:       testClock{},
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:      mustParseURL("https://example.com/saml2/acs"),
	}}

	location := sp.GetArtifactBindingLocation(context.Background(), saml.SOAPBinding)
	assert.Equal(t, location, "")

	err := xml.Unmarshal(test.IDPMetadata, &spStore(&sp).IDPMetadata)
	assert.NoError(t, err)

	location = sp.GetArtifactBindingLocation(context.Background(), saml.SOAPBinding)
	assert.Equal(t, location, "https://samltest.id/idp/profile/SAML2/SOAP/ArtifactResolution")
}

func TestMakeArtifactResolveRequest(t *testing.T) {
	test := NewServiceProviderTest(t)

	sp := Provider{Store: &Store{
		IDPMetadata: &saml.EntityDescriptor{},
	}, Config: &Config{
		Clock:       testClock{},
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:      mustParseURL("https://example.com/saml2/acs"),
	}}

	req, err := sp.MakeArtifactResolveRequest(context.Background(), "https://idp.example.com/saml/artifact", "artifactId")
	assert.NoError(t, err)

	x, err := xml.Marshal(req)
	assert.NoError(t, err)
	golden.Assert(t, string(x), "sp/artifact_resolve.xml")
}

func TestMakeSignedArtifactResolveRequest(t *testing.T) {
	test := NewServiceProviderTest(t)

	sp := Provider{Store: &Store{
		IDPMetadata: &saml.EntityDescriptor{},
	}, Config: &Config{
		Clock:           testClock{},
		Key:             test.Key,
		Certificate:     test.Certificate,
		MetadataURL:     mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:          mustParseURL("https://example.com/saml2/acs"),
		SignatureMethod: dsig.RSASHA1SignatureMethod,
	}}

	req, err := sp.MakeArtifactResolveRequest(context.Background(), "https://idp.example.com/saml/artifact", "artifactId")
	assert.NoError(t, err)

	x, err := xml.Marshal(req)
	assert.NoError(t, err)
	golden.Assert(t, string(x), "sp/artifact_resolve_signed.xml")
}

func TestMakeSignedArtifactResolveRequestWithBogusSignatureMethod(t *testing.T) {
	test := NewServiceProviderTest(t)

	sp := Provider{Store: &Store{
		IDPMetadata: &saml.EntityDescriptor{},
	}, Config: &Config{
		Clock:           testClock{},
		Key:             test.Key,
		Certificate:     test.Certificate,
		MetadataURL:     mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:          mustParseURL("https://example.com/saml2/acs"),
		SignatureMethod: "bogus",
	}}

	_, err := sp.MakeArtifactResolveRequest(context.Background(), "https://idp.example.com/saml/artifact", "artifactId")
	assert.ErrorContains(t, err, "invalid signing method bogus")
}

func TestParseXMLArtifactResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2021, time.August, 17, 10, 26, 57, 0, time.UTC))

	samlResponse := golden.Get(t, "sp/artifact_response.xml")
	test.IDPMetadata = golden.Get(t, "metadata/idp_samltest.xml")

	sp := Provider{Store: &Store{
		IDPMetadata: &saml.EntityDescriptor{},
	}, Config: &Config{
		Clock:       testClock{},
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("http://localhost:8000/saml/metadata"),
		AcsURL:      mustParseURL("http://localhost:8000/saml/acs"),
	}}

	err := xml.Unmarshal(test.IDPMetadata, &spStore(&sp).IDPMetadata)
	assert.NoError(t, err)

	possibleReqIDs := []string{"id-f3c7bc7d626a4ededa6028b718e5252c6e770b94"}
	reqID := "id-218eb155248f7db7c85fe4e2709a3f17a70d09c7"

	assertion, err := sp.ParseXMLArtifactResponse(context.Background(), samlResponse, possibleReqIDs, reqID, spConfig(&sp).AcsURL)
	assert.NoError(t, err)

	x, err := xml.Marshal(assertion.Assertion())
	assert.NoError(t, err)

	golden.Assert(t, string(x), "sp/artifact_response_assertion.xml")
}

func TestParseBadXMLArtifactResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2021, time.August, 17, 10, 26, 57, 0, time.UTC))

	samlResponse := golden.Get(t, "sp/artifact_response.xml")
	test.IDPMetadata = golden.Get(t, "metadata/idp_samltest.xml")

	possibleReqIDs := []string{"id-f3c7bc7d626a4ededa6028b718e5252c6e770b94"}
	reqID := "id-218eb155248f7db7c85fe4e2709a3f17a70d09c7"

	sp := Provider{Store: &Store{
		IDPMetadata: &saml.EntityDescriptor{},
	}, Config: &Config{
		Clock:       testClock{},
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("http://localhost:8000/saml/metadata"),
		AcsURL:      mustParseURL("https://example.com/saml2/acs"),
	}}

	assertion, err := sp.ParseXMLArtifactResponse(context.Background(), samlResponse, possibleReqIDs, reqID, spConfig(&sp).AcsURL)
	assert.EqualError(t, privateError(err),
		"cannot validate signature on ArtifactResponse: cannot find any signing certificate in the IDP SSO descriptor")
	assert.Nil(t, assertion)

	err = xml.Unmarshal(test.IDPMetadata, &spStore(&sp).IDPMetadata)
	assert.NoError(t, err)

	assertion, err = sp.ParseXMLArtifactResponse(context.Background(), samlResponse, possibleReqIDs, reqID, spConfig(&sp).AcsURL)
	assert.EqualError(t, privateError(err),
		"`Destination` does not match requested URL or AcsURL (destination \"http://localhost:8000/saml/acs\", requested \"https://example.com/saml2/acs\", acs \"https://example.com/saml2/acs\")")
	assert.Nil(t, assertion)

	spConfig(&sp).AcsURL = mustParseURL("http://localhost:8000/saml/acs")

	setTestNow(t, time.Date(2022, time.August, 17, 10, 26, 57, 0, time.UTC))

	assertion, err = sp.ParseXMLArtifactResponse(context.Background(), samlResponse, possibleReqIDs, reqID, spConfig(&sp).AcsURL)
	assert.EqualError(t, privateError(err),
		"response expired at 2021-08-17 10:28:50.146 +0000 UTC")
	assert.Nil(t, assertion)

	setTestNow(t, time.Date(2039, time.August, 17, 10, 26, 57, 0, time.UTC))

	spConfig(&sp).MaxClockSkew = 20 * 365 * 24 * time.Hour

	assertion, err = sp.ParseXMLArtifactResponse(context.Background(), samlResponse, possibleReqIDs, reqID, spConfig(&sp).AcsURL)
	assert.EqualError(t, privateError(err),
		"cannot validate signature on ArtifactResponse: Cert is not valid at this time")
	assert.Nil(t, assertion)

	setTestNow(t, time.Date(2021, time.August, 17, 10, 26, 57, 0, time.UTC))

	spConfig(&sp).MaxClockSkew = 0

	wrongReqID := "id-218eb155248f7db7c85fe4e2709a3f17a70d09c8"
	assertion, err = sp.ParseXMLArtifactResponse(context.Background(), samlResponse, possibleReqIDs, wrongReqID, spConfig(&sp).AcsURL)
	assert.EqualError(t, privateError(err),
		"`InResponseTo` does not match the artifact request ID (expected id-218eb155248f7db7c85fe4e2709a3f17a70d09c8)")
	assert.Nil(t, assertion)

	wrongPossibleReqIDs := []string{"id-f3c7bc7d626a4ededa6028b718e5252c6e770b95"}
	assertion, err = sp.ParseXMLArtifactResponse(context.Background(), samlResponse, wrongPossibleReqIDs, reqID, spConfig(&sp).AcsURL)
	assert.EqualError(t, privateError(err),
		"`InResponseTo` does not match any of the possible request IDs (expected [id-f3c7bc7d626a4ededa6028b718e5252c6e770b95])")
	assert.Nil(t, assertion)

	spConfig(&sp).Key = mustParsePrivateKey(golden.Get(t, "keys/sp_2017_key.pem")).(*rsa.PrivateKey)
	assertion, err = sp.ParseXMLArtifactResponse(context.Background(), samlResponse, possibleReqIDs, reqID, spConfig(&sp).AcsURL)
	assert.EqualError(t, privateError(err),
		"failed to decrypt EncryptedAssertion: failed to decrypt key from response: certificate does not match provided key")
	assert.Nil(t, assertion)

	assertion, err = sp.ParseXMLArtifactResponse(context.Background(), []byte("<!-- no xml root -->"), possibleReqIDs, reqID, spConfig(&sp).AcsURL)
	assert.EqualError(t, privateError(err),
		"the root element is not a SOAP 1.1 Envelope")
	assert.Nil(t, assertion)

	assertion, err = sp.ParseXMLArtifactResponse(context.Background(), []byte("<invalid xml"), possibleReqIDs, reqID, spConfig(&sp).AcsURL)
	assert.EqualError(t, privateError(err),
		"the message is not well-formed XML: XML syntax error on line 1: unexpected EOF")
	assert.Nil(t, assertion)
}

func TestParseBadXMLResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2021, time.August, 17, 10, 26, 57, 0, time.UTC))

	sp := Provider{Store: &Store{
		IDPMetadata: &saml.EntityDescriptor{},
	}, Config: &Config{
		Clock:       testClock{},
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("http://localhost:8000/saml/metadata"),
		AcsURL:      mustParseURL("https://example.com/saml2/acs"),
	}}

	assertion, err := sp.ParseXMLResponse(context.Background(), []byte("<!-- no xml root -->"), []string{}, mustParseURL("http://test.com"))
	assert.EqualError(t, privateError(err),
		"invalid xml: no root")
	assert.Nil(t, assertion)

	assertion, err = sp.ParseXMLResponse(context.Background(), []byte("<invalid xml"), []string{}, mustParseURL("http://test.com"))
	assert.EqualError(t, privateError(err),
		"invalid xml: XML syntax error on line 1: unexpected EOF")
	assert.Nil(t, assertion)
}

func TestMultipleAssertions(t *testing.T) {
	idpMetadata := golden.Get(t, "responses/secureworks/idp_metadata.xml")
	respStr := golden.Get(t, "responses/secureworks/multiple_assertions_response.xml")
	setTestNow(t, time.Date(2017, time.April, 21, 13, 12, 51, 0, time.UTC))
	test := &ServiceProviderTest{Key: mustParsePrivateKey(golden.Get(t, "keys/sp_2017_key.pem")).(*rsa.PrivateKey), Certificate: mustParseCertificate(golden.Get(t, "keys/sp_2017_cert.pem"))}
	s := test.serviceProvider(t, idpMetadata, "https://preview.docrocket-ross.test.octolabs.io/saml/metadata", "https://preview.docrocket-ross.test.octolabs.io/saml/acs")
	spConfig(&s).SignatureMethods = sha1SignatureFixtureMethods
	spConfig(&s).DigestMethods = sha1DigestFixtureMethods

	req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(respStr))
	profile, err := s.ParseResponse(&req, []string{"id-3992f74e652d89c3cf1efd6c7e472abaac9bc917"})

	require.Error(t, err)
	assert.EqualError(t, privateError(err),
		"an unsigned Response must contain exactly one Assertion or EncryptedAssertion, not 2")
	assert.Nil(t, profile)
}

func TestSPRejectsMalformedResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2016, time.January, 5, 16, 55, 39, 0, time.UTC))
	SamlResponse := golden.Get(t, "responses/google/response.b64")
	test.IDPMetadata = golden.Get(t, "responses/google/idp_metadata.xml")

	s := test.serviceProvider(t, test.IDPMetadata, "https://29ee6d2e.ngrok.io/saml/metadata", "https://29ee6d2e.ngrok.io/saml/acs")

	{
		req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
		req.PostForm.Set("SAMLResponse", string(SamlResponse))
		assertion, err := s.ParseResponse(&req, []string{"id-fd419a5ab0472645427f8e07d87a3a5dd0b2e9a6"})
		assert.NoError(t, err)
		assert.Equal(t, "ross@octolabs.io", assertion.Assertion().Subject.NameID.Value)
	}

	{
		x, _ := base64.StdEncoding.DecodeString(string(SamlResponse))
		y := strings.Replace(string(x), "<saml2p:Response", "<saml2p:Response ::foo=\"bar\"", 1)
		SamlResponse = []byte(base64.StdEncoding.EncodeToString([]byte(y)))

		req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
		req.PostForm.Set("SAMLResponse", string(SamlResponse))
		assertion, err := s.ParseResponse(&req, []string{"id-fd419a5ab0472645427f8e07d87a3a5dd0b2e9a6"})
		assert.NotNil(t, err)
		assert.Nil(t, assertion)
	}
}

func TestSPInvalidResponses(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
	req.PostForm.Set("SAMLResponse", "???")
	_, err := s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.EqualError(t, privateError(err),
		"cannot parse base64: illegal base64 data at input byte 0")

	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString([]byte("<hello>World!</hello>")))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.EqualError(t, privateError(err),
		"cannot unmarshal response: expected element type <Response> but have <hello>")

	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	_, err = s.ParseResponse(&req, []string{"wrongRequestID"})
	assert.EqualError(t, privateError(err),
		"`InResponseTo` does not match any of the possible request IDs (expected [wrongRequestID])")

	setTestNow(t, time.Date(2016, time.November, 30, 20, 57, 9, 0, time.UTC))

	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.EqualError(t, privateError(err),
		"response expired at 2015-12-01 01:57:51.375 +0000 UTC")

	setTestNow(t, fixtureNow)

	spStore(&s).IDPMetadata.EntityID = "http://snakeoil.com"

	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.EqualError(t, privateError(err),
		"response Issuer does not match the IDP metadata (expected \"http://snakeoil.com\")")

	spStore(&s).IDPMetadata.EntityID = "https://idp.testshib.org/idp/shibboleth"

	oldSpStatusSuccess := saml.StatusSuccess
	saml.StatusSuccess = "not:the:success:value"

	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})

	statusErr, ok := errors.AsType[*saml.StatusError](err)

	require.True(t, ok, "%v", err)
	assert.True(t, errors.Is(err, saml.ErrReceivedStatus))
	assert.Equal(t, statusErr.TopLevelField, "urn:oasis:names:tc:SAML:2.0:status:Success")
	assert.Equal(t, err.Error(), "Authentication failed")

	saml.StatusSuccess = oldSpStatusSuccess

	spStore(&s).IDPMetadata.IDPSSODescriptors[0].KeyDescriptors[0].KeyInfo.X509Data.X509Certificates[0].Data = "invalid"

	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.EqualError(t, privateError(err),
		"cannot validate signature on Assertion: cannot parse certificate: illegal base64 data at input byte 4")

	spStore(&s).IDPMetadata.IDPSSODescriptors[0].KeyDescriptors[0].KeyInfo.X509Data.X509Certificates[0].Data = "aW52YWxpZA=="

	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})

	assert.EqualError(t, privateError(err),
		"cannot validate signature on Assertion: x509: malformed certificate")
}

type ServiceProviderTest struct {
	AuthnRequest []byte

	SamlResponse []byte

	CapturedSamlResponse []byte

	Key         *rsa.PrivateKey
	Certificate *x509.Certificate
	IDPMetadata []byte
}

func withGCMEncryptedAssertions(t *testing.T, response []byte, key *rsa.PrivateKey, cert *x509.Certificate) []byte {
	t.Helper()

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(response))

	sp := Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: key, Certificate: cert}}

	encrypter := xmlenc.OAEP()
	encrypter.BlockCipher = xmlenc.AES128GCM

	for _, encryptedEl := range doc.Root().FindElements("./EncryptedAssertion") {
		assertionEl, err := spDecryptElement(context.Background(), &sp, encryptedEl)
		require.NoError(t, err)

		reencrypted, err := (&samlcore.ElementEncrypter{Certificate: cert, Encrypter: encrypter}).Encrypt("EncryptedAssertion", assertionEl)
		require.NoError(t, err)

		parent := encryptedEl.Parent()
		index := encryptedEl.Index()
		parent.RemoveChildAt(index)
		parent.InsertChildAt(index, reencrypted)
	}

	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	return buf
}

type testRandomReader struct {
	mu   sync.Mutex
	Next byte
}

func (tr *testRandomReader) Read(p []byte) (n int, err error) {
	tr.mu.Lock()
	defer tr.mu.Unlock()

	for i := range p {
		p[i] = tr.Next
		tr.Next += 2
	}

	return len(p), nil
}

func NewServiceProviderTest(t *testing.T) *ServiceProviderTest {
	setTestNow(t, fixtureNow)

	saml.RandReader = &testRandomReader{}

	test := ServiceProviderTest{}
	test.AuthnRequest = golden.Get(t, "responses/testshib/authn_request.url")
	test.CapturedSamlResponse = golden.Get(t, "responses/testshib/response.xml")
	test.Key = mustParsePrivateKey(golden.Get(t, "keys/sp_key.pem")).(*rsa.PrivateKey)
	test.Certificate = mustParseCertificate(golden.Get(t, "keys/sp_cert.pem"))
	test.SamlResponse = withGCMEncryptedAssertions(t, test.CapturedSamlResponse, test.Key, test.Certificate)
	test.IDPMetadata = golden.Get(t, "responses/testshib/idp_metadata.xml")

	return &test
}

type xswPermutation struct {
	metadata  string
	now       time.Time
	base      string
	requestID string
}

func (test *ServiceProviderTest) serviceProvider(t *testing.T, idpMetadata []byte, metadataURL, acsURL string) Provider {
	t.Helper()

	s := Provider{Store: &Store{
		IDPMetadata: &saml.EntityDescriptor{},
	}, Config: &Config{
		Clock:       testClock{},
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL(metadataURL),
		AcsURL:      mustParseURL(acsURL),
	}}
	require.NoError(t, xml.Unmarshal(idpMetadata, spStore(&s).IDPMetadata))

	return s
}

func (test *ServiceProviderTest) replaceDestination(newDestination string) {
	newStr := ""
	if newDestination != "" {
		newStr = `Destination="` + newDestination + `"`
	}

	test.SamlResponse = bytes.Replace(test.SamlResponse,
		[]byte(`Destination="https://15661444.ngrok.io/saml2/acs"`), []byte(newStr), 1)
}

func (test *ServiceProviderTest) responseDom(t *testing.T) (doc *etree.Document) {
	doc = etree.NewDocument()
	err := doc.ReadFromBytes(test.SamlResponse)
	assert.NoError(t, err)

	return doc
}

func overrideDestinationFromDocument(doc *etree.Document, newDestination string) *etree.Document {
	responseEl := doc.FindElement("//Response")
	destAttr := responseEl.SelectAttr("Destination")
	destAttr.Value = newDestination

	return doc
}

func newTestAssertion(t *testing.T) (*Provider, *saml.Assertion) {
	test := NewServiceProviderTest(t)
	s := &Provider{Store: &Store{
		IDPMetadata: &saml.EntityDescriptor{},
	}, Config: &Config{
		Clock:       testClock{},
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
	}}
	require.NoError(t, xml.Unmarshal(test.IDPMetadata, &spStore(s).IDPMetadata))

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(test.SamlResponse))
	assertionEl, err := spDecryptElement(context.Background(), s, doc.Root().FindElement("//EncryptedAssertion"))
	require.NoError(t, err)

	doc = etree.NewDocument()
	doc.SetRoot(assertionEl)
	assertionBuf, err := doc.WriteToBytes()
	require.NoError(t, err)

	assertion := &saml.Assertion{}
	require.NoError(t, xml.Unmarshal(assertionBuf, assertion))

	return s, assertion
}

func spConfig(sp *Provider) *Config {
	return sp.Config.(*Config)
}

func spStore(sp *Provider) *Store {
	return sp.Store.(*Store)
}

func cloneSP(sp *Provider) *Provider {
	store, config := *spStore(sp), *spConfig(sp)

	return New(&store, &config)
}

func spRedirectAuthenticationRequest(ctx context.Context, sp *Provider, relayState string) (*url.URL, error) {
	req, err := sp.MakeAuthenticationRequestForBinding(ctx, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return nil, err
	}

	return sp.RedirectURL(ctx, req, relayState)
}

func spPostAuthenticationRequest(ctx context.Context, sp *Provider, relayState string) ([]byte, error) {
	req, err := sp.MakeAuthenticationRequestForBinding(ctx, saml.HTTPPostBinding, saml.HTTPPostBinding)
	if err != nil {
		return nil, err
	}

	return sp.PostForm(ctx, req, relayState, "")
}

func spPostSimpleSignAuthenticationRequest(ctx context.Context, sp *Provider, relayState string) ([]byte, error) {
	req, err := sp.MakeAuthenticationRequestForBinding(ctx, saml.HTTPPostSimpleSignBinding, saml.HTTPPostBinding)
	if err != nil {
		return nil, err
	}

	return sp.PostSimpleSignForm(ctx, req, relayState, "")
}

func spRedirectLogoutRequest(ctx context.Context, sp *Provider, nameID, relayState string) (*url.URL, error) {
	req, err := sp.MakeLogoutRequestForBinding(ctx, saml.HTTPRedirectBinding, nameID)
	if err != nil {
		return nil, err
	}

	return sp.RedirectURL(ctx, req, relayState)
}

func spPostLogoutRequest(ctx context.Context, sp *Provider, nameID, relayState string) ([]byte, error) {
	req, err := sp.MakeLogoutRequestForBinding(ctx, saml.HTTPPostBinding, nameID)
	if err != nil {
		return nil, err
	}

	return sp.PostForm(ctx, req, relayState, "")
}

func spPostSimpleSignLogoutRequest(ctx context.Context, sp *Provider, nameID, relayState string) ([]byte, error) { //nolint:unparam // The helper is as it is in the tests of package samlidp, which use all of it.
	req, err := sp.MakeLogoutRequestForBinding(ctx, saml.HTTPPostSimpleSignBinding, nameID)
	if err != nil {
		return nil, err
	}

	return sp.PostSimpleSignForm(ctx, req, relayState, "")
}

func spRedirectLogoutResponse(ctx context.Context, sp *Provider, logoutRequestID, relayState string) (*url.URL, error) {
	resp, err := sp.MakeLogoutResponseForBinding(ctx, saml.HTTPRedirectBinding, logoutRequestID)
	if err != nil {
		return nil, err
	}

	return sp.RedirectURL(ctx, resp, relayState)
}

func spPostLogoutResponse(ctx context.Context, sp *Provider, logoutRequestID, relayState string) ([]byte, error) {
	resp, err := sp.MakeLogoutResponseForBinding(ctx, saml.HTTPPostBinding, logoutRequestID)
	if err != nil {
		return nil, err
	}

	return sp.PostForm(ctx, resp, relayState, "")
}

func spPostSimpleSignLogoutResponse(ctx context.Context, sp *Provider, logoutRequestID, relayState string) ([]byte, error) {
	resp, err := sp.MakeLogoutResponseForBinding(ctx, saml.HTTPPostSimpleSignBinding, logoutRequestID)
	if err != nil {
		return nil, err
	}

	return sp.PostSimpleSignForm(ctx, resp, relayState, "")
}

func messagePostForm(message BrowserMessage, relayState string) []byte {
	parameter, destination := "SAMLRequest", ""

	switch message := message.(type) {
	case *saml.AuthnRequest:
		destination = message.Destination
	case *saml.LogoutRequest:
		destination = message.Destination
	case *saml.LogoutResponse:
		parameter, destination = "SAMLResponse", message.Destination
	}

	return samlcore.PostMessageForm(parameter, destination, message.Element(), relayState, "")
}

func redirectURL(ctx context.Context, destination string, message *etree.Element, relayState string, sp *Provider) (*url.URL, error) {
	var signingContext *dsig.SigningContext

	if sp != nil && spSignsAuthnRequests(ctx, sp) {
		var err error
		if signingContext, err = spMessageSigningContext(ctx, sp, destination); err != nil {
			return nil, err
		}
	}

	return samlcore.RedirectURLWithContext(destination, "SAMLRequest", message, relayState, signingContext)
}
