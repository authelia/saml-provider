// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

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

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/testsaml"
	"authelia.com/provider/saml/xmlenc"
)

func TestServiceProviderNameIDPolicy(t *testing.T) {
	testCases := []struct {
		name     string
		have     NameIDFormat
		encrypt  bool
		expected string
		metadata []NameIDFormat
	}{
		// SAML2Int SDP-SP04.
		{name: "ShouldNotRequestFormatByDefault", expected: `<samlp:NameIDPolicy AllowCreate="true"/>`},
		{name: "ShouldNotRequestUnspecifiedFormat", have: UnspecifiedNameIDFormat, expected: `<samlp:NameIDPolicy AllowCreate="true"/>`, metadata: []NameIDFormat{UnspecifiedNameIDFormat}},
		{name: "ShouldRequestFormat", have: EmailAddressNameIDFormat, expected: `<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/>`, metadata: []NameIDFormat{EmailAddressNameIDFormat}},
		// SAMLCore §3.4.1.1 (errata E14).
		{name: "ShouldNotAllowCreateOfTransient", have: TransientNameIDFormat, expected: `<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient"/>`, metadata: []NameIDFormat{TransientNameIDFormat}},
		{name: "ShouldRequestEncryptedFormat", have: TransientNameIDFormat, encrypt: true, expected: `<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted" AllowCreate="true"/>`, metadata: []NameIDFormat{TransientNameIDFormat}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewServiceProviderTest(t)
			sp := ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{
				Clock:             testClock{},
				Key:               test.Key,
				Certificate:       test.Certificate,
				MetadataURL:       mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
				AcsURL:            mustParseURL("https://15661444.ngrok.io/saml2/acs"),
				AuthnNameIDFormat: tc.have,
				EncryptNameID:     tc.encrypt,
			}}

			request, err := sp.MakeAuthenticationRequest(context.Background(), "", HTTPRedirectBinding, HTTPPostBinding)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, string(elementBytes(t, request.NameIDPolicy.Element())))
			assert.Equal(t, tc.metadata, sp.Metadata(context.Background()).SPSSODescriptors[0].NameIDFormats)
		})
	}
}

func TestSPCanProduceMetadataWithEncryptionCert(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadata: &EntityDescriptor{},
	}, Config: &ServiceProviderConfig{
		Clock:          testClock{},
		Key:            test.Key,
		Certificate:    test.Certificate,
		MetadataURL:    mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:         mustParseURL("https://example.com/saml2/acs"),
		SloURL:         mustParseURL("https://example.com/saml2/slo"),
		LogoutBindings: []string{HTTPPostBinding},
	}}
	err := xml.Unmarshal(test.IDPMetadata, &spStore(&s).IDPMetadata)
	assert.NoError(t, err)

	spMetadata, err := xml.MarshalIndent(s.Metadata(context.Background()), "", "  ")
	assert.NoError(t, err)
	golden.Assert(t, string(spMetadata), t.Name()+"_metadata")
}

func TestSPCanProduceMetadataWithBothCerts(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := test.serviceProvider(t, test.IDPMetadata, "https://example.com/saml2/metadata", "https://example.com/saml2/acs")
	spConfig(&s).SloURL = mustParseURL("https://example.com/saml2/slo")
	spConfig(&s).AuthnNameIDFormat = TransientNameIDFormat
	spConfig(&s).LogoutBindings = []string{HTTPPostBinding}
	spConfig(&s).SignatureMethod = "not-empty"

	spMetadata, err := xml.MarshalIndent(s.Metadata(context.Background()), "", "  ")
	assert.NoError(t, err)
	golden.Assert(t, string(spMetadata), t.Name()+"_metadata")
}

func TestCanProduceMetadataNoCerts(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadata: &EntityDescriptor{},
	}, Config: &ServiceProviderConfig{
		Clock:             testClock{},
		MetadataURL:       mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:            mustParseURL("https://example.com/saml2/acs"),
		AuthnNameIDFormat: TransientNameIDFormat,
		LogoutBindings:    []string{HTTPPostBinding},
	}}
	err := xml.Unmarshal(test.IDPMetadata, &spStore(&s).IDPMetadata)
	assert.NoError(t, err)

	spMetadata, err := xml.MarshalIndent(s.Metadata(context.Background()), "", "  ")
	assert.NoError(t, err)
	golden.Assert(t, string(spMetadata), t.Name()+"_metadata")
}

func TestCanProduceMetadataEntityID(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadata: &EntityDescriptor{},
	}, Config: &ServiceProviderConfig{
		Clock:          testClock{},
		EntityID:       "spn:11111111-2222-3333-4444-555555555555",
		MetadataURL:    mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:         mustParseURL("https://example.com/saml2/acs"),
		LogoutBindings: []string{HTTPPostBinding},
	}}
	err := xml.Unmarshal(test.IDPMetadata, &spStore(&s).IDPMetadata)
	assert.NoError(t, err)

	spMetadata, err := xml.MarshalIndent(s.Metadata(context.Background()), "", "  ")
	assert.NoError(t, err)
	golden.Assert(t, string(spMetadata), t.Name()+"_metadata")
}

func TestSPCanProduceMetadataWithNoLougoutBindings(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := test.serviceProvider(t, test.IDPMetadata, "https://example.com/saml2/metadata", "https://example.com/saml2/acs")
	spConfig(&s).SloURL = mustParseURL("https://example.com/saml2/slo")

	spMetadata, err := xml.MarshalIndent(s.Metadata(context.Background()), "", "  ")
	assert.NoError(t, err)
	golden.Assert(t, string(spMetadata), t.Name()+"_metadata")
}

func TestSPCanProduceMetadataWithBothLougoutBindings(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := test.serviceProvider(t, test.IDPMetadata, "https://example.com/saml2/metadata", "https://example.com/saml2/acs")
	spConfig(&s).SloURL = mustParseURL("https://example.com/saml2/slo")
	spConfig(&s).LogoutBindings = []string{HTTPPostBinding, HTTPRedirectBinding}

	spMetadata, err := xml.MarshalIndent(s.Metadata(context.Background()), "", "  ")
	assert.NoError(t, err)
	golden.Assert(t, string(spMetadata), t.Name()+"_metadata")
}

func TestSPCanProduceRedirectRequest(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2015, time.December, 1, 1, 31, 21, 123456789, time.UTC))
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	redirectURL, err := s.makeRedirectAuthenticationRequest(context.Background(), "relayState")
	assert.NoError(t, err)

	decodedRequest, err := testsaml.ParseRedirectRequest(redirectURL)
	assert.NoError(t, err)
	assert.Equal(t, "idp.testshib.org",
		redirectURL.Host)
	assert.Equal(t, "/idp/profile/SAML2/Redirect/SSO",
		redirectURL.Path)
	golden.Assert(t, string(decodedRequest), t.Name()+"_decoded_request")
}

func TestSPCanProducePostRequest(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2015, time.December, 1, 1, 31, 21, 0, time.UTC))
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	form, err := s.makePostAuthenticationRequest(context.Background(), "relayState")
	assert.NoError(t, err)
	golden.Assert(t, string(form), t.Name()+"_form")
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

			redirectURL, err := s.makeRedirectAuthenticationRequest(context.Background(), "relayState")
			require.NoError(t, err)
			signed, signature := signedRedirectQuery(t, redirectURL.RawQuery)
			assert.NoError(t, test.Certificate.CheckSignature(map[string]x509.SignatureAlgorithm{
				dsig.RSASHA1SignatureMethod:   x509.SHA1WithRSA,
				dsig.RSASHA256SignatureMethod: x509.SHA256WithRSA,
				dsig.RSASHA384SignatureMethod: x509.SHA384WithRSA,
				dsig.RSASHA512SignatureMethod: x509.SHA512WithRSA,
			}[alg], []byte(signed), signature))
			golden.Assert(t, redirectURL.RawQuery, t.Name()+"_queryString")

			decodedRequest, err := testsaml.ParseRedirectRequest(redirectURL)
			assert.NoError(t, err)
			assert.Equal(t, "idp.testshib.org",
				redirectURL.Host)
			assert.Equal(t, "/idp/profile/SAML2/Redirect/SSO",
				redirectURL.Path)
			golden.Assert(t, string(decodedRequest), t.Name()+"_decodedRequest")
		})
	}
}

func TestSPCanProduceSignedRequestPostBinding(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2015, time.December, 1, 1, 31, 21, 123456789, time.UTC))
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")
	spConfig(&s).SignatureMethod = dsig.RSASHA1SignatureMethod

	htmlForm, err := s.makePostAuthenticationRequest(context.Background(), "relayState")
	assert.NoError(t, err)

	rgx := regexp.MustCompile(`\"SAMLRequest\" value=\"(.*?)\" /><input`)
	rs := rgx.FindStringSubmatch(string(htmlForm))
	assert.True(t, len(rs) == 2)

	decodedRequest, err := base64.StdEncoding.DecodeString(html.UnescapeString(rs[1]))
	assert.NoError(t, err)
	golden.Assert(t, string(decodedRequest), t.Name()+"_decodedRequest")
}

func TestSPFailToProduceSignedRequestWithBogusSignatureMethod(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2015, time.December, 1, 1, 31, 21, 123456789, time.UTC))
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")
	spConfig(&s).SignatureMethod = "bogus"

	_, err := s.makeRedirectAuthenticationRequest(context.Background(), "relayState")
	assert.ErrorContains(t, err, "invalid signing method bogus")
}

func TestSPCanProducePostLogoutRequest(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2015, time.December, 1, 1, 31, 21, 0, time.UTC))
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	form, err := s.makePostLogoutRequest(context.Background(), "ros@octolabs.io", "relayState")
	assert.NoError(t, err)
	golden.Assert(t, string(form), t.Name()+"_form")
}

func TestSPCanProduceRedirectLogoutRequest(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2015, time.December, 1, 1, 31, 21, 123456789, time.UTC))
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	redirectURL, err := s.makeRedirectLogoutRequest(context.Background(), "ross@octolabs.io", "relayState")
	assert.NoError(t, err)

	decodedRequest, err := testsaml.ParseRedirectRequest(redirectURL)
	assert.NoError(t, err)
	assert.Equal(t, "idp.testshib.org",
		redirectURL.Host)
	assert.Equal(t, "/idp/profile/SAML2/Redirect/SLO",
		redirectURL.Path)
	golden.Assert(t, string(decodedRequest), t.Name()+"_decodedRequest")
}

func TestSPCanProducePostLogoutResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2015, time.December, 1, 1, 31, 21, 0, time.UTC))
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	form, err := s.makePostLogoutResponse(context.Background(), "id-d40c15c104b52691eccf0a2a5c8a15595be75423", "relayState")
	assert.NoError(t, err)
	golden.Assert(t, string(form), t.Name()+"_form")
}

func TestSPCanProduceRedirectLogoutResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2015, time.December, 1, 1, 31, 21, 123456789, time.UTC))
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	redirectURL, err := s.makeRedirectLogoutResponse(context.Background(), "id-d40c15c104b52691eccf0a2a5c8a15595be75423", "relayState")
	assert.NoError(t, err)

	decodedResponse, err := testsaml.ParseRedirectResponse(redirectURL)
	assert.NoError(t, err)
	golden.Assert(t, string(decodedResponse), t.Name()+"_decodedResponse")
}

func TestSPCanHandleOneloginResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2016, time.January, 5, 17, 53, 12, 0, time.UTC))

	SamlResponse := golden.Get(t, "TestSPCanHandleOneloginResponse_response")
	test.IDPMetadata = golden.Get(t, "TestSPCanHandleOneloginResponse_IDPMetadata")

	s := test.serviceProvider(t, test.IDPMetadata, "https://29ee6d2e.ngrok.io/saml/metadata", "https://29ee6d2e.ngrok.io/saml/acs")
	spConfig(&s).SignatureMethods = sha1SignatureFixtureMethods
	spConfig(&s).DigestMethods = sha1DigestFixtureMethods

	req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
	req.PostForm.Set("SAMLResponse", string(SamlResponse))
	assertion, err := s.ParseResponse(&req, []string{"id-d40c15c104b52691eccf0a2a5c8a15595be75423"})
	assert.NoError(t, err)

	assert.Equal(t, "ross@kndr.org", assertion.Assertion().Subject.NameID.Value)
	assert.Equal(t, []Attribute{
		{
			Name:       "User.email",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "ross@kndr.org",
				},
			},
		},
		{
			Name:       "memberOf",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "",
				},
			},
		},
		{
			Name:       "User.LastName",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "Kinder",
				},
			},
		},
		{
			Name:       "PersonImmutableID",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "",
				},
			},
		},
		{
			Name:       "User.FirstName",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []AttributeValue{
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
	SamlResponse := golden.Get(t, "TestSPCanHandleOktaSignedResponseEncryptedAssertion_response")
	test.IDPMetadata = golden.Get(t, "TestSPCanHandleOktaSignedResponseEncryptedAssertion_IDPMetadata")
	s := test.serviceProvider(t, test.IDPMetadata, "http://localhost:8000/saml/metadata", "http://localhost:8000/saml/acs")

	req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
	req.PostForm.Set("SAMLResponse", string(SamlResponse))
	assertion, err := s.ParseResponse(&req, []string{"id-a7364d1e4432aa9085a7a8bd824ea2fa8fa8f684"})
	assert.NoError(t, err)

	assert.Equal(t, "testuser@testrsc.com", assertion.Assertion().Subject.NameID.Value)
	assert.Equal(t, []Attribute{
		{
			Name:       "Username",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified",
			Values: []AttributeValue{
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
	SamlResponse := golden.Get(t, "TestSPCanHandleOktaResponseEncryptedSignedAssertion_response")
	test.IDPMetadata = golden.Get(t, "TestSPCanHandleOktaResponseEncryptedSignedAssertion_IDPMetadata")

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
	SamlResponse := golden.Get(t, "TestSPCanHandleOktaResponseEncryptedAssertionBothSigned_response")
	test.IDPMetadata = golden.Get(t, "TestSPCanHandleOktaResponseEncryptedAssertionBothSigned_IDPMetadata")

	s := test.serviceProvider(t, test.IDPMetadata, "http://localhost:8000/saml/metadata", "http://localhost:8000/saml/acs")

	req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
	req.PostForm.Set("SAMLResponse", string(SamlResponse))
	assertion, err := s.ParseResponse(&req, []string{"id-953d4cab69ff475c5901d12e585b0bb15a7b85fe"})
	assert.NoError(t, err)

	assert.Equal(t, "testuser@testrsc.com", assertion.Assertion().Subject.NameID.Value)
	assert.Equal(t, []Attribute{
		{
			Name:       "Username",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified",
			Values: []AttributeValue{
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
	SamlResponse := golden.Get(t, "TestSPCanHandlePlaintextResponse_response")
	test.IDPMetadata = golden.Get(t, "TestSPCanHandlePlaintextResponse_IDPMetadata")

	s := test.serviceProvider(t, test.IDPMetadata, "https://29ee6d2e.ngrok.io/saml/metadata", "https://29ee6d2e.ngrok.io/saml/acs")

	req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
	req.PostForm.Set("SAMLResponse", string(SamlResponse))
	assertion, err := s.ParseResponse(&req, []string{"id-fd419a5ab0472645427f8e07d87a3a5dd0b2e9a6"})
	assert.NoError(t, err)

	assert.Equal(t, "ross@octolabs.io", assertion.Assertion().Subject.NameID.Value)
	assert.Equal(t, []Attribute{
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
			Values: []AttributeValue{
				{
					Type:  "xs:anyType",
					Value: "Ross",
				},
			},
		},
		{
			Name: "lastName",
			Values: []AttributeValue{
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

	SamlResponse := golden.Get(t, "TestSPRejectsInjectedComment_response")
	test.IDPMetadata = golden.Get(t, "TestSPRejectsInjectedComment_IDPMetadata")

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

	assert.Equal(t, []Attribute{
		{
			FriendlyName: "uid",
			Name:         "urn:oid:0.9.2342.19200300.100.1.1",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []AttributeValue{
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
			Values: []AttributeValue{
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
			Values: []AttributeValue{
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
			Values: []AttributeValue{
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
			Values: []AttributeValue{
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
			Values: []AttributeValue{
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
			Values: []AttributeValue{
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
			Values: []AttributeValue{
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
			Values: []AttributeValue{
				{
					NameID: &NameID{Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", NameQualifier: "https://idp.testshib.org/idp/shibboleth", SPNameQualifier: "https://15661444.ngrok.io/saml2/metadata", Value: "8F+M9ovyaYNwCId0pVkVsnZYRDo="},
				},
			},
		},
		{
			FriendlyName: "telephoneNumber",
			Name:         "urn:oid:2.5.4.20",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []AttributeValue{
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

func TestServiceProviderMissingDestinationWithSignaturePresent(t *testing.T) {
	test, response := unsignedResponseOfSignedAssertion(t)
	response.RemoveAttr("Destination")

	_, err := test.SP.ParseXMLResponse(context.Background(), receivedXML(t, signedByIDP(t, &test.IDP, response)), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.EqualError(t, privateError(err),
		"`Destination` does not match requested URL or AcsURL (destination \"\", requested \"https://sp.example.com/saml2/acs\", acs \"https://sp.example.com/saml2/acs\")")
}

func TestSPMismatchedDestinationsWithSignaturePresent(t *testing.T) {
	test, response := unsignedResponseOfSignedAssertion(t)
	response.CreateAttr("Destination", "https://wrong/saml2/acs")

	_, err := test.SP.ParseXMLResponse(context.Background(), receivedXML(t, signedByIDP(t, &test.IDP, response)), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.EqualError(t, privateError(err),
		"`Destination` does not match requested URL or AcsURL (destination \"https://wrong/saml2/acs\", requested \"https://sp.example.com/saml2/acs\", acs \"https://sp.example.com/saml2/acs\")")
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

func TestSPMissingDestinationWithSignaturePresent(t *testing.T) {
	test, response := unsignedResponseOfSignedAssertion(t)
	response.CreateAttr("Destination", "")

	_, err := test.SP.ParseXMLResponse(context.Background(), receivedXML(t, signedByIDP(t, &test.IDP, response)), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.EqualError(t, privateError(err),
		"`Destination` does not match requested URL or AcsURL (destination \"\", requested \"https://sp.example.com/saml2/acs\", acs \"https://sp.example.com/saml2/acs\")")
}

func TestSPInvalidAssertions(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := test.serviceProvider(t, test.IDPMetadata, "https://15661444.ngrok.io/saml2/metadata", "https://15661444.ngrok.io/saml2/acs")

	var assertionBuf []byte
	{
		doc := etree.NewDocument()
		assert.NoError(t, doc.ReadFromBytes(test.SamlResponse))
		encryptedEL := doc.Root().FindElement("//EncryptedAssertion")
		assertionEl, err := s.decryptElement(context.Background(), encryptedEL)
		assert.NoError(t, err)

		doc = etree.NewDocument()
		doc.SetRoot(assertionEl)
		assertionBuf, err = doc.WriteToBytes()
		assert.NoError(t, err)
	}

	assertion := Assertion{}
	err := xml.Unmarshal(assertionBuf, &assertion)
	assert.NoError(t, err)

	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow().Add(time.Hour))
	assert.EqualError(t, err, "assertion expired at 2015-12-01 01:57:51.375 +0000 UTC")

	assertion.Issuer.Value = "bob"
	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
	assert.EqualError(t, err, "issuer is not \"https://idp.testshib.org/idp/shibboleth\"")

	assertion = Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Subject.NameID.NameQualifier = "bob"
	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
	assert.NoError(t, err)

	assertion = Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Subject.NameID.SPNameQualifier = "bob"
	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
	assert.NoError(t, err)

	assertion = Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	err = s.validateAssertion(context.Background(), &assertion, []string{"any request id"}, testNow())
	assert.EqualError(t, err, "assertion SubjectConfirmation one of the possible request IDs ([any request id])")

	assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData.Recipient = "wrong/acs/url"
	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
	assert.EqualError(t, err, "assertion SubjectConfirmation Recipient is not https://15661444.ngrok.io/saml2/acs")

	assertion = Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData.NotOnOrAfter = RelaxedTime{Time: testNow().Add(-1 * time.Hour)}
	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
	assert.EqualError(t, err, "assertion SubjectConfirmationData is expired")

	assertion = Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Conditions.NotBefore = RelaxedTime{Time: testNow().Add(time.Hour)}
	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
	assert.EqualError(t, err, "assertion Conditions is not yet valid")

	assertion = Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Conditions.NotOnOrAfter = RelaxedTime{Time: testNow().Add(-1 * time.Hour)}
	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
	assert.EqualError(t, err, "assertion Conditions is expired")

	assertion = Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Conditions.AudienceRestrictions[0].Audiences[0].Value = "not/our/metadata/url"
	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
	assert.EqualError(t, err, "assertion Conditions AudienceRestriction does not contain \"https://15661444.ngrok.io/saml2/metadata\"")

	assertion = Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Conditions.AudienceRestrictions = []AudienceRestriction{}
	err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
	assert.EqualError(t, err, "assertion Conditions does not contain an AudienceRestriction")
}

func TestSPValidateRequestIDAllowIDPInitiated(t *testing.T) {
	testCases := []struct {
		name               string
		allowIDPInitiated  bool
		validateRequestID  func(response Response, possibleRequestIDs []string) error
		inResponseTo       string
		possibleRequestIDs []string
		err                string
	}{
		{
			name:               "unsolicited",
			allowIDPInitiated:  true,
			inResponseTo:       "",
			possibleRequestIDs: []string{""},
		},
		{
			name:               "unsolicited without possible request IDs",
			allowIDPInitiated:  true,
			inResponseTo:       "",
			possibleRequestIDs: nil,
		},
		{
			name:               "solicited",
			allowIDPInitiated:  true,
			inResponseTo:       "id-expected",
			possibleRequestIDs: []string{"", "id-expected"},
		},
		{
			name:               "solicited for another request",
			allowIDPInitiated:  true,
			inResponseTo:       "id-other",
			possibleRequestIDs: []string{"", "id-expected"},
			err:                "`InResponseTo` does not match any of the possible request IDs (expected [ id-expected])",
		},
		{
			name:              "solicited for another request with ValidateRequestID",
			allowIDPInitiated: true,
			validateRequestID: func(Response, []string) error {
				return nil
			},
			inResponseTo:       "id-other",
			possibleRequestIDs: []string{"", "id-expected"},
		},
		{
			name:               "unsolicited when not allowed",
			allowIDPInitiated:  false,
			inResponseTo:       "",
			possibleRequestIDs: []string{"id-expected"},
			err:                "`InResponseTo` does not match any of the possible request IDs (expected [id-expected])",
		},
		{
			name:               "solicited when not allowed",
			allowIDPInitiated:  false,
			inResponseTo:       "id-expected",
			possibleRequestIDs: []string{"id-expected"},
		},
		{
			name:               "solicited for another request when not allowed",
			allowIDPInitiated:  false,
			inResponseTo:       "id-other",
			possibleRequestIDs: []string{"id-expected"},
			err:                "`InResponseTo` does not match any of the possible request IDs (expected [id-expected])",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{
				Clock:             testClock{},
				AllowIDPInitiated: tc.allowIDPInitiated,
				ValidateRequestID: tc.validateRequestID,
			}}

			err := s.validateRequestID(context.Background(), Response{InResponseTo: tc.inResponseTo}, tc.possibleRequestIDs)
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				return
			}

			assert.NoError(t, err)
		})
	}
}

func TestSPValidateAssertionInResponseToAllowIDPInitiated(t *testing.T) {
	testCases := []struct {
		name               string
		allowIDPInitiated  bool
		inResponseTo       string
		possibleRequestIDs []string
		err                string
	}{
		{
			name:               "unsolicited",
			allowIDPInitiated:  true,
			inResponseTo:       "",
			possibleRequestIDs: []string{""},
		},
		{
			name:               "unsolicited without possible request IDs",
			allowIDPInitiated:  true,
			inResponseTo:       "",
			possibleRequestIDs: nil,
		},
		{
			name:               "solicited",
			allowIDPInitiated:  true,
			inResponseTo:       "id-expected",
			possibleRequestIDs: []string{"", "id-expected"},
		},
		{
			name:               "solicited for another request",
			allowIDPInitiated:  true,
			inResponseTo:       "id-other",
			possibleRequestIDs: []string{"", "id-expected"},
			err:                "assertion SubjectConfirmation one of the possible request IDs ([ id-expected])",
		},
		{
			name:               "unsolicited when not allowed",
			allowIDPInitiated:  false,
			inResponseTo:       "",
			possibleRequestIDs: []string{"id-expected"},
			err:                "assertion SubjectConfirmation one of the possible request IDs ([id-expected])",
		},
		{
			name:               "solicited when not allowed",
			allowIDPInitiated:  false,
			inResponseTo:       "id-expected",
			possibleRequestIDs: []string{"id-expected"},
		},
		{
			name:               "solicited for another request when not allowed",
			allowIDPInitiated:  false,
			inResponseTo:       "id-other",
			possibleRequestIDs: []string{"id-expected"},
			err:                "assertion SubjectConfirmation one of the possible request IDs ([id-expected])",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewServiceProviderTest(t)
			s := ServiceProvider{Store: &ServiceProviderStore{
				IDPMetadata: &EntityDescriptor{},
			}, Config: &ServiceProviderConfig{
				Clock:             testClock{},
				Key:               test.Key,
				Certificate:       test.Certificate,
				MetadataURL:       mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
				AcsURL:            mustParseURL("https://15661444.ngrok.io/saml2/acs"),
				AllowIDPInitiated: tc.allowIDPInitiated,
			}}
			require.NoError(t, xml.Unmarshal(test.IDPMetadata, &spStore(&s).IDPMetadata))

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromBytes(test.SamlResponse))
			assertionEl, err := s.decryptElement(context.Background(), doc.Root().FindElement("//EncryptedAssertion"))
			require.NoError(t, err)

			doc = etree.NewDocument()
			doc.SetRoot(assertionEl)
			assertionBuf, err := doc.WriteToBytes()
			require.NoError(t, err)

			assertion := Assertion{}
			require.NoError(t, xml.Unmarshal(assertionBuf, &assertion))
			assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData.InResponseTo = tc.inResponseTo

			err = s.validateAssertion(context.Background(), &assertion, tc.possibleRequestIDs, testNow())
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				return
			}

			assert.NoError(t, err)
		})
	}
}

func TestSPValidateAudienceRestriction(t *testing.T) {
	testCases := []struct {
		name                        string
		audiences                   string
		validateAudienceRestriction func(assertion *Assertion) error
		err                         string
	}{
		{
			name:      "ours",
			audiences: `<saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction>`,
		},
		{
			name:      "ours first of two",
			audiences: `<saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience><saml:Audience>https://other.example.com/</saml:Audience></saml:AudienceRestriction>`,
		},
		{
			name:      "ours second of two",
			audiences: `<saml:AudienceRestriction><saml:Audience>https://other.example.com/</saml:Audience><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction>`,
		},
		{
			name:      "ours in every restriction",
			audiences: `<saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction><saml:AudienceRestriction><saml:Audience>https://other.example.com/</saml:Audience><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction>`,
		},
		{
			name:      "other",
			audiences: `<saml:AudienceRestriction><saml:Audience>https://other.example.com/</saml:Audience></saml:AudienceRestriction>`,
			err:       "assertion Conditions AudienceRestriction does not contain \"https://sp.example.com/saml2/metadata\"",
		},
		{
			name:      "ours then other restriction",
			audiences: `<saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction><saml:AudienceRestriction><saml:Audience>https://other.example.com/</saml:Audience></saml:AudienceRestriction>`,
			err:       "assertion Conditions AudienceRestriction does not contain \"https://sp.example.com/saml2/metadata\"",
		},
		{
			name:      "other then ours restriction",
			audiences: `<saml:AudienceRestriction><saml:Audience>https://other.example.com/</saml:Audience></saml:AudienceRestriction><saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction>`,
			err:       "assertion Conditions AudienceRestriction does not contain \"https://sp.example.com/saml2/metadata\"",
		},
		{
			name:      "empty restriction",
			audiences: `<saml:AudienceRestriction></saml:AudienceRestriction>`,
			err:       "assertion Conditions AudienceRestriction does not contain \"https://sp.example.com/saml2/metadata\"",
		},
		{
			name:      "no restriction",
			audiences: ``,
			err:       "assertion Conditions does not contain an AudienceRestriction",
		},
		{
			name:      "no restriction with ValidateAudienceRestriction",
			audiences: ``,
			validateAudienceRestriction: func(*Assertion) error {
				return nil
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{
				Clock:                       testClock{},
				MetadataURL:                 mustParseURL("https://sp.example.com/saml2/metadata"),
				ValidateAudienceRestriction: tc.validateAudienceRestriction,
			}}

			conditions := &Conditions{}
			require.NoError(t, xml.Unmarshal([]byte(`<saml:Conditions xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">`+tc.audiences+`</saml:Conditions>`), conditions))

			err := s.validateAudienceRestriction(context.Background(), &Assertion{Conditions: conditions})
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				return
			}

			assert.NoError(t, err)
		})
	}
}

func TestSPValidateAssertionWithoutConditions(t *testing.T) {
	testCases := []struct {
		name                        string
		validateAudienceRestriction func(assertion *Assertion) error
		err                         string
	}{
		{
			name: "default",
			err:  "assertion Conditions does not contain an AudienceRestriction",
		},
		{
			name: "with ValidateAudienceRestriction",
			validateAudienceRestriction: func(*Assertion) error {
				return nil
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewServiceProviderTest(t)
			s := ServiceProvider{Store: &ServiceProviderStore{
				IDPMetadata: &EntityDescriptor{},
			}, Config: &ServiceProviderConfig{
				Clock:                       testClock{},
				Key:                         test.Key,
				Certificate:                 test.Certificate,
				MetadataURL:                 mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
				AcsURL:                      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
				ValidateAudienceRestriction: tc.validateAudienceRestriction,
			}}
			require.NoError(t, xml.Unmarshal(test.IDPMetadata, &spStore(&s).IDPMetadata))

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromBytes(test.SamlResponse))
			assertionEl, err := s.decryptElement(context.Background(), doc.Root().FindElement("//EncryptedAssertion"))
			require.NoError(t, err)

			doc = etree.NewDocument()
			doc.SetRoot(assertionEl)
			assertionBuf, err := doc.WriteToBytes()
			require.NoError(t, err)

			assertion := Assertion{}
			require.NoError(t, xml.Unmarshal(assertionBuf, &assertion))
			assertion.Conditions = nil

			err = s.validateAssertion(context.Background(), &assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, testNow())
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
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

	confirmation := func(method, recipient string) SubjectConfirmation {
		return SubjectConfirmation{
			Method: method,
			SubjectConfirmationData: &SubjectConfirmationData{
				NotOnOrAfter: RelaxedTime{Time: testNow().Add(time.Minute)},
				Recipient:    recipient,
				InResponseTo: requestID,
			},
		}
	}

	expired := func() SubjectConfirmation {
		c := confirmation(cm+"bearer", recipient)
		c.SubjectConfirmationData.NotOnOrAfter = RelaxedTime{Time: testNow().Add(-time.Hour)}

		return c
	}
	otherRequest := func() SubjectConfirmation {
		c := confirmation(cm+"bearer", recipient)
		c.SubjectConfirmationData.InResponseTo = "id-other"

		return c
	}

	testCases := []struct {
		name    string
		subject func(subject *Subject) *Subject
		err     string
	}{
		{
			name: "bearer",
			subject: func(subject *Subject) *Subject {
				return subject
			},
		},
		{
			name: "bearer and holder-of-key for another recipient",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = []SubjectConfirmation{
					confirmation(cm+"bearer", recipient),
					confirmation(cm+"holder-of-key", "https://other.example.com/acs"),
				}

				return subject
			},
		},
		{
			name: "bearer for another recipient then ours",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = []SubjectConfirmation{
					confirmation(cm+"bearer", "https://other.example.com/acs"),
					confirmation(cm+"bearer", recipient),
				}

				return subject
			},
		},
		{
			name: "bearer for other recipients",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = []SubjectConfirmation{
					confirmation(cm+"bearer", "https://other.example.com/acs"),
					confirmation(cm+"bearer", "https://another.example.com/acs"),
				}

				return subject
			},
			err: "assertion SubjectConfirmation Recipient is not https://15661444.ngrok.io/saml2/acs",
		},
		{
			name: "expired bearer then valid",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = []SubjectConfirmation{expired(), confirmation(cm+"bearer", recipient)}
				return subject
			},
		},
		{
			name: "bearer for another request then valid",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = []SubjectConfirmation{otherRequest(), confirmation(cm+"bearer", recipient)}
				return subject
			},
		},
		{
			name: "expired bearers",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = []SubjectConfirmation{expired(), expired()}
				return subject
			},
			err: "assertion SubjectConfirmationData is expired",
		},
		{
			name: "bearers failing for different reasons",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = []SubjectConfirmation{expired(), otherRequest(), expired()}
				return subject
			},
			err: "assertion SubjectConfirmationData is expired; assertion SubjectConfirmation one of the possible request IDs ([id-9e61753d64e928af5a7a341a97f420c9])",
		},
		{
			name: "holder-of-key only",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = []SubjectConfirmation{
					confirmation(cm+"holder-of-key", recipient),
				}

				return subject
			},
			err: "assertion Subject does not contain a bearer SubjectConfirmation",
		},
		{
			name: "no subject confirmations",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = nil
				return subject
			},
			err: "assertion Subject does not contain a bearer SubjectConfirmation",
		},
		{
			name: "no subject",
			subject: func(*Subject) *Subject {
				return nil
			},
			err: "assertion Subject does not contain a bearer SubjectConfirmation",
		},
		{
			name: "bearer without subject confirmation data",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = []SubjectConfirmation{
					{Method: cm + "bearer"},
				}

				return subject
			},
			err: "assertion SubjectConfirmation does not contain SubjectConfirmationData",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s, assertion := newTestAssertion(t)
			assertion.Subject = tc.subject(assertion.Subject)

			err := s.validateAssertion(context.Background(), assertion, []string{requestID}, testNow())
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				return
			}

			assert.NoError(t, err)
		})
	}
}

func TestXswPermutationsAreRejected(t *testing.T) {
	onelogin := xswPermutation{
		metadata:  "TestSPCanHandleOneloginResponse_IDPMetadata",
		now:       time.Date(2016, time.January, 5, 17, 53, 12, 0, time.UTC),
		base:      "https://29ee6d2e.ngrok.io/saml",
		requestID: "id-d40c15c104b52691eccf0a2a5c8a15595be75423",
	}
	signedAssertions := xswPermutation{
		metadata:  "TestServiceProviderCanHandleSignedAssertionsResponse_IDPMetadata",
		now:       time.Date(2014, time.July, 17, 1, 2, 59, 0, time.UTC),
		requestID: "ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685",
	}

	for _, tc := range []struct {
		name           string
		from           xswPermutation
		ignoreValidity bool
		err            string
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			test := NewServiceProviderTest(t)
			setTestNow(t, tc.from.now)

			metadataURL, acsURL := "http://sp.example.com/demo1/metadata.php", "http://sp.example.com/demo1/index.php?acs"
			if tc.from.base != "" {
				metadataURL, acsURL = tc.from.base+"/metadata", tc.from.base+"/acs"
			}

			s := test.serviceProvider(t, golden.Get(t, tc.from.metadata), metadataURL, acsURL)
			spConfig(&s).SignatureMethods = sha1SignatureFixtureMethods
			spConfig(&s).DigestMethods = sha1DigestFixtureMethods
			spConfig(&s).IgnoreSigningCertificateValidityPeriod = tc.ignoreValidity

			req := http.Request{PostForm: url.Values{}, URL: &spConfig(&s).AcsURL}
			req.PostForm.Set("SAMLResponse", string(golden.Get(t, "TestXswPermutation"+tc.name+"IsRejected_response")))
			_, err := s.ParseResponse(&req, []string{tc.from.requestID})
			assert.EqualError(t, privateError(err), tc.err)
		})
	}
}

func TestSPRealWorldKeyInfoHasRSAPublicKeyNotX509Cert(t *testing.T) {
	idpMetadata := golden.Get(t, "TestSPRealWorldKeyInfoHasRSAPublicKeyNotX509Cert_idp_metadata")
	respStr := golden.Get(t, "TestSPRealWorldKeyInfoHasRSAPublicKeyNotX509Cert_response")
	setTestNow(t, time.Date(2017, time.April, 21, 13, 12, 51, 0, time.UTC))
	test := &ServiceProviderTest{Key: mustParsePrivateKey(golden.Get(t, "key_2017.pem")).(*rsa.PrivateKey), Certificate: mustParseCertificate(golden.Get(t, "cert_2017.pem"))}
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
	idpMetadata := golden.Get(t, "TestSPRealWorldAssertionSignedNotResponse_idp_metadata")
	respStr := golden.Get(t, "TestSPRealWorldAssertionSignedNotResponse_response")

	setTestNow(t, time.Date(2017, time.April, 21, 13, 12, 51, 0, time.UTC))

	test := &ServiceProviderTest{Key: mustParsePrivateKey(golden.Get(t, "key_2017.pem")).(*rsa.PrivateKey), Certificate: mustParseCertificate(golden.Get(t, "cert_2017.pem"))}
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

	SamlResponse := golden.Get(t, "TestServiceProviderCanHandleSignedAssertionsResponse_response")
	test.IDPMetadata = golden.Get(t, "TestServiceProviderCanHandleSignedAssertionsResponse_IDPMetadata")
	s := ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadata: &EntityDescriptor{},
	}, Config: &ServiceProviderConfig{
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
	assert.Equal(t, []Attribute{
		{
			Name:       "uid",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "test",
				},
			},
		},
		{
			Name:       "mail",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "test@example.com",
				},
			},
		},
		{
			Name:       "eduPersonAffiliation",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []AttributeValue{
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

	samlResponse := withGCMEncryptedAssertions(t, golden.Get(t, "TestSPResponseWithNoIssuer_response"), test.Key, test.Certificate)
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(samlResponse))
	_, err := s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.NoError(t, err)
}

func TestGetArtifactBindingLocation(t *testing.T) {
	test := NewServiceProviderTest(t)
	test.IDPMetadata = golden.Get(t, "TestGetArtifactBindingLocation_IDPMetadata")

	sp := ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadata: &EntityDescriptor{},
	}, Config: &ServiceProviderConfig{
		Clock:       testClock{},
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:      mustParseURL("https://example.com/saml2/acs"),
	}}

	location := sp.GetArtifactBindingLocation(context.Background(), SOAPBinding)
	assert.Equal(t, location, "")

	err := xml.Unmarshal(test.IDPMetadata, &spStore(&sp).IDPMetadata)
	assert.NoError(t, err)

	location = sp.GetArtifactBindingLocation(context.Background(), SOAPBinding)
	assert.Equal(t, location, "https://samltest.id/idp/profile/SAML2/SOAP/ArtifactResolution")
}

func TestMakeArtifactResolveRequest(t *testing.T) {
	test := NewServiceProviderTest(t)

	sp := ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadata: &EntityDescriptor{},
	}, Config: &ServiceProviderConfig{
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
	golden.Assert(t, string(x), t.Name())
}

func TestMakeSignedArtifactResolveRequest(t *testing.T) {
	test := NewServiceProviderTest(t)

	sp := ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadata: &EntityDescriptor{},
	}, Config: &ServiceProviderConfig{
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
	golden.Assert(t, string(x), t.Name())
}

func TestMakeSignedArtifactResolveRequestWithBogusSignatureMethod(t *testing.T) {
	test := NewServiceProviderTest(t)

	sp := ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadata: &EntityDescriptor{},
	}, Config: &ServiceProviderConfig{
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

	samlResponse := golden.Get(t, "TestParseXMLArtifactResponse_response")
	test.IDPMetadata = golden.Get(t, "TestGetArtifactBindingLocation_IDPMetadata")

	sp := ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadata: &EntityDescriptor{},
	}, Config: &ServiceProviderConfig{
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

	golden.Assert(t, string(x), t.Name()+"_assertion")
}

func TestParseBadXMLArtifactResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	setTestNow(t, time.Date(2021, time.August, 17, 10, 26, 57, 0, time.UTC))

	samlResponse := golden.Get(t, "TestParseXMLArtifactResponse_response")
	test.IDPMetadata = golden.Get(t, "TestGetArtifactBindingLocation_IDPMetadata")

	possibleReqIDs := []string{"id-f3c7bc7d626a4ededa6028b718e5252c6e770b94"}
	reqID := "id-218eb155248f7db7c85fe4e2709a3f17a70d09c7"

	sp := ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadata: &EntityDescriptor{},
	}, Config: &ServiceProviderConfig{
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

	spConfig(&sp).Key = mustParsePrivateKey(golden.Get(t, "key_2017.pem")).(*rsa.PrivateKey)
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

	sp := ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadata: &EntityDescriptor{},
	}, Config: &ServiceProviderConfig{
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
	idpMetadata := golden.Get(t, "TestSPRealWorldKeyInfoHasRSAPublicKeyNotX509Cert_idp_metadata")
	respStr := golden.Get(t, "TestSPMultipleAssertions")
	setTestNow(t, time.Date(2017, time.April, 21, 13, 12, 51, 0, time.UTC))
	test := &ServiceProviderTest{Key: mustParsePrivateKey(golden.Get(t, "key_2017.pem")).(*rsa.PrivateKey), Certificate: mustParseCertificate(golden.Get(t, "cert_2017.pem"))}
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
	SamlResponse := golden.Get(t, "TestSPRejectsMalformedResponse_response")
	test.IDPMetadata = golden.Get(t, "TestSPRejectsMalformedResponse_IDPMetadata")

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

	oldSpStatusSuccess := StatusSuccess
	StatusSuccess = "not:the:success:value"

	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})

	statusErr, ok := errors.AsType[*StatusError](err)

	require.True(t, ok, "%v", err)
	assert.True(t, errors.Is(err, ErrReceivedStatus))
	assert.Equal(t, statusErr.TopLevelField, "urn:oasis:names:tc:SAML:2.0:status:Success")
	assert.Equal(t, err.Error(), "Authentication failed")

	StatusSuccess = oldSpStatusSuccess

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

	sp := ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{Clock: testClock{}, Key: key, Certificate: cert}}

	encrypter := xmlenc.OAEP()
	encrypter.BlockCipher = xmlenc.AES128GCM

	for _, encryptedEl := range doc.Root().FindElements("./EncryptedAssertion") {
		assertionEl, err := sp.decryptElement(context.Background(), encryptedEl)
		require.NoError(t, err)

		reencrypted, err := (&elementEncrypter{certificate: cert, encrypter: encrypter}).encrypt("EncryptedAssertion", assertionEl)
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

	for i := 0; i < len(p); i++ {
		p[i] = tr.Next
		tr.Next += 2
	}

	return len(p), nil
}

func NewServiceProviderTest(t *testing.T) *ServiceProviderTest {
	setTestNow(t, fixtureNow)

	RandReader = &testRandomReader{}

	test := ServiceProviderTest{}
	test.AuthnRequest = golden.Get(t, "SP_AuthnRequest")
	test.CapturedSamlResponse = golden.Get(t, "SP_SamlResponse")
	test.Key = mustParsePrivateKey(golden.Get(t, "sp_key.pem")).(*rsa.PrivateKey)
	test.Certificate = mustParseCertificate(golden.Get(t, "sp_cert.pem"))
	test.SamlResponse = withGCMEncryptedAssertions(t, test.CapturedSamlResponse, test.Key, test.Certificate)
	test.IDPMetadata = golden.Get(t, "SP_IDPMetadata")

	return &test
}

type xswPermutation struct {
	metadata  string
	now       time.Time
	base      string
	requestID string
}

func (test *ServiceProviderTest) serviceProvider(t *testing.T, idpMetadata []byte, metadataURL, acsURL string) ServiceProvider {
	t.Helper()

	s := ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadata: &EntityDescriptor{},
	}, Config: &ServiceProviderConfig{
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

func newTestAssertion(t *testing.T) (*ServiceProvider, *Assertion) {
	test := NewServiceProviderTest(t)
	s := &ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadata: &EntityDescriptor{},
	}, Config: &ServiceProviderConfig{
		Clock:       testClock{},
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
	}}
	require.NoError(t, xml.Unmarshal(test.IDPMetadata, &spStore(s).IDPMetadata))

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(test.SamlResponse))
	assertionEl, err := s.decryptElement(context.Background(), doc.Root().FindElement("//EncryptedAssertion"))
	require.NoError(t, err)

	doc = etree.NewDocument()
	doc.SetRoot(assertionEl)
	assertionBuf, err := doc.WriteToBytes()
	require.NoError(t, err)

	assertion := &Assertion{}
	require.NoError(t, xml.Unmarshal(assertionBuf, assertion))

	return s, assertion
}

func spConfig(sp *ServiceProvider) *ServiceProviderConfig {
	return sp.Config.(*ServiceProviderConfig)
}

func spStore(sp *ServiceProvider) *ServiceProviderStore {
	return sp.Store.(*ServiceProviderStore)
}

func cloneSP(sp *ServiceProvider) *ServiceProvider {
	store, config := *spStore(sp), *spConfig(sp)

	return NewServiceProvider(&store, &config)
}

func (sp *ServiceProvider) makeRedirectAuthenticationRequest(ctx context.Context, relayState string) (*url.URL, error) {
	req, err := sp.MakeAuthenticationRequestForBinding(ctx, HTTPRedirectBinding, HTTPPostBinding)
	if err != nil {
		return nil, err
	}

	return sp.RedirectURL(ctx, req, relayState)
}

func (sp *ServiceProvider) makePostAuthenticationRequest(ctx context.Context, relayState string) ([]byte, error) {
	req, err := sp.MakeAuthenticationRequestForBinding(ctx, HTTPPostBinding, HTTPPostBinding)
	if err != nil {
		return nil, err
	}

	return sp.PostForm(ctx, req, relayState, "")
}

func (sp *ServiceProvider) makePostSimpleSignAuthenticationRequest(ctx context.Context, relayState string) ([]byte, error) {
	req, err := sp.MakeAuthenticationRequestForBinding(ctx, HTTPPostSimpleSignBinding, HTTPPostBinding)
	if err != nil {
		return nil, err
	}

	return sp.PostSimpleSignForm(ctx, req, relayState, "")
}

func (sp *ServiceProvider) makeRedirectLogoutRequest(ctx context.Context, nameID, relayState string) (*url.URL, error) {
	req, err := sp.MakeLogoutRequestForBinding(ctx, HTTPRedirectBinding, nameID)
	if err != nil {
		return nil, err
	}

	return sp.RedirectURL(ctx, req, relayState)
}

func (sp *ServiceProvider) makePostLogoutRequest(ctx context.Context, nameID, relayState string) ([]byte, error) {
	req, err := sp.MakeLogoutRequestForBinding(ctx, HTTPPostBinding, nameID)
	if err != nil {
		return nil, err
	}

	return sp.PostForm(ctx, req, relayState, "")
}

func (sp *ServiceProvider) makePostSimpleSignLogoutRequest(ctx context.Context, nameID, relayState string) ([]byte, error) {
	req, err := sp.MakeLogoutRequestForBinding(ctx, HTTPPostSimpleSignBinding, nameID)
	if err != nil {
		return nil, err
	}

	return sp.PostSimpleSignForm(ctx, req, relayState, "")
}

func (sp *ServiceProvider) makeRedirectLogoutResponse(ctx context.Context, logoutRequestID, relayState string) (*url.URL, error) {
	resp, err := sp.MakeLogoutResponseForBinding(ctx, HTTPRedirectBinding, logoutRequestID)
	if err != nil {
		return nil, err
	}

	return sp.RedirectURL(ctx, resp, relayState)
}

func (sp *ServiceProvider) makePostLogoutResponse(ctx context.Context, logoutRequestID, relayState string) ([]byte, error) {
	resp, err := sp.MakeLogoutResponseForBinding(ctx, HTTPPostBinding, logoutRequestID)
	if err != nil {
		return nil, err
	}

	return sp.PostForm(ctx, resp, relayState, "")
}

func (sp *ServiceProvider) makePostSimpleSignLogoutResponse(ctx context.Context, logoutRequestID, relayState string) ([]byte, error) {
	resp, err := sp.MakeLogoutResponseForBinding(ctx, HTTPPostSimpleSignBinding, logoutRequestID)
	if err != nil {
		return nil, err
	}

	return sp.PostSimpleSignForm(ctx, resp, relayState, "")
}

func messagePostForm(message BrowserMessage, relayState string) []byte {
	parameter, destination := "SAMLRequest", ""

	switch message := message.(type) {
	case *AuthnRequest:
		destination = message.Destination
	case *LogoutRequest:
		destination = message.Destination
	case *LogoutResponse:
		parameter, destination = "SAMLResponse", message.Destination
	}

	return postMessageForm(parameter, destination, message.Element(), relayState, "")
}

func redirectURL(ctx context.Context, destination string, message *etree.Element, relayState string, sp *ServiceProvider) (*url.URL, error) {
	var signingContext *dsig.SigningContext

	if sp != nil && sp.signsAuthnRequests(ctx) {
		var err error
		if signingContext, err = sp.messageSigningContext(ctx, destination); err != nil {
			return nil, err
		}
	}

	return redirectURLWithContext(destination, "SAMLRequest", message, relayState, signingContext)
}
