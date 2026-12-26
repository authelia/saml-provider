// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/samlsp"
	"authelia.com/provider/saml/testsaml"
	"authelia.com/provider/saml/xmlenc"
)

func TestIDPCanProduceMetadata(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	expected := &saml.EntityDescriptor{
		ValidUntil:    saml.RelaxedTime{Time: testNow().Add(saml.DefaultValidDuration)},
		CacheDuration: newXSDDuration(saml.DefaultValidDuration),
		EntityID:      "https://idp.example.com/saml/metadata",
		Extensions: &saml.Extensions{
			DigestMethods: []saml.DigestMethod{
				{Algorithm: "http://www.w3.org/2001/04/xmlenc#sha256"},
				{Algorithm: "http://www.w3.org/2001/04/xmldsig-more#sha384"},
				{Algorithm: "http://www.w3.org/2001/04/xmlenc#sha512"},
			},
			SigningMethods: []saml.SigningMethod{
				{Algorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", MinKeySize: 1024},
				{Algorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", MinKeySize: 1024},
				{Algorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", MinKeySize: 1024},
				{Algorithm: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", MinKeySize: 256},
				{Algorithm: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384", MinKeySize: 256},
				{Algorithm: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512", MinKeySize: 256},
			},
		},
		IDPSSODescriptors: []saml.IDPSSODescriptor{
			{
				SSODescriptor: saml.SSODescriptor{
					RoleDescriptor: saml.RoleDescriptor{
						ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
						KeyDescriptors: []saml.KeyDescriptor{
							{
								Use: "signing",
								KeyInfo: saml.KeyInfo{
									XMLName: xml.Name{},
									X509Data: saml.X509Data{
										X509Certificates: []saml.X509Certificate{
											{Data: "MIIB7zCCAVgCCQDFzbKIp7b3MTANBgkqhkiG9w0BAQUFADA8MQswCQYDVQQGEwJVUzELMAkGA1UECAwCR0ExDDAKBgNVBAoMA2ZvbzESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTEzMTAwMjAwMDg1MVoXDTE0MTAwMjAwMDg1MVowPDELMAkGA1UEBhMCVVMxCzAJBgNVBAgMAkdBMQwwCgYDVQQKDANmb28xEjAQBgNVBAMMCWxvY2FsaG9zdDCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEA1PMHYmhZj308kWLhZVT4vOulqx/9ibm5B86fPWwUKKQ2i12MYtz07tzukPymisTDhQaqyJ8Kqb/6JjhmeMnEOdTvSPmHO8m1ZVveJU6NoKRn/mP/BD7FW52WhbrUXLSeHVSKfWkNk6S4hk9MV9TswTvyRIKvRsw0X/gfnqkroJcCAwEAATANBgkqhkiG9w0BAQUFAAOBgQCMMlIO+GNcGekevKgkakpMdAqJfs24maGb90DvTLbRZRD7Xvn1MnVBBS9hzlXiFLYOInXACMW5gcoRFfeTQLSouMM8o57h0uKjfTmuoWHLQLi6hnF+cvCsEFiJZ4AbF+DgmO6TarJ8O05t8zvnOwJlNCASPZRH/JmF8tX0hoHuAQ=="},
										},
									},
								},
								EncryptionMethods: nil,
							},
							{
								Use: "encryption",
								KeyInfo: saml.KeyInfo{
									XMLName: xml.Name{},
									X509Data: saml.X509Data{
										X509Certificates: []saml.X509Certificate{
											{Data: encodeCertificate(test.Encryption.Certificate)},
										},
									},
								},
								EncryptionMethods: []saml.EncryptionMethod{
									{Algorithm: "http://www.w3.org/2009/xmlenc11#aes128-gcm"},
									{Algorithm: "http://www.w3.org/2009/xmlenc11#aes192-gcm"},
									{Algorithm: "http://www.w3.org/2009/xmlenc11#aes256-gcm"},
									{Algorithm: "http://www.w3.org/2001/04/xmlenc#aes128-cbc"},
									{Algorithm: "http://www.w3.org/2001/04/xmlenc#aes192-cbc"},
									{Algorithm: "http://www.w3.org/2001/04/xmlenc#aes256-cbc"},
									{Algorithm: "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"},
									{Algorithm: "http://www.w3.org/2009/xmlenc11#rsa-oaep"},
								},
							},
						},
					},
					NameIDFormats: []saml.NameIDFormat{saml.NameIDFormat("urn:oasis:names:tc:SAML:2.0:nameid-format:transient")},
				},
				SingleSignOnServices: []saml.Endpoint{
					{
						Binding:  "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
						Location: "https://idp.example.com/saml/sso",
					},
					{
						Binding:  "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
						Location: "https://idp.example.com/saml/sso",
					},
					{
						Binding:  "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST-SimpleSign",
						Location: "https://idp.example.com/saml/sso",
					},
				},
			},
		},
	}
	assert.Equal(t, expected, test.IDP.Metadata(context.Background()))
}

func TestIDPHTTPCanHandleMetadataRequest(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	w := httptest.NewRecorder()
	r, _ := http.NewRequest("GET", "https://idp.example.com/saml/metadata", nil)
	test.IDP.Handler(context.Background()).ServeHTTP(w, r)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "application/samlmetadata+xml", w.Header().Get("Content-type"))
	assert.True(t, strings.HasPrefix(w.Body.String(), "<EntityDescriptor"),
		w.Body.String())
}

func TestIDPCanHandleRequestWithNewSession(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(w http.ResponseWriter, _ *http.Request, req *AuthnRequest) *saml.Session {
			_, err := fmt.Fprintf(w, "RelayState: %s\nSAMLRequest: %s",
				req.RelayState, req.RequestBuffer)
			require.NoError(t, err)

			return nil
		},
	}

	w := httptest.NewRecorder()

	requestURL, err := spRedirectAuthenticationRequest(context.Background(), &test.SP, "ThisIsTheRelayState")
	assert.NoError(t, err)

	decodedRequest, err := testsaml.ParseRedirectRequest(requestURL)
	assert.NoError(t, err)
	golden.Assert(t, string(decodedRequest), "idp_authn_request.xml")
	assert.Equal(t, "ThisIsTheRelayState", requestURL.Query().Get("RelayState"))

	r, _ := http.NewRequest("GET", requestURL.String(), nil)
	test.IDP.ServeSSO(w, r)
	assert.Equal(t, 200, w.Code)
	golden.Assert(t, w.Body.String(), t.Name()+"_http_response_body")
}

func TestIDPCanHandleRequestWithExistingSession(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, _ *AuthnRequest) *saml.Session {
			return &saml.Session{
				ID:       "f00df00df00d",
				NameID:   "alice",
				UserName: "alice",
			}
		},
	}

	w := httptest.NewRecorder()
	requestURL, err := spRedirectAuthenticationRequest(context.Background(), &test.SP, "ThisIsTheRelayState")
	assert.NoError(t, err)

	decodedRequest, err := testsaml.ParseRedirectRequest(requestURL)
	assert.NoError(t, err)
	golden.Assert(t, string(decodedRequest), t.Name()+"_decodedRequest")

	r, _ := http.NewRequest("GET", requestURL.String(), nil)
	test.IDP.ServeSSO(w, r)
	assert.Equal(t, 200, w.Code)
	golden.Assert(t, w.Body.String(), t.Name()+"_http_response_body")
}

func TestIDPCanHandlePostRequestWithExistingSession(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, _ *AuthnRequest) *saml.Session {
			return &saml.Session{
				ID:       "f00df00df00d",
				NameID:   "alice",
				UserName: "alice",
			}
		},
	}

	w := httptest.NewRecorder()

	authRequest, err := test.SP.MakeAuthenticationRequest(context.Background(), test.SP.GetSSOBindingLocation(context.Background(), saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	assert.NoError(t, err)
	authRequestBuf, err := xml.Marshal(authRequest)
	assert.NoError(t, err)

	q := url.Values{}
	q.Set("SAMLRequest", base64.StdEncoding.EncodeToString(authRequestBuf))
	q.Set("RelayState", "ThisIsTheRelayState")

	r, _ := http.NewRequest("POST", "https://idp.example.com/saml/sso", strings.NewReader(q.Encode()))
	r.Header.Set("Content-type", "application/x-www-form-urlencoded")

	test.IDP.ServeSSO(w, r)
	assert.Equal(t, 200, w.Code)
	golden.Assert(t, w.Body.String(), t.Name()+"_http_response_body")
}

func TestIDPRejectsInvalidRequest(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, _ *AuthnRequest) *saml.Session {
			panic("not reached")
		},
	}

	w := httptest.NewRecorder()
	r, _ := http.NewRequest("GET", "https://idp.example.com/saml/sso?RelayState=ThisIsTheRelayState&SAMLRequest=XXX", nil)
	test.IDP.ServeSSO(w, r)
	assert.Equal(t, http.StatusBadRequest, w.Code)

	w = httptest.NewRecorder()
	r, _ = http.NewRequest("POST", "https://idp.example.com/saml/sso",
		strings.NewReader("RelayState=ThisIsTheRelayState&SAMLRequest=XXX"))
	r.Header.Set("Content-type", "application/x-www-form-urlencoded")
	test.IDP.ServeSSO(w, r)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestIDPCanParse(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	r, _ := http.NewRequest("GET", "https://idp.example.com/saml/sso?RelayState=ThisIsTheRelayState&SAMLRequest=lJJBayoxFIX%2FypC9JhnU5wszAz7lgWCLaNtFd5fMbQ1MkmnunVb%2FfUfbUqEgdhs%2BTr5zkmLW8S5s8KVD4mzvm0Cl6FIwEciRCeCRDFuznd2sTD5Upk2Ro42NyGZEmNjFMI%2BBOo9pi%2BnVWbzfrEqxY27JSEntEPfg2waHNnpJ4JtcgiWRLfoLXYBjwDfu6p%2B8JIoiWy5K4eqBUipXIzVRUwXKKtRK53qkJ3qqQVuNPUjU4TIQQ%2BBS5EqPBzofKH2ntBn%2FMervo8jWnyX%2BuVC78FwKkT1gopNKX1JUxSklXTMIfM0gsv8xeeDL%2BPGk7%2FF0Qg0GdnwQ1cW5PDLUwFDID6uquO1Dlot1bJw9%2FPLRmia%2BzRMCYyk4dSiq6205QSDXOxfy3KAq5Pkvqt4DAAD%2F%2Fw%3D%3D", nil)
	req, err := NewAuthnRequest(&test.IDP, r)
	assert.NoError(t, err)
	assert.NoError(t, req.Validate())

	r, _ = http.NewRequest("GET", "https://idp.example.com/saml/sso?RelayState=ThisIsTheRelayState", nil)
	_, err = NewAuthnRequest(&test.IDP, r)
	assert.Equal(t, errorDebug(err), "cannot decompress request: unexpected EOF")

	r, _ = http.NewRequest("GET", "https://idp.example.com/saml/sso?RelayState=ThisIsTheRelayState&SAMLRequest=NotValidBase64", nil)
	_, err = NewAuthnRequest(&test.IDP, r)
	assert.Equal(t, errorDebug(err), "cannot decode request: illegal base64 data at input byte 12")

	r, _ = http.NewRequest("GET", "https://idp.example.com/saml/sso?RelayState=ThisIsTheRelayState&SAMLRequest=bm90IGZsYXRlIGVuY29kZWQ%3D", nil)
	_, err = NewAuthnRequest(&test.IDP, r)
	assert.Equal(t, errorDebug(err), "cannot decompress request: flate: corrupt input before offset 1")

	r, _ = http.NewRequest("FROBNICATE", "https://idp.example.com/saml/sso?RelayState=ThisIsTheRelayState&SAMLRequest=lJJBayoxFIX%2FypC9JhnU5wszAz7lgWCLaNtFd5fMbQ1MkmnunVb%2FfUfbUqEgdhs%2BTr5zkmLW8S5s8KVD4mzvm0Cl6FIwEciRCeCRDFuznd2sTD5Upk2Ro42NyGZEmNjFMI%2BBOo9pi%2BnVWbzfrEqxY27JSEntEPfg2waHNnpJ4JtcgiWRLfoLXYBjwDfu6p%2B8JIoiWy5K4eqBUipXIzVRUwXKKtRK53qkJ3qqQVuNPUjU4TIQQ%2BBS5EqPBzofKH2ntBn%2FMervo8jWnyX%2BuVC78FwKkT1gopNKX1JUxSklXTMIfM0gsv8xeeDL%2BPGk7%2FF0Qg0GdnwQ1cW5PDLUwFDID6uquO1Dlot1bJw9%2FPLRmia%2BzRMCYyk4dSiq6205QSDXOxfy3KAq5Pkvqt4DAAD%2F%2Fw%3D%3D", nil)
	_, err = NewAuthnRequest(&test.IDP, r)
	assert.Equal(t, errorDebug(err), `the method "FROBNICATE" is not GET or POST`)
}

func TestIDPCanValidate(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req := AuthnRequest{
		Now: testNow(),
		IDP: &test.IDP,
		RequestBuffer: []byte("" +
			"<AuthnRequest xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
			"  AssertionConsumerServiceURL=\"https://sp.example.com/saml2/acs\" " +
			"  Destination=\"https://idp.example.com/saml/sso\" " +
			"  ID=\"id-00020406080a0c0e10121416181a1c1e\" " +
			"  IssueInstant=\"2015-12-01T01:57:09Z\" ProtocolBinding=\"\" " +
			"  Version=\"2.0\">" +
			"  <Issuer xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" " +
			"    Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:entity\">https://sp.example.com/saml2/metadata</Issuer>" +
			"  <NameIDPolicy xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
			"    AllowCreate=\"true\">urn:oasis:names:tc:SAML:2.0:nameid-format:transient</NameIDPolicy>" +
			"</AuthnRequest>"),
	}
	assert.NoError(t, req.Validate())
	assert.NotNil(t, req.serviceProviderMetadata)
	assert.Equal(t, &saml.IndexedEndpoint{
		Binding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST", Location: "https://sp.example.com/saml2/acs",
		Index: 1,
	}, req.acsEndpoint)

	req = AuthnRequest{
		Now:           testNow(),
		IDP:           &test.IDP,
		RequestBuffer: []byte("<AuthnRequest"),
	}
	assert.Equal(t, errorDebug(req.Validate()), "XML syntax error on line 1: unexpected EOF")

	req = AuthnRequest{
		Now: testNow(),
		IDP: &test.IDP,
		RequestBuffer: []byte("" +
			"<AuthnRequest xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
			"  AssertionConsumerServiceURL=\"https://sp.example.com/saml2/acs\" " +
			"  Destination=\"https://idp.wrongDestination.com/saml/sso\" " +
			"  ID=\"id-00020406080a0c0e10121416181a1c1e\" " +
			"  IssueInstant=\"2015-12-01T01:57:09Z\" ProtocolBinding=\"\" " +
			"  Version=\"2.0\">" +
			"  <Issuer xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" " +
			"    Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:entity\">https://sp.example.com/saml2/metadata</Issuer>" +
			"  <NameIDPolicy xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
			"    AllowCreate=\"true\">urn:oasis:names:tc:SAML:2.0:nameid-format:transient</NameIDPolicy>" +
			"</AuthnRequest>"),
	}
	assert.Equal(t, errorDebug(req.Validate()), "expected destination to be \"https://idp.example.com/saml/sso\", not \"https://idp.wrongDestination.com/saml/sso\"")

	req = AuthnRequest{
		Now: testNow(),
		IDP: &test.IDP,
		RequestBuffer: []byte("" +
			"<AuthnRequest xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
			"  AssertionConsumerServiceURL=\"https://sp.example.com/saml2/acs\" " +
			"  Destination=\"https://idp.example.com/saml/sso\" " +
			"  ID=\"id-00020406080a0c0e10121416181a1c1e\" " +
			"  IssueInstant=\"2014-12-01T01:57:09Z\" ProtocolBinding=\"\" " +
			"  Version=\"2.0\">" +
			"  <Issuer xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" " +
			"    Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:entity\">https://sp.example.com/saml2/metadata</Issuer>" +
			"  <NameIDPolicy xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
			"    AllowCreate=\"true\">urn:oasis:names:tc:SAML:2.0:nameid-format:transient</NameIDPolicy>" +
			"</AuthnRequest>"),
	}
	assert.Equal(t, errorDebug(req.Validate()), "request expired at 2014-12-01 01:58:39 +0000 UTC")

	req = AuthnRequest{
		Now: testNow(),
		IDP: &test.IDP,
		RequestBuffer: []byte("" +
			"<AuthnRequest xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
			"  AssertionConsumerServiceURL=\"https://sp.example.com/saml2/acs\" " +
			"  Destination=\"https://idp.example.com/saml/sso\" " +
			"  ID=\"id-00020406080a0c0e10121416181a1c1e\" " +
			"  IssueInstant=\"2015-12-01T01:57:09Z\" ProtocolBinding=\"\" " +
			"  Version=\"4.2\">" +
			"  <Issuer xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" " +
			"    Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:entity\">https://sp.example.com/saml2/metadata</Issuer>" +
			"  <NameIDPolicy xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
			"    AllowCreate=\"true\">urn:oasis:names:tc:SAML:2.0:nameid-format:transient</NameIDPolicy>" +
			"</AuthnRequest>"),
	}
	assert.Equal(t, errorDebug(req.Validate()), "expected SAML request version 2.0 got 4.2")

	req = AuthnRequest{
		Now: testNow(),
		IDP: &test.IDP,
		RequestBuffer: []byte("" +
			"<AuthnRequest xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
			"  AssertionConsumerServiceURL=\"https://sp.example.com/saml2/acs\" " +
			"  Destination=\"https://idp.example.com/saml/sso\" " +
			"  ID=\"id-00020406080a0c0e10121416181a1c1e\" " +
			"  IssueInstant=\"2015-12-01T01:57:09Z\" ProtocolBinding=\"\" " +
			"  Version=\"2.0\">" +
			"  <Issuer xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" " +
			"    Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:entity\">https://unknownSP.example.com/saml2/metadata</Issuer>" +
			"  <NameIDPolicy xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
			"    AllowCreate=\"true\">urn:oasis:names:tc:SAML:2.0:nameid-format:transient</NameIDPolicy>" +
			"</AuthnRequest>"),
	}
	assert.Equal(t, errorDebug(req.Validate()), "cannot handle request from unknown service provider https://unknownSP.example.com/saml2/metadata")

	req = AuthnRequest{
		Now: testNow(),
		IDP: &test.IDP,
		RequestBuffer: []byte("" +
			"<AuthnRequest xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
			"  AssertionConsumerServiceURL=\"https://unknown.example.com/saml2/acs\" " +
			"  Destination=\"https://idp.example.com/saml/sso\" " +
			"  ID=\"id-00020406080a0c0e10121416181a1c1e\" " +
			"  IssueInstant=\"2015-12-01T01:57:09Z\" ProtocolBinding=\"\" " +
			"  Version=\"2.0\">" +
			"  <Issuer xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" " +
			"    Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:entity\">https://sp.example.com/saml2/metadata</Issuer>" +
			"  <NameIDPolicy xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
			"    AllowCreate=\"true\">urn:oasis:names:tc:SAML:2.0:nameid-format:transient</NameIDPolicy>" +
			"</AuthnRequest>"),
	}
	assert.Equal(t, errorDebug(req.Validate()), "cannot find assertion consumer service: file does not exist")
}

func TestIDPMakeAssertion(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req := AuthnRequest{
		Now: testNow(),
		IDP: &test.IDP,
		RequestBuffer: []byte("" +
			"<AuthnRequest xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
			"  AssertionConsumerServiceURL=\"https://sp.example.com/saml2/acs\" " +
			"  Destination=\"https://idp.example.com/saml/sso\" " +
			"  ID=\"id-00020406080a0c0e10121416181a1c1e\" " +
			"  IssueInstant=\"2015-12-01T01:57:09Z\" ProtocolBinding=\"\" " +
			"  Version=\"2.0\">" +
			"  <Issuer xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" " +
			"    Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:entity\">https://sp.example.com/saml2/metadata</Issuer>" +
			"  <NameIDPolicy xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
			"    AllowCreate=\"true\">urn:oasis:names:tc:SAML:2.0:nameid-format:transient</NameIDPolicy>" +
			"</AuthnRequest>"),
	}
	req.HTTPRequest, _ = http.NewRequest("POST", "http://idp.example.com/saml/sso", nil)
	assert.NoError(t, req.Validate())

	err := DefaultAssertionMaker{}.MakeAssertion(context.Background(), &req, &saml.Session{
		ID:       "f00df00df00d",
		NameID:   "alice",
		UserName: "alice",
	})
	assert.NoError(t, err)

	expected := &saml.Assertion{
		ID:           "id-00020406080a0c0e10121416181a1c1e20222426",
		IssueInstant: saml.RelaxedTime{Time: testNow()},
		Version:      "2.0",
		Issuer: saml.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  "https://idp.example.com/saml/metadata",
		},
		Signature: nil,
		Subject: &saml.Subject{
			NameID: &saml.NameID{Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient", NameQualifier: "https://idp.example.com/saml/metadata", SPNameQualifier: "https://sp.example.com/saml2/metadata", Value: testTransientNameID},
			SubjectConfirmations: []saml.SubjectConfirmation{
				{
					Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
					SubjectConfirmationData: &saml.SubjectConfirmationData{
						Address:      "",
						InResponseTo: "id-00020406080a0c0e10121416181a1c1e",
						NotOnOrAfter: saml.RelaxedTime{Time: testNow().Add(saml.DefaultMaxIssueDelay)},
						Recipient:    "https://sp.example.com/saml2/acs",
					},
				},
			},
		},
		Conditions: &saml.Conditions{
			NotBefore:    saml.RelaxedTime{Time: testNow().Add(-timeutil.DefaultMaxClockSkew)},
			NotOnOrAfter: saml.RelaxedTime{Time: testNow().Add(saml.DefaultMaxIssueDelay)},
			AudienceRestrictions: []saml.AudienceRestriction{
				{
					Audiences: []saml.Audience{{Value: "https://sp.example.com/saml2/metadata"}},
				},
			},
		},
		AuthnStatements: []saml.AuthnStatement{
			{
				AuthnInstant: saml.RelaxedTime{Time: time.Time{}},
				SessionIndex: "",
				AuthnContext: saml.AuthnContext{
					AuthnContextClassRef: &saml.AuthnContextClassRef{Value: "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"},
				},
			},
		},
		AttributeStatements: nil,
	}
	assert.Equal(t, expected, req.Assertion)

	test.Config().AttributeReleasePolicy = releaseEveryAttribute
	err = DefaultAssertionMaker{}.MakeAssertion(context.Background(), &req, &saml.Session{
		ID:             "f00df00df00d",
		CreateTime:     testNow(),
		ExpireTime:     testNow().Add(time.Hour),
		Index:          "9999",
		NameID:         "ba5eba11",
		Groups:         []string{"Users", "Administrators", "♀"},
		UserName:       "alice",
		UserEmail:      "alice@example.com",
		UserCommonName: "Alice Smith",
		UserSurname:    "Smith",
		UserGivenName:  "Alice",
	})
	assert.NoError(t, err)

	expectedAttributes := []saml.Attribute{
		{
			FriendlyName: "uid",
			Name:         "urn:oid:0.9.2342.19200300.100.1.1",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Attrs:        []xml.Attr{x500EncodingAttr()},
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "alice",
				},
			},
		},
		{
			FriendlyName: "mail",
			Name:         "urn:oid:0.9.2342.19200300.100.1.3",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Attrs:        []xml.Attr{x500EncodingAttr()},
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "alice@example.com",
				},
			},
		},
		{
			FriendlyName: "eduPersonPrincipalName",
			Name:         "urn:oid:1.3.6.1.4.1.5923.1.1.1.6",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Attrs:        []xml.Attr{x500EncodingAttr()},
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "alice@example.com",
				},
			},
		},
		{
			FriendlyName: "sn",
			Name:         "urn:oid:2.5.4.4",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Attrs:        []xml.Attr{x500EncodingAttr()},
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "Smith",
				},
			},
		},
		{
			FriendlyName: "givenName",
			Name:         "urn:oid:2.5.4.42",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Attrs:        []xml.Attr{x500EncodingAttr()},
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "Alice",
				},
			},
		},
		{
			FriendlyName: "cn",
			Name:         "urn:oid:2.5.4.3",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Attrs:        []xml.Attr{x500EncodingAttr()},
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "Alice Smith",
				},
			},
		},
		{
			FriendlyName: "eduPersonAffiliation",
			Name:         "urn:oid:1.3.6.1.4.1.5923.1.1.1.1",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Attrs:        []xml.Attr{x500EncodingAttr()},
			Values: []saml.AttributeValue{
				{
					Type:  "xs:string",
					Value: "Users",
				},
				{
					Type:  "xs:string",
					Value: "Administrators",
				},
				{
					Type:  "xs:string",
					Value: "♀",
				},
			},
		},
	}

	require.Len(t, req.Assertion.AttributeStatements, 1)
	assert.Equal(t, expectedAttributes, req.Assertion.AttributeStatements[0].Attributes)
}

func TestIDPMarshalAssertion(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().AttributeReleasePolicy = releaseEveryAttribute
	req := AuthnRequest{
		Now: testNow(),
		IDP: &test.IDP,
		RequestBuffer: []byte("" +
			"<AuthnRequest xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
			"  AssertionConsumerServiceURL=\"https://sp.example.com/saml2/acs\" " +
			"  Destination=\"https://idp.example.com/saml/sso\" " +
			"  ID=\"id-00020406080a0c0e10121416181a1c1e\" " +
			"  IssueInstant=\"2015-12-01T01:57:09Z\" ProtocolBinding=\"\" " +
			"  Version=\"2.0\">" +
			"  <Issuer xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" " +
			"    Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:entity\">https://sp.example.com/saml2/metadata</Issuer>" +
			"  <NameIDPolicy xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
			"    AllowCreate=\"true\">urn:oasis:names:tc:SAML:2.0:nameid-format:transient</NameIDPolicy>" +
			"</AuthnRequest>"),
	}
	req.HTTPRequest, _ = http.NewRequest("POST", "http://idp.example.com/saml/sso", nil)
	err := req.Validate()
	assert.NoError(t, err)
	err = DefaultAssertionMaker{}.MakeAssertion(context.Background(), &req, &saml.Session{
		ID:       "f00df00df00d",
		NameID:   "alice",
		UserName: "alice",
	})
	assert.NoError(t, err)
	err = req.MakeAssertionEl()
	assert.NoError(t, err)

	expectedPlaintext := "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"id-00020406080a0c0e10121416181a1c1e20222426\" IssueInstant=\"2015-12-01T01:57:09Z\" Version=\"2.0\" xmlns:xs=\"http://www.w3.org/2001/XMLSchema\"><saml:Issuer Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:entity\">https://idp.example.com/saml/metadata</saml:Issuer><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/><ds:Reference URI=\"#id-00020406080a0c0e10121416181a1c1e20222426\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue>vITGFcBybsqaCV268CcHtG0VaphCEzyOZpbQwqwU65Y=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>bzd0Ks0gnoQC1fc5puJ0vcP819Qx4pPCoENYbgTj7lyTe9WFUXSEtbvFc8YbK9utQGi22+eGAR0SoG6a73VhTvJ4IroYbnf+ycyhYInFhHAMCuzdnCo7PVR72gpmfCnMyfuMkUf6KYm50g8POPyGt+C5fNs9nqZ8xriUWTbvt+c=</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIB7zCCAVgCCQDFzbKIp7b3MTANBgkqhkiG9w0BAQUFADA8MQswCQYDVQQGEwJVUzELMAkGA1UECAwCR0ExDDAKBgNVBAoMA2ZvbzESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTEzMTAwMjAwMDg1MVoXDTE0MTAwMjAwMDg1MVowPDELMAkGA1UEBhMCVVMxCzAJBgNVBAgMAkdBMQwwCgYDVQQKDANmb28xEjAQBgNVBAMMCWxvY2FsaG9zdDCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEA1PMHYmhZj308kWLhZVT4vOulqx/9ibm5B86fPWwUKKQ2i12MYtz07tzukPymisTDhQaqyJ8Kqb/6JjhmeMnEOdTvSPmHO8m1ZVveJU6NoKRn/mP/BD7FW52WhbrUXLSeHVSKfWkNk6S4hk9MV9TswTvyRIKvRsw0X/gfnqkroJcCAwEAATANBgkqhkiG9w0BAQUFAAOBgQCMMlIO+GNcGekevKgkakpMdAqJfs24maGb90DvTLbRZRD7Xvn1MnVBBS9hzlXiFLYOInXACMW5gcoRFfeTQLSouMM8o57h0uKjfTmuoWHLQLi6hnF+cvCsEFiJZ4AbF+DgmO6TarJ8O05t8zvnOwJlNCASPZRH/JmF8tX0hoHuAQ==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:transient\" NameQualifier=\"https://idp.example.com/saml/metadata\" SPNameQualifier=\"https://sp.example.com/saml2/metadata\">" + testTransientNameID + "</saml:NameID><saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData InResponseTo=\"id-00020406080a0c0e10121416181a1c1e\" NotOnOrAfter=\"2015-12-01T01:58:39Z\" Recipient=\"https://sp.example.com/saml2/acs\"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore=\"2015-12-01T01:54:09Z\" NotOnOrAfter=\"2015-12-01T01:58:39Z\"><saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant=\"0001-01-01T00:00:00Z\"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute xmlns:x500=\"urn:oasis:names:tc:SAML:2.0:profiles:attribute:X500\" FriendlyName=\"uid\" Name=\"urn:oid:0.9.2342.19200300.100.1.1\" NameFormat=\"urn:oasis:names:tc:SAML:2.0:attrname-format:uri\" x500:Encoding=\"LDAP\"><saml:AttributeValue xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:type=\"xs:string\">alice</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>"
	actualPlaintext := ""
	{
		doc := etree.NewDocument()
		doc.SetRoot(req.assertionEl)
		el := doc.FindElement("//EncryptedAssertion/EncryptedData")
		actualPlaintextBuf, err := xmlenc.Decrypt(test.SPKey, el)
		assert.NoError(t, err)

		actualPlaintext = string(actualPlaintextBuf)
	}

	assert.Equal(t, expectedPlaintext, actualPlaintext)

	doc := etree.NewDocument()
	doc.SetRoot(req.assertionEl)
	assertionBuffer, err := doc.WriteToBytes()
	assert.NoError(t, err)
	golden.Assert(t, string(assertionBuffer), t.Name()+"_encrypted_assertion")
}

func TestIDPMakeResponsePrivateKey(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	testMakeResponse(t, test)
}

func TestIDPMakeResponseSigner(t *testing.T) {
	test := NewIdentityProviderTest(t, applySigner)

	testMakeResponse(t, test)
}

func TestIDPWriteResponse(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req := AuthnRequest{
		Now:           testNow(),
		IDP:           &test.IDP,
		RelayState:    "THIS_IS_THE_RELAY_STATE",
		RequestBuffer: golden.Get(t, "TestIDPWriteResponse_RequestBuffer.xml"),
		responseEl:    etree.NewElement("THIS_IS_THE_SAML_RESPONSE"),
	}
	req.HTTPRequest, _ = http.NewRequest("POST", "http://idp.example.com/saml/sso", nil)
	err := req.Validate()
	assert.NoError(t, err)

	w := httptest.NewRecorder()
	err = req.WriteResponse(w)
	assert.NoError(t, err)
	assert.Equal(t, 200, w.Code)
	golden.Assert(t, w.Body.String(), t.Name()+"response.html")
}

func TestIDPIDPInitiatedNewSession(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(w http.ResponseWriter, _ *http.Request, req *AuthnRequest) *saml.Session {
			_, err := fmt.Fprintf(w, "RelayState: %s", req.RelayState)
			require.NoError(t, err)

			return nil
		},
	}

	w := httptest.NewRecorder()
	r, _ := http.NewRequest("GET", "https://idp.example.com/services/sp/whoami", nil)
	test.IDP.ServeIDPInitiated(w, r, IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String(), RelayState: "ThisIsTheRelayState"})
	assert.Equal(t, 200, w.Code)
	assert.Equal(t, "RelayState: ThisIsTheRelayState", w.Body.String())
}

func TestIDPIDPInitiatedExistingSession(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, _ *AuthnRequest) *saml.Session {
			return &saml.Session{
				ID:       "f00df00df00d",
				NameID:   "alice",
				UserName: "alice",
			}
		},
	}

	w := httptest.NewRecorder()
	r, _ := http.NewRequest("GET", "https://idp.example.com/services/sp/whoami", nil)
	test.IDP.ServeIDPInitiated(w, r, IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String(), RelayState: "ThisIsTheRelayState"})
	assert.Equal(t, 200, w.Code)
	golden.Assert(t, w.Body.String(), t.Name()+"_response")
}

func TestIDPIDPInitiatedBadServiceProvider(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, _ *AuthnRequest) *saml.Session {
			return &saml.Session{
				ID:       "f00df00df00d",
				NameID:   "alice",
				UserName: "alice",
			}
		},
	}

	w := httptest.NewRecorder()
	r, _ := http.NewRequest("GET", "https://idp.example.com/services/sp/whoami", nil)
	test.IDP.ServeIDPInitiated(w, r, IDPInitiatedRequest{ServiceProviderID: "https://wrong.url/metadata", RelayState: "ThisIsTheRelayState"})
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestIDPCanHandleUnencryptedResponse(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, _ *AuthnRequest) *saml.Session {
			return &saml.Session{ID: "f00df00df00d", UserName: "alice"}
		},
	}

	metadata := saml.EntityDescriptor{}
	err := xml.Unmarshal(
		golden.Get(t, "TestIDPCanHandleUnencryptedResponse_idp_metadata.xml"),
		&metadata)
	assert.NoError(t, err)

	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			if serviceProviderID == "https://gitlab.example.com/users/auth/saml/metadata" {
				return &metadata, nil
			}

			return nil, os.ErrNotExist
		},
	}

	req := AuthnRequest{
		Now:           testNow(),
		IDP:           &test.IDP,
		RequestBuffer: golden.Get(t, "TestIDPCanHandleUnencryptedResponse_request"),
	}
	req.HTTPRequest, _ = http.NewRequest("POST", "http://idp.example.com/saml/sso", nil)
	err = req.Validate()
	assert.NoError(t, err)
	err = DefaultAssertionMaker{}.MakeAssertion(context.Background(), &req, &saml.Session{
		ID:       "f00df00df00d",
		NameID:   "alice",
		UserName: "alice",
	})
	assert.NoError(t, err)
	err = req.MakeAssertionEl()
	assert.NoError(t, err)

	err = req.MakeResponse()
	assert.NoError(t, err)

	doc := etree.NewDocument()
	doc.SetRoot(req.responseEl)
	doc.Indent(2)
	responseStr, _ := doc.WriteToString()
	golden.Assert(t, responseStr, t.Name()+"_response")
}

func TestIDPRequestedAttributes(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	metadata := saml.EntityDescriptor{}
	err := xml.Unmarshal(golden.Get(t, "TestIDPRequestedAttributes_idp_metadata.xml"), &metadata)
	assert.NoError(t, err)

	requestURL, err := spRedirectAuthenticationRequest(context.Background(), &test.SP, "ThisIsTheRelayState")
	assert.NoError(t, err)

	r, _ := http.NewRequest("GET", requestURL.String(), nil)
	req, err := NewAuthnRequest(&test.IDP, r)
	req.serviceProviderMetadata = &metadata
	req.acsEndpoint = &metadata.SPSSODescriptors[0].AssertionConsumerServices[0]
	req.spSSODescriptor = &metadata.SPSSODescriptors[0]

	assert.NoError(t, err)
	err = DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{
		ID:             "f00df00df00d",
		NameID:         "alice",
		UserName:       "alice",
		UserEmail:      "alice@example.com",
		UserGivenName:  "Alice",
		UserSurname:    "Smith",
		UserCommonName: "Alice Smith",
	})
	assert.NoError(t, err)

	expectedAttributes := []saml.AttributeStatement{{
		Attributes: []saml.Attribute{
			{
				FriendlyName: "Email address",
				Name:         "email",
				NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
				Values: []saml.AttributeValue{
					{
						Type:  "xs:string",
						Value: "alice@example.com",
					},
				},
			},
			{
				FriendlyName: "Full name",
				Name:         "name",
				NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
				Values: []saml.AttributeValue{
					{
						Type:  "xs:string",
						Value: "Alice Smith",
					},
				},
			},
			{
				FriendlyName: "Given name",
				Name:         "first_name",
				NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
				Values: []saml.AttributeValue{
					{
						Type:  "xs:string",
						Value: "Alice",
					},
				},
			},
			{
				FriendlyName: "Family name",
				Name:         "last_name",
				NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
				Values: []saml.AttributeValue{
					{
						Type:  "xs:string",
						Value: "Smith",
					},
				},
			},
		},
	}}
	assert.Equal(t, expectedAttributes, req.Assertion.AttributeStatements)
}

func TestIDPNoDestination(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, _ *AuthnRequest) *saml.Session {
			return &saml.Session{ID: "f00df00df00d", UserName: "alice"}
		},
	}

	metadata := saml.EntityDescriptor{}
	err := xml.Unmarshal(golden.Get(t, "TestIDPNoDestination_idp_metadata.xml"), &metadata)
	assert.NoError(t, err)

	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			if serviceProviderID == "https://gitlab.example.com/users/auth/saml/metadata" {
				return &metadata, nil
			}

			return nil, os.ErrNotExist
		},
	}

	req := AuthnRequest{
		Now:           testNow(),
		IDP:           &test.IDP,
		RequestBuffer: golden.Get(t, "TestIDPNoDestination_request"),
	}
	req.HTTPRequest, _ = http.NewRequest("POST", "http://idp.example.com/saml/sso", nil)
	err = req.Validate()
	assert.NoError(t, err)
	err = DefaultAssertionMaker{}.MakeAssertion(context.Background(), &req, &saml.Session{
		ID:       "f00df00df00d",
		NameID:   "alice",
		UserName: "alice",
	})
	assert.NoError(t, err)
	err = req.MakeAssertionEl()
	assert.NoError(t, err)

	err = req.MakeResponse()
	assert.NoError(t, err)
}

func TestIDPRejectDecompressionBomb(t *testing.T) {
	test := NewIdentityProviderTest(t)
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(w http.ResponseWriter, _ *http.Request, req *AuthnRequest) *saml.Session {
			_, err := fmt.Fprintf(w, "RelayState: %s\nSAMLRequest: %s",
				req.RelayState, req.RequestBuffer)
			require.NoError(t, err)

			return nil
		},
	}

	data := bytes.Repeat([]byte("a"), 768*1024*1024)

	var compressed bytes.Buffer

	w, _ := flate.NewWriter(&compressed, flate.BestCompression)
	_, err := w.Write(data)
	assert.NoError(t, err)
	err = w.Close()
	assert.NoError(t, err)

	encoded := base64.StdEncoding.EncodeToString(compressed.Bytes())

	r, _ := http.NewRequest("GET", "/dontcare?"+url.Values{
		"SAMLRequest": {encoded},
	}.Encode(), nil)
	_, err = NewAuthnRequest(&test.IDP, r)
	assert.Equal(t, errorDebug(err), "request exceeds the limit of 24576 bytes")
}

func TestIDPHTTPCanHandleSSORequest(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	w := httptest.NewRecorder()

	const validRequest = `lJJBayoxFIX%2FypC9JhnU5wszAz7lgWCLaNtFd5fMbQ1MkmnunVb%2FfUfbUqEgdhs%2BTr5zkmLW8S5s8KVD4mzvm0Cl6FIwEciRCeCRDFuznd2sTD5Upk2Ro42NyGZEmNjFMI%2BBOo9pi%2BnVWbzfrEqxY27JSEntEPfg2waHNnpJ4JtcgiWRLfoLXYBjwDfu6p%2B8JIoiWy5K4eqBUipXIzVRUwXKKtRK53qkJ3qqQVuNPUjU4TIQQ%2BBS5EqPBzofKH2ntBn%2FMervo8jWnyX%2BuVC78FwKkT1gopNKX1JUxSklXTMIfM0gsv8xeeDL%2BPGk7%2FF0Qg0GdnwQ1cW5PDLUwFDID6uquO1Dlot1bJw9%2FPLRmia%2BzRMCYyk4dSiq6205QSDXOxfy3KAq5Pkvqt4DAAD%2F%2Fw%3D%3D`

	r, _ := http.NewRequest("GET", "https://idp.example.com/saml/sso?RelayState=ThisIsTheRelayState&"+
		"SAMLRequest="+validRequest, nil)
	test.IDP.Handler(context.Background()).ServeHTTP(w, r)
	assert.Equal(t, http.StatusOK, w.Code)

	w = httptest.NewRecorder()
	r, _ = http.NewRequest("GET", "https://idp.example.com/saml/sso?RelayState=ThisIsTheRelayState&"+
		"SAMLRequest=PEF1dGhuUmVxdWVzdA%3D%3D", nil)
	test.IDP.Handler(context.Background()).ServeHTTP(w, r)
	assert.Equal(t, http.StatusBadRequest, w.Code)

	{
		a, _ := url.QueryUnescape(validRequest)
		b, _ := base64.StdEncoding.DecodeString(a)
		c, _ := io.ReadAll(flate.NewReader(bytes.NewReader(b)))
		d := bytes.Replace(c, []byte("<AuthnRequest"), []byte("<AuthnRequest ::foo=\"bar\">]]"), 1)
		f := bytes.Buffer{}
		e, _ := flate.NewWriter(&f, flate.DefaultCompression)
		_, err := e.Write(d)
		assert.NoError(t, err)
		err = e.Close()
		assert.NoError(t, err)

		g := base64.StdEncoding.EncodeToString(f.Bytes())
		invalidRequest := url.QueryEscape(g)

		w = httptest.NewRecorder()
		r, _ = http.NewRequest("GET", "https://idp.example.com/saml/sso?RelayState=ThisIsTheRelayState&"+
			"SAMLRequest="+invalidRequest, nil)
		test.IDP.Handler(context.Background()).ServeHTTP(w, r)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	}
}

type IdentityProviderTest struct {
	SPKey         *rsa.PrivateKey
	SPCertificate *x509.Certificate
	SP            samlsp.Provider

	Key             crypto.Signer
	Signer          crypto.Signer
	Certificate     *x509.Certificate
	SessionProvider SessionProvider
	IDP             Provider

	Events     *saml.RecordingObserver
	Encryption saml.DecryptionKey
}

func mustParseURL(s string) url.URL {
	rv, err := url.Parse(s)
	if err != nil {
		panic(err)
	}

	return *rv
}

func mustParsePrivateKey(pemStr []byte) crypto.Signer {
	b, _ := pem.Decode(pemStr)
	if b == nil {
		panic("cannot parse PEM")
	}

	k, err := x509.ParsePKCS1PrivateKey(b.Bytes)
	if err != nil {
		panic(err)
	}

	return k
}

func mustParseCertificate(pemStr []byte) *x509.Certificate {
	b, _ := pem.Decode(pemStr)
	if b == nil {
		panic("cannot parse PEM")
	}

	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		panic(err)
	}

	return cert
}

type idpTestOpts struct {
	apply func(*testing.T, *IdentityProviderTest)
}

func NewIdentityProviderTest(t *testing.T, opts ...idpTestOpts) *IdentityProviderTest {
	test := IdentityProviderTest{}

	setTestNow(t, fixtureNow)

	saml.RandReader = &testRandomReader{}
	xmlenc.RandReader = rand.New(rand.NewSource(0)) //nolint:gosec  // deterministic random numbers for tests

	test.SPKey = mustParsePrivateKey(golden.Get(t, "sp_key.pem")).(*rsa.PrivateKey)
	test.SPCertificate = mustParseCertificate(golden.Get(t, "sp_cert.pem"))
	test.SP = samlsp.Provider{Store: &samlsp.Store{
		IDPMetadata: &saml.EntityDescriptor{},
	}, Config: &samlsp.Config{
		Clock:                                  testClock{},
		Key:                                    test.SPKey,
		Certificate:                            test.SPCertificate,
		MetadataURL:                            mustParseURL("https://sp.example.com/saml2/metadata"),
		AcsURL:                                 mustParseURL("https://sp.example.com/saml2/acs"),
		SendUnsignedAuthnRequests:              true,
		IgnoreSigningCertificateValidityPeriod: true,
	}}

	test.Certificate = mustParseCertificate(golden.Get(t, "idp_cert.pem"))

	test.Encryption = encryptionTestPair(t, 3, "idp encryption")

	test.Events = &saml.RecordingObserver{}

	test.IDP = Provider{Store: &Store{
		ServiceProviderProvider: &mockServiceProviderProvider{
			GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
				if serviceProviderID == spConfig(&test.SP).MetadataURL.String() {
					return withoutAlgorithms(test.SP.Metadata(context.Background())), nil
				}

				return nil, os.ErrNotExist
			},
		},
	}, Config: &Config{
		Clock:       testClock{},
		Observer:    test.Events,
		SigningKeys: []saml.SigningKey{{Certificate: test.Certificate}},
		MetadataURL: mustParseURL("https://idp.example.com/saml/metadata"),
		SSOURL:      mustParseURL("https://idp.example.com/saml/sso"),
		SessionProvider: &mockSessionProvider{
			GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, _ *AuthnRequest) *saml.Session {
				return nil
			},
		},
		EncryptionCertificate: test.Encryption.Certificate,
		EncryptionKey:         test.Encryption.Key,
		EncryptionKeyEnforcer: legacyFixtureEncryptionKeyEnforcer,
		SigningKeyEnforcer:    legacyFixtureSigningKeyEnforcer,

		IgnoreSigningCertificateValidityPeriod: true,
	}}

	for _, opt := range opts {
		opt.apply(t, &test)
	}

	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())

	return &test
}

func withoutAlgorithms(metadata *saml.EntityDescriptor) *saml.EntityDescriptor {
	metadata.Extensions = nil

	return metadata
}

type mockSessionProvider struct {
	GetSessionFunc func(w http.ResponseWriter, r *http.Request, req *AuthnRequest) *saml.Session
	Err            error
}

func (msp *mockSessionProvider) GetSession(_ context.Context, w http.ResponseWriter, r *http.Request, req *AuthnRequest) (*saml.Session, error) {
	if msp.Err != nil {
		return nil, msp.Err
	}

	return msp.GetSessionFunc(w, r, req), nil
}

type mockServiceProviderProvider struct {
	GetServiceProviderFunc func(ctx context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error)
}

func (mspp *mockServiceProviderProvider) GetServiceProvider(ctx context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
	return mspp.GetServiceProviderFunc(ctx, serviceProviderID)
}

func testMakeResponse(t *testing.T, test *IdentityProviderTest) {
	req := AuthnRequest{
		Now:           testNow(),
		IDP:           &test.IDP,
		RequestBuffer: golden.Get(t, "TestIDPMakeResponse_request_buffer"),
	}
	req.HTTPRequest, _ = http.NewRequest("POST", "http://idp.example.com/saml/sso", nil)
	err := req.Validate()
	assert.NoError(t, err)
	err = DefaultAssertionMaker{}.MakeAssertion(context.Background(), &req, &saml.Session{
		ID:       "f00df00df00d",
		NameID:   "alice",
		UserName: "alice",
	})
	assert.NoError(t, err)
	err = req.MakeAssertionEl()
	assert.NoError(t, err)

	req.assertionEl = etree.NewElement("this-is-an-encrypted-assertion")
	err = req.MakeResponse()
	assert.NoError(t, err)

	certificateStore := &dsig.MemoryX509CertificateStore{
		Roots: []*x509.Certificate{
			idpConfig(req.IDP).SigningKeys[0].Certificate,
		},
	}
	validationCtx := dsig.NewDefaultValidationContext(certificateStore)
	validationCtx.Clock = dsig.NewFakeClockAt(idpConfig(req.IDP).SigningKeys[0].Certificate.NotBefore)
	_, err = validationCtx.Validate(req.responseEl)
	assert.NoError(t, err)

	response := saml.Response{}
	err = unmarshalEtreeHack(req.responseEl, &response)
	assert.NoError(t, err)

	doc := etree.NewDocument()
	doc.SetRoot(req.responseEl)
	doc.Indent(2)
	responseStr, err := doc.WriteToString()
	assert.NoError(t, err)
	golden.Assert(t, responseStr, "TestIDPMakeResponse_response.xml")
}

func useSessionProvider(idp *Provider, provider SessionProvider) {
	idpConfig(idp).SessionProvider = provider
	idpStore(idp).LogoutSessionProvider, _ = provider.(LogoutSessionProvider)
	idpStore(idp).SessionParticipantProvider, _ = provider.(SessionParticipantProvider)
	idpStore(idp).LogoutStateProvider, _ = provider.(LogoutStateProvider)
	idpConfig(idp).LogoutResultHandler, _ = provider.(LogoutResultHandler)
	idpStore(idp).QuerySessionProvider, _ = provider.(QuerySessionProvider)
}

func cloneIDP(idp *Provider) *Provider {
	store, config := *idpStore(idp), *idpConfig(idp)
	config.SigningKeys = slices.Clone(config.SigningKeys)

	return New(&store, &config)
}

func idpConfig(idp *Provider) *Config {
	switch config := idp.Config.(type) {
	case *serviceProviderSignatureConfig:
		return config.Config
	case *logoutIdentityConfig:
		return config.Config
	default:
		return idp.Config.(*Config)
	}
}

func (test *IdentityProviderTest) Config() *Config {
	return idpConfig(&test.IDP)
}

func idpStore(idp *Provider) *Store {
	return idp.Store.(*Store)
}

func (test *IdentityProviderTest) Store() *Store {
	return idpStore(&test.IDP)
}
