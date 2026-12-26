// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestSignedMessagesWithLineBreaksVerifyOnceParsed(t *testing.T) {
	for name, produce := range lineBreakMessages {
		t.Run(name, func(t *testing.T) {
			test := lineBreakIDP(t)
			message := produce(t, test)

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromString(normalizedByXMLParser(message)))

			certificates := sigverify.CertificateKeys([]*x509.Certificate{test.Config().SigningKeys[0].Certificate, spConfig(&test.SP).Certificate})

			verified, err := sigverify.VerifyEnveloped(doc.Root(), certificates, anySignaturePolicy)
			require.NoError(t, err)

			assert.Contains(t, lineBreakValues(verified), lineBreakText)
		})
	}
}

func TestXMLSec1VerifiesResponseWithLineBreaks(t *testing.T) {
	xmlsec1, err := exec.LookPath("xmlsec1")
	if err != nil {
		t.Skip("xmlsec1 is not installed")
	}

	test := lineBreakIDP(t)
	path := filepath.Join(t.TempDir(), "response.xml")
	require.NoError(t, os.WriteFile(path, []byte(lineBreakMessages["ResponseOnHTTPPost"](t, test)), 0o600))

	certPath := filepath.Join(t.TempDir(), "cert.pem")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: test.Config().SigningKeys[0].Certificate.Raw}), 0o600))

	out, err := exec.Command(xmlsec1, "--verify", "--lax-key-search", "--id-attr:ID", "urn:oasis:names:tc:SAML:2.0:protocol:Response",
		"--id-attr:ID", "urn:oasis:names:tc:SAML:2.0:assertion:Assertion", "--pubkey-cert-pem", certPath, path).CombinedOutput()
	require.NoError(t, err, "xmlsec1: %s", out)
}

func TestServiceProviderReadsLineBreaksOfAnAttribute(t *testing.T) {
	testCases := []struct {
		name string
		have bool
	}{{name: "Encrypted", have: true}, {name: "NotEncrypted", have: false}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := lineBreakIDP(t)
			req := lineBreakAuthnRequest(t, test, tc.have)

			form, err := req.PostBinding()
			require.NoError(t, err)

			message, err := base64.StdEncoding.DecodeString(form.SAMLResponse)
			require.NoError(t, err)
			assert.Equal(t, tc.have, strings.Contains(string(message), "EncryptedAssertion"))

			assertion, err := test.SP.ParseXMLResponse(context.Background(), message, []string{"id-request"}, spConfig(&test.SP).AcsURL)
			require.NoError(t, privateError(err))

			require.Len(t, assertion.Assertion().AttributeStatements, 1)
			attribute := assertion.Assertion().AttributeStatements[0].Attributes[0]
			assert.Equal(t, lineBreakText, attribute.FriendlyName)
			assert.Equal(t, lineBreakText, attribute.Values[0].Value)
		})
	}
}

func TestSOAPMessageWithLineBreaksIsVerifiedAsItWasSent(t *testing.T) {
	test, _ := soapLogoutTestIDP(t)

	el, _ := soapLogoutRequestElement(t, &test.SP, func(request *saml.LogoutRequest) { request.Extensions = lineBreakExtensions() })
	doc, envelope := xmlutil.NewSOAPEnvelope()
	doc.WriteSettings = etree.WriteSettings{CanonicalText: true, CanonicalAttrVal: true}

	envelope.CreateElement("soapenv:Body").AddChild(el)

	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	response := soapLogoutResponse(t, serveSOAPLogout(test, soapLogoutPost(body)))
	assert.Equal(t, saml.StatusSuccess, response.Status.StatusCode.Value)

	message, err := soapResponseMessage(body, "logout")
	require.NoError(t, err)

	parsed := etree.NewDocument()
	require.NoError(t, parsed.ReadFromString(normalizedByXMLParser(string(message))))

	_, err = sigverify.VerifyEnveloped(parsed.Root(), sigverify.CertificateKeys([]*x509.Certificate{spConfig(&test.SP).Certificate}), anySignaturePolicy)
	assert.NoError(t, err)
}

func TestRedirectBindingKeepsLineBreaks(t *testing.T) {
	test := lineBreakIDP(t)
	request := lineBreakLogoutRequest(t, test)

	u, err := test.SP.RedirectURL(context.Background(), request, "relay")
	require.NoError(t, err)

	compressed, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	require.NoError(t, err)

	message, err := io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
	require.NoError(t, err)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(normalizedByXMLParser(string(message))))
	assert.Contains(t, lineBreakValues(doc.Root()), lineBreakText)
}

func TestAssertionURIKeepsLineBreaks(t *testing.T) {
	f := newURIFixture(t)
	stored := f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())
	stored.CreateElement("saml:Advice").SetText(lineBreakText)

	w := f.get("ID=" + queryTestStoredAssertionID)
	require.Equal(t, http.StatusOK, w.Code)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(normalizedByXMLParser(w.Body.String())))
	assert.Contains(t, lineBreakValues(doc.Root()), lineBreakText)
}

func TestVerifiedMetadataKeepsLineBreaks(t *testing.T) {
	test := lineBreakIDP(t)
	signed := lineBreakMessages["Metadata"](t, test)

	verified, err := (&saml.MetadataVerifier{Clock: testClock{}, Certificates: []*x509.Certificate{test.Config().SigningKeys[0].Certificate}}).Verify([]byte(signed))
	require.NoError(t, err)

	var metadata saml.EntityDescriptor

	require.NoError(t, xml.Unmarshal([]byte(normalizedByXMLParser(string(verified))), &metadata))
	assert.Equal(t, lineBreakText, metadata.Organization.OrganizationNames[0].Value)
}

func lineBreakIDP(t *testing.T) *IdentityProviderTest {
	t.Helper()

	test := NewIdentityProviderTest(t, applyKey)
	holdCertificatesToValidity(test)

	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())
	spConfig(&test.SP).SignatureMethod = dsig.RSASHA256SignatureMethod
	spConfig(&test.SP).SendUnsignedAuthnRequests = false

	return test
}

func lineBreakAuthnRequest(t *testing.T, test *IdentityProviderTest, encrypted bool) *AuthnRequest {
	t.Helper()

	metadata := test.SP.Metadata(context.Background())
	descriptor := &metadata.SPSSODescriptors[0]

	if !encrypted {
		descriptor.KeyDescriptors = nil
	}

	test.Config().EncryptionKeyEnforcer = DefaultEncryptionKeyEnforcer{IgnoreValidityPeriod: true, MinimumRSAKeySize: 1024}

	req := &AuthnRequest{
		IDP:                     &test.IDP,
		HTTPRequest:             httptest.NewRequest(http.MethodGet, "/", nil),
		Now:                     testNow(),
		serviceProviderMetadata: metadata,
		spSSODescriptor:         descriptor,
		acsEndpoint:             &descriptor.AssertionConsumerServices[0],
	}
	req.Request.ID = "id-request"
	req.Request.Issuer = &saml.Issuer{Value: spConfig(&test.SP).MetadataURL.String()}

	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "session", NameID: "alice"}))

	req.Assertion.AttributeStatements = []saml.AttributeStatement{{Attributes: []saml.Attribute{{
		Name:         "address",
		FriendlyName: lineBreakText,
		Values:       []saml.AttributeValue{{Type: "xs:string", Value: lineBreakText}},
	}}}}
	require.NoError(t, req.MakeResponse())

	return req
}

func lineBreakLogoutRequest(t *testing.T, test *IdentityProviderTest) *saml.LogoutRequest {
	t.Helper()

	unsigned := *cloneSP(&test.SP)
	spConfig(&unsigned).SignatureMethod = ""
	spConfig(&unsigned).SendUnsignedAuthnRequests = true

	request, err := unsigned.MakeLogoutRequest(context.Background(), "https://idp.example.com/slo", lineBreakText)
	require.NoError(t, err)

	request.Extensions = lineBreakExtensions()
	require.NoError(t, test.SP.SignLogoutRequest(context.Background(), request))

	return request
}

func lineBreakExtensions() *saml.ProtocolExtensions {
	return &saml.ProtocolExtensions{Elements: []saml.ExtensionElement{{
		XMLName: xml.Name{Space: "urn:example", Local: "Note"},
		Attrs:   []xml.Attr{{Name: xml.Name{Local: "note"}, Value: lineBreakText}},
		Content: lineBreakText,
	}}}
}

func formMessage(t *testing.T, form []byte, field string) string {
	t.Helper()

	match := regexp.MustCompile(`name="` + field + `" value="([^"]*)"`).FindSubmatch(form)
	require.NotNil(t, match)

	message, err := base64.StdEncoding.DecodeString(html.UnescapeString(string(match[1])))
	require.NoError(t, err)

	return string(message)
}

func normalizedByXMLParser(document string) string {
	document = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(document)

	return regexp.MustCompile(`"[^"<]*"`).ReplaceAllStringFunc(document, func(value string) string {
		return strings.NewReplacer("\n", " ", "\t", " ").Replace(value)
	})
}

func lineBreakValues(el *etree.Element) []string {
	values := make([]string, 0, 1+len(el.Attr))
	values = append(values, el.Text())

	for _, attr := range el.Attr {
		values = append(values, attr.Value)
	}

	for _, child := range el.ChildElements() {
		values = append(values, lineBreakValues(child)...)
	}

	return values
}
