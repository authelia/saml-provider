// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
)

func TestParseResponseRejectsExpiredResponseWithUnusedDeclarations(t *testing.T) {
	test, body := signedResponseForSP(t)
	issued := testNow()
	later := issued.Add(10 * time.Hour)
	setTestNow(t, later)

	_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.True(t, err != nil, "the response must have expired for this test to mean anything")

	now := later.UTC().Format(time.RFC3339)
	far := later.Add(100 * time.Hour).UTC().Format(time.RFC3339)
	body = addAttributes(t, body, "<samlp:Response ", `xmlns:IssueInstant="`+now+`"`)
	body = addAttributes(t, body, "<saml:Assertion ", `xmlns:IssueInstant="`+now+`"`)
	body = addAttributes(t, body, "<saml:Conditions ", `xmlns:NotOnOrAfter="`+far+`"`)
	body = addAttributes(t, body, "<saml:SubjectConfirmationData ", `xmlns:NotOnOrAfter="`+far+`"`)

	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	assert.NotNil(t, err)
}

func TestParseResponseRejectsOtherRequestWithUnusedDeclarations(t *testing.T) {
	test, body := signedResponseForSP(t)
	body = addAttributes(t, body, "<samlp:Response ", `xmlns:InResponseTo="id-other"`)
	body = addAttributes(t, body, "<saml:SubjectConfirmationData ", `xmlns:InResponseTo="id-other"`)

	_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-other"}, spConfig(&test.SP).AcsURL)
	assert.NotNil(t, err)
}

func TestParseResponseRejectsOtherRecipientWithUnusedDeclarations(t *testing.T) {
	test, body := signedResponseForSP(t)
	other := mustParseURL("https://other.example.com/acs")
	spConfig(&test.SP).AcsURL = other
	body = addAttributes(t, body, "<samlp:Response ", `xmlns:Destination="`+other.String()+`"`)
	body = addAttributes(t, body, "<saml:SubjectConfirmationData ", `xmlns:Recipient="`+other.String()+`"`)

	_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, other)
	assert.NotNil(t, err)
}

func TestParseResponseAcceptsUnusedDeclarationsThatChangeNothing(t *testing.T) {
	test, body := signedResponseForSP(t)
	body = addAttributes(t, body, "<samlp:Response ", `xmlns:unused="urn:example:unused"`)

	_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	assert.NoError(t, err)
}

func TestValidateLogoutResponseRejectsDestinationInUnusedDeclaration(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	setTestClock(t, time.Now)

	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())
	spConfig(&test.SP).SloURL = mustParseURL("https://sp.example.com/saml2/slo")
	spConfig(&test.SP).SignatureMethod = dsig.RSASHA256SignatureMethod
	spConfig(&test.SP).SendUnsignedAuthnRequests = false
	spConfig(&test.SP).MetadataURL = test.Config().MetadataURL

	sign := func(destination string) string {
		response, err := test.SP.MakeLogoutResponse(context.Background(), destination, "id-request")
		require.NoError(t, err)

		doc := etree.NewDocument()
		doc.SetRoot(response.Element())
		body, err := doc.WriteToString()
		require.NoError(t, err)

		return body
	}
	encode := func(body string) string { return base64.StdEncoding.EncodeToString([]byte(body)) }

	require.NoError(t, test.SP.ValidateLogoutResponseForm(context.Background(), encode(sign(spConfig(&test.SP).SloURL.String())), []string{"id-request"}))

	body := addAttributes(t, sign("https://other.example.com/slo"), "<samlp:LogoutResponse ", `xmlns:Destination="`+spConfig(&test.SP).SloURL.String()+`"`)
	assert.ErrorContains(t, privateError(test.SP.ValidateLogoutResponseForm(context.Background(), encode(body), []string{"id-request"})), "Destination")
}

func TestRemoveUnusedNamespaceDeclarations(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<a:root xmlns:a="urn:a" xmlns:b="urn:b" xmlns:c="urn:c" xmlns:d="urn:d" xmlns:e="urn:e" c:attr="1">`+
		`<b:child xmlns:unused="urn:u"/><x xmlns:e="urn:e"><e:y/></x></a:root>`))
	original, err := doc.WriteToString()
	require.NoError(t, err)

	stripped := removeUnusedNamespaceDeclarations(doc.Root())

	result := etree.NewDocument()
	result.SetRoot(stripped)
	got, err := result.WriteToString()
	require.NoError(t, err)
	assert.Equal(t, got, `<a:root xmlns:a="urn:a" xmlns:b="urn:b" xmlns:c="urn:c" c:attr="1">`+
		`<b:child/><x xmlns:e="urn:e"><e:y/></x></a:root>`)

	after, err := doc.WriteToString()
	require.NoError(t, err)
	assert.Equal(t, after, original, "the signed document must not change")
}

func TestUnmarshalElementIgnoresDeclarationsFromOutsideTheSubtree(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<a:root xmlns:a="urn:a">`+
		`<Value:outside xmlns:Value="forged"/><a:signed Value="original"/></a:root>`))

	var signed struct {
		Value string `xml:",attr"`
	}
	require.NoError(t, unmarshalElement(doc.Root().ChildElements()[1], &signed))
	assert.Equal(t, signed.Value, "original")
}

func TestParseResponseChecksAssertionOnlySignature(t *testing.T) {
	test, body := signedResponseForSP(t)
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(body))
	root := doc.Root()
	root.RemoveChild(root.SelectElement("Signature"))

	issued := testNow()
	later := issued.Add(10 * time.Hour)
	now := later.UTC().Format(time.RFC3339)
	far := later.Add(100 * time.Hour).UTC().Format(time.RFC3339)

	unsigned, err := doc.WriteToString()
	require.NoError(t, err)

	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(unsigned), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, err)

	root.CreateAttr("IssueInstant", now)

	unsigned, err = doc.WriteToString()
	require.NoError(t, err)

	setTestNow(t, later)

	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(unsigned), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.True(t, err != nil, "the assertion must have expired for this test to mean anything")

	altered := addAttributes(t, unsigned, "<saml:Assertion ", `xmlns:IssueInstant="`+now+`"`)
	altered = addAttributes(t, altered, "<saml:Conditions ", `xmlns:NotOnOrAfter="`+far+`"`)
	altered = addAttributes(t, altered, "<saml:SubjectConfirmationData ", `xmlns:NotOnOrAfter="`+far+`"`)
	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(altered), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	assert.NotNil(t, err)
}

func TestParseResponseKeepsAttributeValueTypes(t *testing.T) {
	var value struct {
		Value AttributeValue
	}

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<root xmlns:xs="http://www.w3.org/2001/XMLSchema"><Value xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">alice</Value></root>`))
	require.NoError(t, unmarshalElement(doc.Root(), &value))
	assert.Equal(t, value.Value.Type, "xs:string")
	assert.Equal(t, value.Value.Value, "alice")
}

func TestValidateLogoutResponseRedirectRejectsDestinationInUnusedDeclaration(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	setTestClock(t, time.Now)

	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())
	spConfig(&test.SP).SloURL = mustParseURL("https://sp.example.com/saml2/slo")
	spConfig(&test.SP).SignatureMethod = dsig.RSASHA256SignatureMethod
	spConfig(&test.SP).SendUnsignedAuthnRequests = false
	spConfig(&test.SP).MetadataURL = test.Config().MetadataURL

	response, err := test.SP.MakeLogoutResponse(context.Background(), "https://other.example.com/slo", "id-request")
	require.NoError(t, err)

	doc := etree.NewDocument()
	doc.SetRoot(response.Element())
	body, err := doc.WriteToString()
	require.NoError(t, err)
	body = addAttributes(t, body, "<samlp:LogoutResponse ", `xmlns:Destination="`+spConfig(&test.SP).SloURL.String()+`"`)

	var compressed bytes.Buffer

	w, err := flate.NewWriter(&compressed, flate.BestCompression)
	require.NoError(t, err)
	_, err = w.Write([]byte(body))
	require.NoError(t, err)
	require.NoError(t, w.Close())

	err = test.SP.ValidateLogoutResponseRedirect(context.Background(), &url.URL{RawQuery: "SAMLResponse=" + url.QueryEscape(base64.StdEncoding.EncodeToString(compressed.Bytes()))}, []string{"id-request"})
	assert.ErrorContains(t, privateError(err), "Destination")
}

func TestParseResponseRejectsDeclarationUsedOnlyInSignature(t *testing.T) {
	test, body := signedResponseForSP(t)
	later := testNow().Add(10 * time.Hour)
	setTestNow(t, later)

	body = useInSignature(t, body, "IssueInstant")
	body = addAttributes(t, body, "<samlp:Response ", `xmlns:IssueInstant="`+later.UTC().Format(time.RFC3339)+`"`)

	_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)

	invalid, ok := errors.AsType[*InvalidResponseError](err)
	require.True(t, ok, "got %v", err)
	assert.ErrorContains(t, invalid.PrivateErr, "response expired")
}

func TestValidateLogoutResponseFormRejectsDeclarationUsedOnlyInSignature(t *testing.T) {
	test, body := logoutResponseWithDeclarationUsedInSignature(t)

	err := test.SP.ValidateLogoutResponseForm(context.Background(), base64.StdEncoding.EncodeToString([]byte(body)), []string{"id-request"})
	assert.ErrorContains(t, privateError(err), "Destination")
}

func TestValidateLogoutResponseRedirectRejectsDeclarationUsedOnlyInSignature(t *testing.T) {
	test, body := logoutResponseWithDeclarationUsedInSignature(t)

	var compressed bytes.Buffer

	w, err := flate.NewWriter(&compressed, flate.BestCompression)
	require.NoError(t, err)
	_, err = w.Write([]byte(body))
	require.NoError(t, err)
	require.NoError(t, w.Close())

	err = test.SP.ValidateLogoutResponseRedirect(context.Background(), &url.URL{RawQuery: "SAMLResponse=" + url.QueryEscape(base64.StdEncoding.EncodeToString(compressed.Bytes()))}, []string{"id-request"})
	assert.ErrorContains(t, privateError(err), "Destination")
}

func TestRemoveUnusedNamespaceDeclarationsIgnoresSignatureContent(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<a:root xmlns:a="urn:a" xmlns:signed="urn:s" xmlns:onlysig="urn:o" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">`+
		`<ds:Signature><onlysig:x/><signed:x/></ds:Signature><signed:y/></a:root>`))

	result := etree.NewDocument()
	result.SetRoot(removeUnusedNamespaceDeclarations(doc.Root()))
	got, err := result.WriteToString()
	require.NoError(t, err)
	assert.Equal(t, got, `<a:root xmlns:a="urn:a" xmlns:signed="urn:s">`+
		`<ds:Signature><onlysig:x/><signed:x/></ds:Signature><signed:y/></a:root>`)
}

func TestParseResponseRefusesASignatureReferencingTheDocument(t *testing.T) {
	test, body := signedResponseForSP(t)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(body))

	response := doc.Root()
	signature := response.SelectElement("Signature")
	require.NotNil(t, signature)

	index := signature.Index()
	response.RemoveChild(signature)

	signingContext, err := test.IDP.defaultSigningContext(context.Background(), &signingExchange{})
	require.NoError(t, err)

	signingContext.IdAttribute = "NoSuchAttribute"

	forged, err := signingContext.ConstructSignature(response, true)
	require.NoError(t, err)
	require.Equal(t, "", forged.FindElement("./ds:SignedInfo/ds:Reference").SelectAttrValue("URI", "-"))

	response.InsertChildAt(index, forged)

	forgedBody, err := doc.WriteToString()
	require.NoError(t, err)

	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(forgedBody), []string{"id-request"}, spConfig(&test.SP).AcsURL)

	invalid, ok := errors.AsType[*InvalidResponseError](err)
	require.True(t, ok, "got %v", err)
	assert.ErrorContains(t, invalid.PrivateErr, "cannot validate signature on Response")
	assert.ErrorContains(t, invalid.PrivateErr, dsig.ErrInvalidSignature.Error())

	spConfig(&test.SP).SignatureVerifier = acceptingVerifier{}

	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(forgedBody), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	invalid, ok = errors.AsType[*InvalidResponseError](err)
	require.True(t, ok, "got %v", err)
	assert.ErrorContains(t, invalid.PrivateErr, dsig.ErrInvalidSignature.Error())

	spConfig(&test.SP).SignatureVerifier = nil

	response.RemoveChild(forged)

	signingContext.IdAttribute = "ID"

	resigned, err := signingContext.ConstructSignature(response, true)
	require.NoError(t, err)
	response.InsertChildAt(index, resigned)

	resignedBody, err := doc.WriteToString()
	require.NoError(t, err)

	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(resignedBody), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, err)
}

func TestServiceProviderRequireExclusiveCanonicalization(t *testing.T) {
	test, body := signedResponseForSP(t)
	spStore(&test.SP).ReplayStore = acceptingReplayStore{}

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(body))

	response := doc.Root()
	signature := response.SelectElement("Signature")
	require.NotNil(t, signature)

	index := signature.Index()
	response.RemoveChild(signature)

	signingContext, err := test.IDP.defaultSigningContext(context.Background(), &signingExchange{})
	require.NoError(t, err)

	signingContext.Canonicalizer = dsig.MakeC14N11Canonicalizer()

	inclusive, err := signingContext.ConstructSignature(response, true)
	require.NoError(t, err)
	response.InsertChildAt(index, inclusive)

	inclusiveBody, err := doc.WriteToString()
	require.NoError(t, err)

	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(inclusiveBody), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, err)

	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, err)

	spConfig(&test.SP).RequireExclusiveCanonicalization = true

	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, err)

	for _, verifier := range []SignatureVerifier{nil, acceptingVerifier{}} {
		spConfig(&test.SP).SignatureVerifier = verifier

		_, err = test.SP.ParseXMLResponse(context.Background(), []byte(inclusiveBody), []string{"id-request"}, spConfig(&test.SP).AcsURL)

		invalid, ok := errors.AsType[*InvalidResponseError](err)
		require.True(t, ok, "got %v", err)
		assert.ErrorContains(t, invalid.PrivateErr, "is not exclusive canonicalization")
	}
}

func addAttributes(t *testing.T, body, prefix, attributes string) string {
	t.Helper()

	start := strings.Index(body, prefix)
	require.True(t, start >= 0, "no %s in %s", prefix, body)

	end := start + strings.Index(body[start:], ">")
	if body[end-1] == '/' {
		end--
	}

	return body[:end] + " " + attributes + body[end:]
}

func signedResponseForSP(t *testing.T) (*IdentityProviderTest, string) {
	t.Helper()

	test, body := signedResponseWithAttributes(t)

	probe := *cloneSP(&test.SP)
	_, err := probe.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&probe).AcsURL)
	require.NoError(t, err)

	return test, body
}

func signedResponseWithAttributes(t *testing.T, attributes ...Attribute) (*IdentityProviderTest, string) {
	t.Helper()
	test := NewIdentityProviderTest(t, applyKey)
	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())

	metadata := test.SP.Metadata(context.Background())
	descriptor := &metadata.SPSSODescriptors[0]
	descriptor.KeyDescriptors = nil
	req := &IdpAuthnRequest{
		IDP:                     &test.IDP,
		HTTPRequest:             httptest.NewRequest("GET", "/", nil),
		Now:                     testNow(),
		serviceProviderMetadata: metadata,
		spSSODescriptor:         descriptor,
		acsEndpoint:             &descriptor.AssertionConsumerServices[0],
	}
	req.Request.ID = "id-request"
	req.Request.Issuer = &Issuer{Value: spConfig(&test.SP).MetadataURL.String()}
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &Session{ID: "session", NameID: "alice"}))

	if len(attributes) != 0 {
		req.Assertion.AttributeStatements = []AttributeStatement{{Attributes: attributes}}
	}

	require.NoError(t, req.MakeResponse())

	doc := etree.NewDocument()
	doc.SetRoot(req.responseEl)
	body, err := doc.WriteToString()
	require.NoError(t, err)

	return test, body
}

func useInSignature(t *testing.T, body, prefix string) string {
	t.Helper()

	const end = "</ds:Signature>"
	require.True(t, strings.Contains(body, end))

	return strings.Replace(body, end, "<"+prefix+":x/>"+end, 1)
}

func logoutResponseWithDeclarationUsedInSignature(t *testing.T) (*IdentityProviderTest, string) {
	t.Helper()
	test := NewIdentityProviderTest(t, applyKey)
	setTestClock(t, time.Now)

	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())
	spConfig(&test.SP).SloURL = mustParseURL("https://sp.example.com/saml2/slo")
	spConfig(&test.SP).SignatureMethod = dsig.RSASHA256SignatureMethod
	spConfig(&test.SP).SendUnsignedAuthnRequests = false
	spConfig(&test.SP).MetadataURL = test.Config().MetadataURL

	response, err := test.SP.MakeLogoutResponse(context.Background(), "https://other.example.com/slo", "id-request")
	require.NoError(t, err)

	doc := etree.NewDocument()
	doc.SetRoot(response.Element())
	body, err := doc.WriteToString()
	require.NoError(t, err)

	body = useInSignature(t, body, "Destination")

	return test, addAttributes(t, body, "<samlp:LogoutResponse ", `xmlns:Destination="`+spConfig(&test.SP).SloURL.String()+`"`)
}

type acceptingVerifier struct{}

func (acceptingVerifier) VerifySignature(*ValidationContext, *etree.Element) error {
	return nil
}
