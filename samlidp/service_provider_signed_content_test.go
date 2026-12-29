// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/samlsp"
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

func TestParseResponseRejectsDeclarationUsedOnlyInSignature(t *testing.T) {
	test, body := signedResponseForSP(t)
	later := testNow().Add(10 * time.Hour)
	setTestNow(t, later)

	body = useInSignature(t, body, "IssueInstant")
	body = addAttributes(t, body, "<samlp:Response ", `xmlns:IssueInstant="`+later.UTC().Format(time.RFC3339)+`"`)

	_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)

	invalid, ok := errors.AsType[*samlsp.InvalidResponseError](err)
	require.True(t, ok, "got %v", err)
	assert.ErrorContains(t, invalid.PrivateErr, "response expired")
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

	invalid, ok := errors.AsType[*samlsp.InvalidResponseError](err)
	require.True(t, ok, "got %v", err)
	assert.ErrorContains(t, invalid.PrivateErr, "cannot validate signature on Response")
	assert.ErrorContains(t, invalid.PrivateErr, dsig.ErrInvalidSignature.Error())

	spConfig(&test.SP).SignatureVerifier = acceptingVerifier{}

	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(forgedBody), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	invalid, ok = errors.AsType[*samlsp.InvalidResponseError](err)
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

	for _, verifier := range []samlsp.SignatureVerifier{nil, acceptingVerifier{}} {
		spConfig(&test.SP).SignatureVerifier = verifier

		_, err = test.SP.ParseXMLResponse(context.Background(), []byte(inclusiveBody), []string{"id-request"}, spConfig(&test.SP).AcsURL)

		invalid, ok := errors.AsType[*samlsp.InvalidResponseError](err)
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

func signedResponseWithAttributes(t *testing.T, attributes ...saml.Attribute) (*IdentityProviderTest, string) {
	t.Helper()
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
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "session", NameID: "alice"}))

	if len(attributes) != 0 {
		req.Assertion.AttributeStatements = []saml.AttributeStatement{{Attributes: attributes}}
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

type acceptingVerifier struct{}

func (acceptingVerifier) VerifySignature(_ *samlsp.ValidationContext, el *etree.Element) (*etree.Element, error) {
	return el, nil
}
