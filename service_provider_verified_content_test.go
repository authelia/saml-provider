// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/timeutil"
)

func TestValidateLogoutResponseUsesSignedAttributesWhenSignaturePrefixIsRebound(t *testing.T) {
	for _, prefix := range []string{"ds", "zz"} {
		t.Run(prefix, func(t *testing.T) {
			test, body := signedLogoutResponseForOtherDestination(t)
			altered := rebindSignaturePrefix(t, body, "<samlp:LogoutResponse ",
				`xmlns:Destination="`+spConfig(&test.SP).SloURL.String()+`"`, "Destination", prefix)

			err := test.SP.ValidateLogoutResponseForm(context.Background(), base64.StdEncoding.EncodeToString([]byte(altered)), []string{"id-request"})
			assert.ErrorContains(t, privateError(err), "Destination")
		})
	}
}

func TestParseResponseUsesSignedAttributesWhenSignaturePrefixIsRebound(t *testing.T) {
	for _, prefix := range []string{"ds", "zz"} {
		t.Run(prefix, func(t *testing.T) {
			test, body := signedResponseForSP(t)
			later := testNow().Add(10 * time.Hour)
			setTestNow(t, later)
			altered := rebindSignaturePrefix(t, body, "<samlp:Response ",
				`xmlns:IssueInstant="`+later.UTC().Format(time.RFC3339)+`"`, "IssueInstant", prefix)

			_, err := test.SP.ParseXMLResponse(context.Background(), []byte(altered), []string{"id-request"}, spConfig(&test.SP).AcsURL)

			invalid, ok := errors.AsType[*InvalidResponseError](err)
			require.True(t, ok, "got %v", err)
			assert.ErrorContains(t, invalid.PrivateErr, "response expired")
		})
	}
}

func TestParseAssertionUsesSignedAttributesWhenSignaturePrefixIsRebound(t *testing.T) {
	test, body := signedResponseForSP(t)
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(body))
	doc.Root().RemoveChild(doc.Root().SelectElement("Signature"))

	issued := testNow()
	later := issued.Add(DefaultMaxIssueDelay + timeutil.DefaultMaxClockSkew)
	now := later.UTC().Format(time.RFC3339)
	doc.Root().CreateAttr("IssueInstant", now)
	unsigned, err := doc.WriteToString()
	require.NoError(t, err)

	altered := rebindSignaturePrefix(t, unsigned, "<saml:Assertion ", `xmlns:IssueInstant="`+now+`"`, "IssueInstant", "ds")

	setTestNow(t, later)

	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(altered), []string{"id-request"}, spConfig(&test.SP).AcsURL)

	invalid, ok := errors.AsType[*InvalidResponseError](err)
	require.True(t, ok, "got %v", err)
	assert.ErrorContains(t, invalid.PrivateErr, "assertion expired at")
}

func TestSignatureVerifierPathIgnoresReboundSignaturePrefix(t *testing.T) {
	for _, prefix := range []string{"ds", "zz"} {
		t.Run(prefix, func(t *testing.T) {
			test, body := signedLogoutResponseForOtherDestination(t)
			spConfig(&test.SP).SignatureVerifier = recordingVerifier{}
			altered := rebindSignaturePrefix(t, body, "<samlp:LogoutResponse ",
				`xmlns:Destination="`+spConfig(&test.SP).SloURL.String()+`"`, "Destination", prefix)

			err := test.SP.ValidateLogoutResponseForm(context.Background(), base64.StdEncoding.EncodeToString([]byte(altered)), []string{"id-request"})
			assert.ErrorContains(t, privateError(err), "Destination")
		})
	}
}

func TestElementToBytesDoesNotRebindDeclarationOnSubtree(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<a:root xmlns:a="urn:a"><b:signed xmlns:b="urn:b"><c:x xmlns:c="urn:c"/></b:signed><b:out xmlns:b="urn:other"/></a:root>`))

	buf, err := elementToBytes(doc.Root().ChildElements()[0])
	require.NoError(t, err)
	assert.Contains(t, string(buf), `xmlns:b="urn:b"`)
	assert.False(t, strings.Contains(string(buf), "urn:other"))
}

func TestParseArtifactResponseUsesSignedAttributes(t *testing.T) {
	test, body := signedResponseForSP(t)
	issued := testNow()

	inner := etree.NewDocument()
	require.NoError(t, inner.ReadFromString(body))

	artifact := etree.NewElement("samlp:ArtifactResponse")
	artifact.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	artifact.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")
	artifact.CreateAttr("ID", "id-artifact-response")
	artifact.CreateAttr("InResponseTo", "id-artifact")
	artifact.CreateAttr("Version", "2.0")
	artifact.CreateAttr("IssueInstant", issued.UTC().Format(time.RFC3339))
	status := artifact.CreateElement("samlp:Status")
	status.CreateElement("samlp:StatusCode").CreateAttr("Value", StatusSuccess)
	artifact.AddChild(inner.Root())

	req := &IdpAuthnRequest{IDP: &test.IDP}
	signingContext, err := req.IDP.defaultSigningContext(context.Background(), &signingExchange{})
	require.NoError(t, err)
	signed, err := signingContext.SignEnveloped(artifact)
	require.NoError(t, err)

	doc := etree.NewDocument()
	doc.SetRoot(signed)
	signedBody, err := doc.WriteToString()
	require.NoError(t, err)

	parse := func(xml string) error {
		parsed := etree.NewDocument()
		require.NoError(t, parsed.ReadFromString(xml))
		_, err := spParseArtifactResponse(t.Context(), &test.SP, parsed.Root(), []string{"id-request"}, "id-artifact", testNow(), spConfig(&test.SP).AcsURL)

		return err
	}
	require.NoError(t, parse(signedBody))

	later := issued.Add(10 * time.Hour)
	setTestNow(t, later)
	altered := addAttributes(t, signedBody, "<samlp:ArtifactResponse ", `xmlns:IssueInstant="`+later.UTC().Format(time.RFC3339)+`"`)

	err = parse(altered)

	invalid, ok := errors.AsType[*InvalidResponseError](err)
	require.True(t, ok, "got %v", err)
	assert.ErrorContains(t, invalid.PrivateErr, "response expired")
}

func TestVerifySignatureReturnsOnlyWhatTheSignatureCovers(t *testing.T) {
	test, body := signedLogoutResponseForOtherDestination(t)
	altered := addAttributes(t, body, "<samlp:LogoutResponse ", `xmlns:Destination="https://sp.example.com/saml2/slo"`)
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(altered))

	verified, err := test.SP.verifySignature(context.Background(), doc.Root())
	require.NoError(t, err)
	assert.Nil(t, verified.SelectAttr("xmlns:Destination"))
	assert.Equal(t, verified.SelectAttrValue("Destination", ""), "https://other.example.com/slo")
}

func TestElementToBytesUsesBindingsInScopeAtTheElement(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<a:root xmlns:a="urn:a" xmlns:b="urn:outer">`+
		`<a:el><a:inner xmlns:b="urn:inner"><b:x/></a:inner><a:n><a:m><b:y/></a:m></a:n></a:el></a:root>`))

	buf, err := elementToBytes(doc.Root().ChildElements()[0])
	require.NoError(t, err)

	parsed := etree.NewDocument()
	require.NoError(t, parsed.ReadFromBytes(buf))
	assert.Equal(t, parsed.Root().SelectAttrValue("xmlns:b", ""), "urn:outer")
	assert.Equal(t, parsed.Root().FindElement(".//y").NamespaceURI(), "urn:outer")
	assert.Equal(t, parsed.Root().FindElement(".//x").NamespaceURI(), "urn:inner")
}

func TestElementToBytesLeavesInnerDeclarationsWithDescendants(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<a:root xmlns:a="urn:a"><a:el><c:x xmlns:c="urn:c"/></a:el></a:root>`))

	buf, err := elementToBytes(doc.Root().ChildElements()[0])
	require.NoError(t, err)

	parsed := etree.NewDocument()
	require.NoError(t, parsed.ReadFromBytes(buf))
	assert.Nil(t, parsed.Root().SelectAttr("xmlns:c"))
	assert.Equal(t, parsed.Root().FindElement(".//x").NamespaceURI(), "urn:c")
}

func TestElementToBytesCopiesDefaultNamespaceInScope(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<a:root xmlns:a="urn:a" xmlns="urn:default"><el/></a:root>`))

	buf, err := elementToBytes(doc.Root().ChildElements()[0])
	require.NoError(t, err)

	parsed := etree.NewDocument()
	require.NoError(t, parsed.ReadFromBytes(buf))
	assert.Equal(t, parsed.Root().NamespaceURI(), "urn:default")
}

func TestElementToBytesReturnsErrorForInvalidNamespaceContext(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<a:root xmlns:a="urn:a" xmlns:xmlns="urn:reserved"><a:el/></a:root>`))

	_, err := elementToBytes(doc.Root().ChildElements()[0])
	assert.NotNil(t, err)
}

func rebindSignaturePrefix(t *testing.T, body, rootPrefix, attributes, used, prefix string) string {
	t.Helper()

	start := strings.Index(body, rootPrefix)
	require.True(t, start >= 0)
	head, rest := body[:start], body[start:]
	require.True(t, strings.Contains(rest, signatureDeclaration))

	open := "<" + prefix + ":Signature>"
	shut := "</" + prefix + ":Signature>"
	rest = strings.Replace(rest, signatureDeclaration, open, 1)
	end := strings.Index(rest, "</ds:Signature>")
	require.True(t, end >= 0)

	deep := "<" + prefix + `:deep xmlns:` + prefix + `="urn:other"/>`
	for range 12 {
		deep = "<n>" + deep + "</n>"
	}

	rest = rest[:end] + "<" + used + ":x/>" + deep + shut + rest[end+len("</ds:Signature>"):]

	declarations := `xmlns:ds="` + dsig.Namespace + `"`
	if prefix != "ds" {
		declarations += ` xmlns:` + prefix + `="` + dsig.Namespace + `"`
	}

	return addAttributes(t, head+rest, rootPrefix, declarations+" "+attributes)
}

func signedLogoutResponseForOtherDestination(t *testing.T) (*IdentityProviderTest, string) {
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

	return test, body
}

type recordingVerifier struct{}

func (recordingVerifier) VerifySignature(validationContext *ValidationContext, el *etree.Element) error {
	_, err := validationContext.Validate(el)
	return err
}
