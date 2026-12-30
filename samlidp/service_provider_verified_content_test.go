// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/samlsp"
)

func TestParseResponseUsesSignedAttributesWhenSignaturePrefixIsRebound(t *testing.T) {
	for _, prefix := range []string{"ds", "zz"} {
		t.Run(prefix, func(t *testing.T) {
			test, body := signedResponseForSP(t)
			later := testNow().Add(10 * time.Hour)
			setTestNow(t, later)
			altered := rebindSignaturePrefix(t, body, "<samlp:Response ",
				`xmlns:IssueInstant="`+later.UTC().Format(time.RFC3339)+`"`, "IssueInstant", prefix)

			_, err := test.SP.ParseXMLResponse(context.Background(), []byte(altered), []string{"id-request"}, spConfig(&test.SP).AcsURL)

			invalid, ok := errors.AsType[*samlsp.InvalidResponseError](err)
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
	later := issued.Add(saml.DefaultMaxIssueDelay + timeutil.DefaultMaxClockSkew)
	now := later.UTC().Format(time.RFC3339)
	doc.Root().CreateAttr("IssueInstant", now)
	unsigned, err := doc.WriteToString()
	require.NoError(t, err)

	altered := rebindSignaturePrefix(t, unsigned, "<saml:Assertion ", `xmlns:IssueInstant="`+now+`"`, "IssueInstant", "ds")

	setTestNow(t, later)

	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(altered), []string{"id-request"}, spConfig(&test.SP).AcsURL)

	invalid, ok := errors.AsType[*samlsp.InvalidResponseError](err)
	require.True(t, ok, "got %v", err)
	assert.ErrorContains(t, invalid.PrivateErr, "assertion expired at")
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
	artifact.CreateElement("saml:Issuer").SetText(spStore(&test.SP).IDPMetadata.EntityID)
	status := artifact.CreateElement("samlp:Status")
	status.CreateElement("samlp:StatusCode").CreateAttr("Value", saml.StatusSuccess)
	artifact.AddChild(inner.Root())

	req := &AuthnRequest{IDP: &test.IDP}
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

	invalid, ok := errors.AsType[*samlsp.InvalidResponseError](err)
	require.True(t, ok, "got %v", err)
	assert.ErrorContains(t, invalid.PrivateErr, "response expired")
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

type recordingVerifier struct{}

func (recordingVerifier) VerifySignature(validationContext *samlsp.ValidationContext, el *etree.Element) (*etree.Element, error) {
	return validationContext.Validate(el)
}
