// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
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

func (recordingVerifier) VerifySignature(validationContext *ValidationContext, el *etree.Element) (*etree.Element, error) {
	return validationContext.Validate(el)
}
