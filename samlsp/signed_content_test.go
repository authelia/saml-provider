// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
)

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
