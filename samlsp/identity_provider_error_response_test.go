// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"html"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlidp"
)

func TestWriteErrorResponseWritesSignedStatus(t *testing.T) {
	test, req := errorResponseRequest(t)

	w := httptest.NewRecorder()
	require.NoError(t, req.WriteErrorResponse(w, saml.ErrNoPassive.WithStatusMessage("cannot <authenticate> passively")))

	assert.Contains(t, w.Body.String(), `action="https://sp.example.com/saml2/acs"`)
	assert.Contains(t, w.Body.String(), `name="RelayState" value="relay-&lt;state&gt;"`)

	doc, response := postedResponse(t, w.Body.String())
	assert.Equal(t, response.InResponseTo, "id-request")
	assert.Equal(t, response.Destination, "https://sp.example.com/saml2/acs")
	assert.Equal(t, response.Issuer.Value, test.Config().MetadataURL.String())
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusResponder)
	require.NotNil(t, response.Status.StatusCode.StatusCode)
	assert.Equal(t, response.Status.StatusCode.StatusCode.Value, saml.StatusNoPassive)
	require.NotNil(t, response.Status.StatusMessage)
	assert.Equal(t, response.Status.StatusMessage.Value, "cannot <authenticate> passively")

	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())
	assert.NoError(t, test.SP.validateSignature(context.Background(), doc.Root()))

	doc.Root().FindElement("./Status/StatusCode").CreateAttr("Value", saml.StatusSuccess)
	assert.NotNil(t, test.SP.validateSignature(context.Background(), doc.Root()))
}

func errorResponseRequest(t *testing.T) (*IdentityProviderTest, *samlidp.AuthnRequest) {
	t.Helper()
	test := NewIdentityProviderTest(t, applyKey)
	req, err := hardeningValidate(test, hardeningRequest(`ID="id-request"`, testNow(), hardeningIssuer))
	require.NoError(t, err)

	req.RelayState = "relay-<state>"

	return test, req
}

func postedResponse(t *testing.T, body string) (*etree.Document, saml.Response) {
	t.Helper()

	const marker = `name="SAMLResponse" value="`

	start := strings.Index(body, marker)
	require.True(t, start >= 0, "no SAMLResponse in %q", body)
	encoded, _, _ := strings.Cut(body[start+len(marker):], `"`)
	buf, err := base64.StdEncoding.DecodeString(html.UnescapeString(encoded))
	require.NoError(t, err)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(buf))

	var response saml.Response
	require.NoError(t, xml.Unmarshal(buf, &response))

	return doc, response
}
