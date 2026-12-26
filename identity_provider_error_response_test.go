// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"html"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWriteErrorResponseWritesSignedStatus(t *testing.T) {
	test, req := errorResponseRequest(t)

	w := httptest.NewRecorder()
	require.NoError(t, req.WriteErrorResponse(w, ErrNoPassive.WithStatusMessage("cannot <authenticate> passively")))

	assert.Contains(t, w.Body.String(), `action="https://sp.example.com/saml2/acs"`)
	assert.Contains(t, w.Body.String(), `name="RelayState" value="relay-&lt;state&gt;"`)

	doc, response := postedResponse(t, w.Body.String())
	assert.Equal(t, response.InResponseTo, "id-request")
	assert.Equal(t, response.Destination, "https://sp.example.com/saml2/acs")
	assert.Equal(t, response.Issuer.Value, test.Config().MetadataURL.String())
	assert.Equal(t, response.Status.StatusCode.Value, StatusResponder)
	require.NotNil(t, response.Status.StatusCode.StatusCode)
	assert.Equal(t, response.Status.StatusCode.StatusCode.Value, StatusNoPassive)
	require.NotNil(t, response.Status.StatusMessage)
	assert.Equal(t, response.Status.StatusMessage.Value, "cannot <authenticate> passively")

	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())
	assert.NoError(t, test.SP.validateSignature(context.Background(), doc.Root()))

	doc.Root().FindElement("./Status/StatusCode").CreateAttr("Value", StatusSuccess)
	assert.NotNil(t, test.SP.validateSignature(context.Background(), doc.Root()))
}

func TestWriteErrorResponseOmitsOptionalStatusParts(t *testing.T) {
	_, req := errorResponseRequest(t)

	w := httptest.NewRecorder()
	require.NoError(t, req.WriteErrorResponse(w, ErrInvalidRequest.WithStatusMessage("").WithDebug("never sent")))

	doc, response := postedResponse(t, w.Body.String())
	assert.Equal(t, response.Status.StatusCode.Value, StatusRequester)
	assert.Nil(t, response.Status.StatusCode.StatusCode)
	assert.Nil(t, response.Status.StatusMessage)
	assert.Nil(t, doc.Root().FindElement("./Status/StatusDetail"))
}

func TestWriteErrorResponseOfPlainError(t *testing.T) {
	_, req := errorResponseRequest(t)

	w := httptest.NewRecorder()
	require.NoError(t, req.WriteErrorResponse(w, errors.New("the database at 10.0.0.1 is down")))

	doc, response := postedResponse(t, w.Body.String())
	assert.Equal(t, response.Status.StatusCode.Value, StatusResponder)
	assert.Nil(t, response.Status.StatusCode.StatusCode)
	assert.Equal(t, response.Status.StatusMessage.Value, ErrServerError.StatusMessageField)

	decoded, err := doc.WriteToString()
	require.NoError(t, err)
	assert.False(t, strings.Contains(decoded, "10.0.0.1"))

	assert.ErrorContains(t, req.WriteErrorResponse(httptest.NewRecorder(), nil), "without an error")
}

func TestWriteErrorResponseDropsExistingAssertion(t *testing.T) {
	_, req := errorResponseRequest(t)
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &Session{ID: "session", NameID: "alice"}))
	require.NoError(t, req.MakeResponse())

	w := httptest.NewRecorder()
	require.NoError(t, req.WriteErrorResponse(w, ErrServerError.WithSecondLevel(StatusRequestDenied)))

	doc, response := postedResponse(t, w.Body.String())
	assert.Equal(t, response.Status.StatusCode.Value, StatusResponder)
	assert.Nil(t, response.Assertion)
	assert.Nil(t, response.EncryptedAssertion)
	assert.Nil(t, doc.Root().FindElement("./Assertion"))
	assert.Nil(t, doc.Root().FindElement("./EncryptedAssertion"))
}

func TestWriteErrorResponseRequiresValidatedACS(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req := &IdpAuthnRequest{IDP: &test.IDP, Now: testNow()}
	req.Request.AssertionConsumerServiceURL = "https://attacker.example.com/acs"

	w := httptest.NewRecorder()
	err := req.WriteErrorResponse(w, ErrInvalidRequest)

	assert.ErrorContains(t, err, "assertion consumer service")
	assert.Equal(t, w.Body.Len(), 0)
	assert.False(t, req.Respondable())
}

func TestWriteErrorResponseNeverSendsInvalidTopLevelStatus(t *testing.T) {
	for _, status := range []string{"", StatusSuccess, StatusNoPassive} {
		t.Run(status, func(t *testing.T) {
			_, req := errorResponseRequest(t)

			failure := &StatusError{ErrorField: "custom", TopLevelField: status, SecondLevelField: StatusNoPassive, HTTPStatusField: 400}
			assert.ErrorContains(t, failure.Validate(), "top-level status")

			w := httptest.NewRecorder()
			require.NoError(t, req.WriteErrorResponse(w, failure))

			_, response := postedResponse(t, w.Body.String())
			assert.Equal(t, response.Status.StatusCode.Value, StatusResponder)
			assert.Nil(t, response.Status.StatusCode.StatusCode)
		})
	}
}

func errorResponseRequest(t *testing.T) (*IdentityProviderTest, *IdpAuthnRequest) {
	t.Helper()
	test := NewIdentityProviderTest(t, applyKey)
	req, err := hardeningValidate(test, hardeningRequest(`ID="id-request"`, testNow(), hardeningIssuer))
	require.NoError(t, err)

	req.RelayState = "relay-<state>"

	return test, req
}

func postedResponse(t *testing.T, body string) (*etree.Document, Response) {
	t.Helper()

	const marker = `name="SAMLResponse" value="`

	start := strings.Index(body, marker)
	require.True(t, start >= 0, "no SAMLResponse in %q", body)
	encoded, _, _ := strings.Cut(body[start+len(marker):], `"`)
	buf, err := base64.StdEncoding.DecodeString(html.UnescapeString(encoded))
	require.NoError(t, err)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(buf))

	var response Response
	require.NoError(t, xml.Unmarshal(buf, &response))

	return doc, response
}
