// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"bytes"
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/xmlutil"
)

func soapLogoutTestIDP(t *testing.T) (*IdentityProviderTest, *logoutSessionProvider) {
	t.Helper()

	test, provider := logoutTestIDP(t)
	test.Config().SOAPLogoutURL = mustParseURL(soapLogoutTestURL)
	test.Config().Observer = logObserver(io.Discard)

	return test, provider
}

func soapLogoutRequestElement(t *testing.T, sp *Provider, mutate func(*saml.LogoutRequest)) (*etree.Element, string) {
	t.Helper()

	unsigned := *cloneSP(sp)
	spConfig(&unsigned).SignatureMethod, spConfig(&unsigned).Key = "", nil
	request, err := unsigned.MakeLogoutRequest(context.Background(), soapLogoutTestURL, "alice")
	require.NoError(t, err)

	if mutate != nil {
		mutate(request)
	}

	if spConfig(sp).SignatureMethod != "" {
		require.NoError(t, sp.SignLogoutRequest(context.Background(), request))
	}

	return request.Element(), request.ID
}

func soapLogoutEnvelope(t *testing.T, message *etree.Element) []byte {
	t.Helper()

	doc, envelope := xmlutil.NewSOAPEnvelope()
	envelope.CreateElement("soapenv:Body").AddChild(message)

	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	return buf
}

func soapLogoutPost(body []byte) *http.Request {
	r := httptest.NewRequest(http.MethodPost, soapLogoutTestURL, bytes.NewReader(body))
	r.Header.Set("Content-Type", "text/xml")

	return r
}

func soapLogoutRequest(t *testing.T, sp *Provider, mutate func(*saml.LogoutRequest)) (*http.Request, string) { //nolint:unparam // The helper is as it is in the tests of package samlidp, which use all of it.
	t.Helper()

	el, id := soapLogoutRequestElement(t, sp, mutate)

	return soapLogoutPost(soapLogoutEnvelope(t, el)), id
}

func serveSOAPLogout(test *IdentityProviderTest, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	test.IDP.ServeSOAPLogout(w, r)

	return w
}

func soapLogoutResponse(t *testing.T, w *httptest.ResponseRecorder) *saml.LogoutResponse {
	t.Helper()

	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	envelope := soapTestParseResponse(t, w)

	var body *etree.Element

	for _, child := range envelope.ChildElements() {
		if child.Tag == "Body" && child.NamespaceURI() == xmlutil.SOAPEnvelopeNS {
			body = child
		}
	}

	require.NotNil(t, body)
	require.Len(t, body.ChildElements(), 1)

	message := samlcore.DetachSOAPBodyChild(body.ChildElements()[0])
	assert.Equal(t, message.Tag, "LogoutResponse")

	verified, err := sigverify.VerifyEnveloped(message, sigverify.CertificateKeys([]*x509.Certificate{mustParseCertificate(golden.Get(t, "keys/idp_cert.pem"))}), anySignaturePolicy)
	require.NoError(t, err)

	response := &saml.LogoutResponse{}
	require.NoError(t, samlcore.UnmarshalElement(verified, response))

	return response
}

func assertLogoutStatus(t *testing.T, response *saml.LogoutResponse, top, second string) {
	t.Helper()

	assert.Equal(t, response.Status.StatusCode.Value, top)

	if second == "" {
		assert.Nil(t, response.Status.StatusCode.StatusCode)

		return
	}

	require.NotNil(t, response.Status.StatusCode.StatusCode)
	assert.Equal(t, response.Status.StatusCode.StatusCode.Value, second)
}
