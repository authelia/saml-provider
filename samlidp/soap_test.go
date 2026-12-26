// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestReceiveSOAPRequestMethod(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().Observer = logObserver(io.Discard)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/slo", nil)

	req, ok := test.IDP.receiveSOAPRequest(w, r, saml.EventLogout)
	require.False(t, ok)
	require.Nil(t, req)
	require.Equal(t, w.Code, http.StatusMethodNotAllowed)
}

func TestReceiveSOAPRequestFault(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().Observer = logObserver(io.Discard)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "https://idp.example.com/slo", strings.NewReader("<bad"))
	r.Header.Set("Content-Type", "text/xml")

	_, ok := test.IDP.receiveSOAPRequest(w, r, saml.EventLogout)
	require.False(t, ok)
	require.Equal(t, w.Code, http.StatusInternalServerError)
	require.True(t, strings.Contains(w.Body.String(), "soapenv:Client"))
}

func soapTestEnvelope(header, body string) string {
	var sb strings.Builder

	sb.WriteString(`<soapenv:Envelope xmlns:soapenv="` + xmlutil.SOAPEnvelopeNS + `">`)

	if header != "" {
		sb.WriteString(`<soapenv:Header>` + header + `</soapenv:Header>`)
	}

	sb.WriteString(`<soapenv:Body>` + body + `</soapenv:Body></soapenv:Envelope>`)

	return sb.String()
}

func soapTestHeader(attrs string) string {
	return `<ex:Block xmlns:ex="` + soapTestOtherNS + `" ` + attrs + `/>`
}

func soapTestParseResponse(t *testing.T, w *httptest.ResponseRecorder) *etree.Element {
	t.Helper()

	res := w.Result()

	defer res.Body.Close()

	mt, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	require.NoError(t, err)
	require.Equal(t, mt, "text/xml")
	require.Equal(t, res.Header.Get("Cache-Control"), "no-cache, no-store, must-revalidate, private")
	require.Equal(t, res.Header.Get("Pragma"), "no-cache")

	buf, err := io.ReadAll(res.Body)
	require.NoError(t, err)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(buf))

	root := doc.Root()
	require.Equal(t, root.Tag, "Envelope")
	require.Equal(t, root.NamespaceURI(), xmlutil.SOAPEnvelopeNS)

	return root
}
