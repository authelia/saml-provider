// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"io"
	"mime"
	"net/http/httptest"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/xmlutil"
)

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
