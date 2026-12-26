// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
)

func TestInteropNodeSAML(t *testing.T) {
	for _, c := range readInteropNodeSAMLCases(t) {
		if c.Binding == interopNodeSAMLLogoutBinding {
			continue
		}

		t.Run(c.ID, func(t *testing.T) {
			emitInteropNodeSAML(t, c, runInteropCase(t, c))
		})
	}
}

func TestInteropNodeSAMLLogout(t *testing.T) {
	for _, c := range readInteropNodeSAMLCases(t) {
		if c.Binding != interopNodeSAMLLogoutBinding {
			continue
		}

		t.Run(c.ID, func(t *testing.T) {
			session := interopEmailSession()
			session.Index = "index-one"

			provider := &logoutSessionProvider{sessions: []*saml.Session{session}}

			w := serveInteropNodeSAMLLogout(t, c, provider, readInteropNodeSAMLRequest(t, c))
			require.Equal(t, http.StatusOK, w.Code, "%s", w.Body.String())
			assert.Equal(t, []*saml.Session{session}, provider.terminated)

			require.Len(t, provider.lookups, 1)
			require.NotNil(t, provider.lookups[0].Request.NameID)
			assert.Equal(t, session.NameID, provider.lookups[0].Request.NameID.Value)
			assert.Equal(t, session.NameIDFormat, provider.lookups[0].Request.NameID.Format)

			relayState := interopRelayStateInput.FindStringSubmatch(w.Body.String())
			require.NotNil(t, relayState, "%s", w.Body.String())
			assert.Equal(t, c.RelayState, html.UnescapeString(relayState[1]))

			match := interopResponseInput.FindStringSubmatch(w.Body.String())
			require.NotNil(t, match, "%s", w.Body.String())

			encoded := html.UnescapeString(match[1])

			decoded, err := base64.StdEncoding.DecodeString(encoded)
			require.NoError(t, err)

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromBytes(decoded))
			require.Equal(t, "LogoutResponse", doc.Root().Tag)
			assert.Equal(t, c.RequestID, doc.Root().SelectAttrValue("InResponseTo", ""))

			status := doc.Root().FindElement("./Status/StatusCode")
			require.NotNil(t, status)
			assert.Equal(t, saml.StatusSuccess, status.SelectAttrValue("Value", ""))

			emitInteropNodeSAML(t, c, encoded)
		})

		t.Run(c.ID+"/altered", func(t *testing.T) {
			provider := &logoutSessionProvider{sessions: []*saml.Session{interopEmailSession()}}

			w := serveInteropNodeSAMLLogout(t, c, provider, strings.Replace(readInteropNodeSAMLRequest(t, c), "RelayState=", "RelayState=x", 1))
			assert.Equal(t, http.StatusBadRequest, w.Code)
			assert.Empty(t, provider.terminated)
		})
	}
}

func TestInteropNodeSAMLLogoutRequest(t *testing.T) {
	idp, provider := newInteropLogoutIDP(t, "rsa-logout", interopServiceProviders["node-saml"])

	requireInteropRecorded(t, filepath.Join("node-saml", "logout-request.form"), startInteropLogout(t, idp, provider))

	if os.Getenv("SAML_INTEROP_UPDATE") == "1" {
		return
	}

	requireInteropLoggedOut(t, idp, provider, readInteropFile(t, filepath.Join("node-saml", "requests", "node-saml-logout-response.query")))
}

func readInteropNodeSAMLCases(t *testing.T) []interopCase {
	t.Helper()

	data, err := os.ReadFile(golden.Path(filepath.Join("interop", "node-saml", "cases.json")))
	require.NoError(t, err)

	var cases []interopCase
	require.NoError(t, json.Unmarshal(data, &cases))
	require.NotEmpty(t, cases)

	for i := range cases {
		extension := ".query"
		if cases[i].Binding == "post-signed" {
			extension = ".form"
		}

		cases[i].Request = filepath.Join("node-saml", "requests", cases[i].ID+extension)
		cases[i].RequestID = "id-" + cases[i].ID
	}

	return cases
}

func readInteropNodeSAMLRequest(t *testing.T, c interopCase) string {
	t.Helper()

	query, err := os.ReadFile(golden.Path(filepath.Join("interop", c.Request)))
	require.NoError(t, err)

	return string(query)
}

func serveInteropNodeSAMLLogout(t *testing.T, c interopCase, provider *logoutSessionProvider, query string) *httptest.ResponseRecorder {
	t.Helper()

	idp := newInteropIDP(t, c.IDPProfile)
	idpConfig(idp).LogoutURL = mustParseURL("https://idp.example.com/saml/slo")
	useSessionProvider(idp, provider)

	w := httptest.NewRecorder()
	idp.ServeSLO(w, httptest.NewRequest(http.MethodGet, idpConfig(idp).LogoutURL.String()+"?"+query, nil))

	return w
}

func emitInteropNodeSAML(t *testing.T, c interopCase, response string) {
	t.Helper()

	dir := os.Getenv("SAML_INTEROP_NODE_SAML_EMIT")
	if dir == "" {
		return
	}

	root, err := os.OpenRoot(dir)
	require.NoError(t, err)

	defer root.Close()

	require.NoError(t, root.WriteFile(c.ID, []byte(response), 0o600))
}
