// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
)

func TestInteropMessagesMetadata(t *testing.T) {
	metadata, err := xml.MarshalIndent(newInteropSP(t, "").Metadata(context.Background()), "", "  ")
	require.NoError(t, err)

	requireInteropRecorded(t, filepath.Join("messages", "sp.xml"), string(metadata))
}

func TestInteropDecryptsTripleDESOnRequest(t *testing.T) {
	// SAMLConformance §4.2.
	sp := newInteropSP(t, "idp.xml")
	spConfig(sp).ContentEncryptionMethods = []string{aes128GCM, aes256GCM, tripleDES}

	cases := readInteropMessages(t)
	i := slices.IndexFunc(cases, func(m interopMessage) bool { return m.ID == "idp-encrypted" })
	require.GreaterOrEqual(t, i, 0)

	r := cases[i].request(t, spConfig(sp).AcsURL.String())
	require.NoError(t, r.ParseForm())

	assertion, err := sp.ParseResponse(r, []string{interopMessageRequestID})
	require.NoError(t, err, "%s", interopPrivateError(err))
	assert.Equal(t, "alice@example.com", assertion.Assertion().Subject.NameID.Value)
}

func TestInteropMessagesSent(t *testing.T) {
	sp := newInteropSP(t, "idp.xml")

	redirect, err := spRedirectAuthenticationRequest(context.Background(), sp, "relay state")
	require.NoError(t, err)
	emitInteropMessage(t, "authn-request-redirect", redirect.RawQuery)

	post, err := spPostAuthenticationRequest(context.Background(), sp, "relay state")
	require.NoError(t, err)
	emitInteropMessage(t, "authn-request-post", interopForm(t, string(post), "SAMLRequest").Encode())

	redirect, err = spRedirectLogoutRequest(context.Background(), sp, "alice@example.com", "relay state")
	require.NoError(t, err)
	emitInteropMessage(t, "logout-request-redirect", redirect.RawQuery)

	post, err = spPostLogoutRequest(context.Background(), sp, "alice@example.com", "relay state")
	require.NoError(t, err)
	emitInteropMessage(t, "logout-request-post", interopForm(t, string(post), "SAMLRequest").Encode())
}

type interopMessage struct {
	ID          string `json:"id"`
	Role        string `json:"role"`
	Message     string `json:"message"`
	Binding     string `json:"binding"`
	File        string `json:"file"`
	Format      string `json:"format"`
	Unsolicited bool   `json:"unsolicited"`
	Error       string `json:"error"`
}

func (m interopMessage) request(t *testing.T, target string) *http.Request {
	t.Helper()

	message := readInteropFile(t, filepath.Join("messages", m.File))

	if m.Binding == "redirect" {
		return httptest.NewRequest(http.MethodGet, target+"?"+message, nil)
	}

	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(message))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return r
}

func newInteropSP(t *testing.T, metadata string) *Provider {
	t.Helper()

	setTestNow(t, interopInstant)

	key, cert := interopKey(t, "sp-rsa")
	sp := &Provider{Store: &Store{}, Config: &Config{
		Key:            key,
		Certificate:    cert,
		Clock:          testClock{},
		MetadataURL:    mustParseURL(interopEntityID),
		AcsURL:         mustParseURL("https://sp.example.com/saml2/acs"),
		SloURL:         mustParseURL("https://sp.example.com/saml2/slo"),
		LogoutBindings: []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding},
	}}

	if metadata != "" {
		spStore(sp).IDPMetadata = &saml.EntityDescriptor{}
		require.NoError(t, xml.Unmarshal([]byte(readInteropFile(t, filepath.Join("messages", metadata))), spStore(sp).IDPMetadata))
	}

	return sp
}

func interopForm(t *testing.T, form, message string) url.Values {
	t.Helper()

	values := url.Values{}

	for name, input := range map[string][]string{
		message:      interopMessageInput.FindStringSubmatch(form),
		"RelayState": interopRelayStateInput.FindStringSubmatch(form),
	} {
		require.NotNil(t, input, "%s", form)
		values.Set(name, html.UnescapeString(input[len(input)-1]))
	}

	_, err := base64.StdEncoding.DecodeString(values.Get(message))
	require.NoError(t, err)

	return values
}

func interopPrivateError(err error) string {
	if invalid, ok := err.(*InvalidResponseError); ok { //nolint:errorlint // It has that type.
		return invalid.PrivateErr.Error()
	}

	return ""
}

func emitInteropMessage(t *testing.T, name, message string) {
	t.Helper()

	dir := os.Getenv("SAML_INTEROP_EMIT")
	if dir == "" {
		return
	}

	root, err := os.OpenRoot(dir)
	require.NoError(t, err)

	defer root.Close()

	require.NoError(t, root.WriteFile(name, []byte(message), 0o600))
}

func requireInteropRecorded(t *testing.T, name, actual string) {
	t.Helper()

	path := golden.Path(filepath.Join("interop", name))

	if os.Getenv("SAML_INTEROP_UPDATE") == "1" {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(actual), 0o600))
	}

	assert.Equal(t, readInteropFile(t, name), actual, "%s changed: run its generate.sh", name)
}

func readInteropFile(t *testing.T, name string) string {
	t.Helper()

	data, err := os.ReadFile(golden.Path(filepath.Join("interop", name)))
	require.NoError(t, err)

	return string(data)
}

func readInteropMessages(t *testing.T) []interopMessage {
	t.Helper()

	var messages []interopMessage

	require.NoError(t, json.Unmarshal([]byte(readInteropFile(t, filepath.Join("messages", "manifest.json"))), &messages))
	require.NotEmpty(t, messages)

	return messages
}
