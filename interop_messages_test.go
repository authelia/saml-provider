// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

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

	"authelia.com/provider/saml/internal/golden"
)

func TestInteropMessagesMetadata(t *testing.T) {
	metadata, err := xml.MarshalIndent(newInteropSP(t, "").Metadata(context.Background()), "", "  ")
	require.NoError(t, err)

	requireInteropRecorded(t, filepath.Join("messages", "sp.xml"), string(metadata))
}

func TestInteropLogoutRequest(t *testing.T) {
	idp, provider := newInteropLogoutIDP(t, "rsa-logout", interopServiceProviders["sp-rsa-logout"])

	requireInteropRecorded(t, filepath.Join("messages", "our-logout-request.query"), startInteropLogout(t, idp, provider))

	if os.Getenv("SAML_INTEROP_UPDATE") == "1" {
		return
	}

	answer := readInteropFile(t, filepath.Join("messages", "sp-logout-response-redirect.query"))
	requireInteropLoggedOut(t, idp, provider, answer)
}

func TestInteropMessages(t *testing.T) {
	for _, tc := range readInteropMessages(t) {
		if tc.Role == "sp" && tc.Message == "logout-response" {
			continue
		}

		t.Run(tc.ID, func(t *testing.T) {
			switch {
			case tc.Role == "sp":
				answerInteropLogoutRequest(t, tc)
			case tc.Message == "logout-request":
				handleInteropLogoutRequest(t, tc)
			case tc.Message == "logout-response":
				validateInteropLogoutResponse(t, tc)
			default:
				parseInteropResponse(t, tc)
			}
		})
	}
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

func newInteropSP(t *testing.T, metadata string) *ServiceProvider {
	t.Helper()

	setTestNow(t, interopInstant)

	key, cert := interopKey(t, "sp-rsa")
	sp := &ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{
		Key:            key,
		Certificate:    cert,
		Clock:          testClock{},
		MetadataURL:    mustParseURL(interopEntityID),
		AcsURL:         mustParseURL("https://sp.example.com/saml2/acs"),
		SloURL:         mustParseURL("https://sp.example.com/saml2/slo"),
		LogoutBindings: []string{HTTPRedirectBinding, HTTPPostBinding},
	}}

	if metadata != "" {
		spStore(sp).IDPMetadata = &EntityDescriptor{}
		require.NoError(t, xml.Unmarshal([]byte(readInteropFile(t, filepath.Join("messages", metadata))), spStore(sp).IDPMetadata))
	}

	return sp
}

func parseInteropResponse(t *testing.T, tc interopMessage) {
	t.Helper()

	sp := newInteropSP(t, "idp.xml")
	r := tc.request(t, spConfig(sp).AcsURL.String())
	require.NoError(t, r.ParseForm())

	requestIDs := []string{interopMessageRequestID}

	if tc.Unsolicited {
		_, err := sp.ParseResponse(r, nil)
		require.Error(t, err)

		spConfig(sp).AllowIDPInitiated, requestIDs = true, nil
	}

	assertion, err := sp.ParseResponse(r, requestIDs)

	switch {
	case tc.Message == "error":
		var status *StatusError

		require.ErrorAs(t, err, &status)
		assert.Equal(t, StatusNoPassive, status.SecondLevelField)

		return
	case tc.Error != "":
		var invalid *InvalidResponseError

		require.ErrorAs(t, err, &invalid)
		assert.ErrorContains(t, invalid.PrivateErr, tc.Error)

		return
	}

	require.NoError(t, err, "%s", interopPrivateError(err))
	assert.Equal(t, "alice@example.com", assertion.Assertion().Subject.NameID.Value)

	if tc.Format != "" {
		assert.Equal(t, tc.Format, assertion.Assertion().Subject.NameID.Format)
	}

	require.NotEmpty(t, assertion.Assertion().AttributeStatements)
	assert.Len(t, assertion.Assertion().AttributeStatements[0].Attributes, 2)
}

func handleInteropLogoutRequest(t *testing.T, tc interopMessage) {
	t.Helper()

	sp := newInteropSP(t, "idp.xml")
	w := httptest.NewRecorder()

	var ended *LogoutRequest

	answered, err := sp.HandleLogoutRequest(w, tc.request(t, spConfig(sp).SloURL.String()), func(request *LogoutRequest) error {
		ended = request

		return nil
	})
	require.NoError(t, err)
	require.True(t, answered)
	assert.Equal(t, "alice@example.com", ended.NameID.Value)
	assert.Equal(t, "id-"+tc.ID, ended.ID)

	emitInteropMessage(t, tc.ID, interopAnswer(t, w).Encode())
}

func validateInteropLogoutResponse(t *testing.T, tc interopMessage) {
	t.Helper()

	sp := newInteropSP(t, "idp.xml")
	require.NoError(t, sp.ValidateLogoutResponseRequest(tc.request(t, spConfig(sp).SloURL.String()), []string{interopMessageRequestID}))
	require.Error(t, sp.ValidateLogoutResponseRequest(tc.request(t, spConfig(sp).SloURL.String()), []string{"id-other"}))
}

func answerInteropLogoutRequest(t *testing.T, tc interopMessage) {
	t.Helper()

	idp, provider := newInteropLogoutIDP(t, "rsa-logout", interopServiceProviders["sp-rsa-logout"])
	w := httptest.NewRecorder()

	idp.ServeSLO(w, tc.request(t, idpConfig(idp).LogoutURL.String()))
	assert.Equal(t, provider.sessions, provider.terminated)

	answer := interopAnswer(t, w)
	assert.Equal(t, "/deep?a=b c&d=é", answer.Get("RelayState"))
	emitInteropMessage(t, tc.ID, answer.Encode())
}

func newInteropLogoutIDP(t *testing.T, profile, serviceProvider string) (*IdentityProvider, *propagationSessionProvider) {
	t.Helper()

	idp := newInteropIDP(t, profile)
	session := interopEmailSession()
	session.Index = "index-one"

	provider := &propagationSessionProvider{sessions: []*Session{session}, participants: map[string][]SessionParticipant{
		session.ID: {{
			ServiceProviderEntityID: serviceProvider,
			NameID:                  NameID{Value: session.NameID, Format: session.NameIDFormat},
			SessionIndex:            session.Index,
			IssueInstant:            interopInstant,
		}},
	}}
	idpConfig(idp).LogoutURL = mustParseURL("https://idp.example.com/saml/slo")
	useSessionProvider(idp, provider)

	return idp, provider
}

func startInteropLogout(t *testing.T, idp *IdentityProvider, provider *propagationSessionProvider) string {
	t.Helper()

	w := httptest.NewRecorder()
	require.NoError(t, idp.StartLogout(w, httptest.NewRequest(http.MethodGet, "/logout", nil), provider.sessions[0], ""))

	if w.Code == http.StatusOK {
		return interopForm(t, w.Body.String(), "SAMLRequest").Encode()
	}

	require.Equal(t, http.StatusFound, w.Code, "%s", w.Body.String())

	location, err := w.Result().Location()
	require.NoError(t, err)

	return location.RawQuery
}

func requireInteropLoggedOut(t *testing.T, idp *IdentityProvider, provider *propagationSessionProvider, answer string) {
	t.Helper()

	w := httptest.NewRecorder()
	idp.ServeSLO(w, httptest.NewRequest(http.MethodGet, idpConfig(idp).LogoutURL.String()+"?"+answer, nil))
	require.NotNil(t, provider.result, "%d %s", w.Code, w.Body.String())
	require.Len(t, provider.result.Participants, 1)
	assert.Equal(t, LogoutOutcomeSuccess, provider.result.Participants[0].Outcome)
}

func interopAnswer(t *testing.T, w *httptest.ResponseRecorder) url.Values {
	t.Helper()

	if w.Code == http.StatusOK {
		return interopForm(t, w.Body.String(), "SAMLResponse")
	}

	require.Equal(t, http.StatusFound, w.Code, "%s", w.Body.String())

	location, err := w.Result().Location()
	require.NoError(t, err)

	return location.Query()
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
