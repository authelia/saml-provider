// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml"
)

func TestIDPNilObserverLogs(t *testing.T) {
	t.Run("ServeSSO", func(t *testing.T) {
		test := NewIdentityProviderTest(t)
		test.Config().Observer = nil
		r := httptest.NewRequest("GET", "https://idp.example.com/saml/sso?SAMLRequest=%21", nil)
		w := httptest.NewRecorder()
		test.IDP.ServeSSO(w, r)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})

	t.Run("ServeIDPInitiated", func(t *testing.T) {
		test := NewIdentityProviderTest(t)
		test.Config().Observer = nil
		test.Config().SessionProvider = &mockSessionProvider{
			GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, _ *AuthnRequest) *saml.Session {
				return &saml.Session{ID: "session-id", NameID: "alice"}
			},
		}
		r := httptest.NewRequest("GET", "https://idp.example.com/saml/idp-initiated", nil)
		w := httptest.NewRecorder()
		test.IDP.ServeIDPInitiated(w, r, IDPInitiatedRequest{ServiceProviderID: "https://unknown.example.com/metadata"})
		assert.Equal(t, http.StatusNotFound, w.Code)
	})

	t.Run("UnknownAttributeConsumingServiceIndex", func(t *testing.T) {
		logged := captureDefaultLog(t)

		test := NewIdentityProviderTest(t, applyKey)
		test.Config().Observer = nil
		req := attributeReleaseRequest(t, test, "3")
		assert.Len(t, releasedAttributes(t, req, attributeReleaseSession()), 0)
		assert.Contains(t, logged.String(), "releasing no attributes")
	})

	t.Run("ServeSLO", func(t *testing.T) {
		test := NewIdentityProviderTest(t)
		test.Config().Observer = nil
		r := httptest.NewRequest("GET", "https://idp.example.com/saml/slo?"+url.Values{
			"SAMLRequest": {"!"},
		}.Encode(), nil)
		w := httptest.NewRecorder()
		test.IDP.ServeSLO(w, r)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})
}

func TestUnauthenticatedIssuerCannotForgeALogLine(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().Observer = nil

	testCases := []struct {
		name string
		have string
	}{
		{name: "LineBreak", have: "https://sp.example.com/x&#10;level=INFO msg=forged"},
		{name: "CarriageReturn", have: "https://sp.example.com/x&#13;level=INFO msg=forged"},
		{name: "EscapeSequence", have: "https://sp.example.com/x&#x9b;2Jlevel=INFO msg=forged"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			logged := captureDefaultLog(t)
			request := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="id-1" Version="2.0" IssueInstant="` +
				testNow().Format(time.RFC3339) + `"><Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">` + tc.have + `</Issuer></samlp:AuthnRequest>`
			body := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(request))}}.Encode()
			r := httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			w := httptest.NewRecorder()
			test.IDP.ServeSSO(w, r)

			assert.NotEqual(t, http.StatusOK, w.Code)
			assert.Contains(t, logged.String(), "msg=forged")
			assert.Equal(t, 1, strings.Count(logged.String(), "\n"), logged.String())
			assert.NotContains(t, logged.String(), "\r")
			assert.NotContains(t, logged.String(), "\u009b")
			assert.NotContains(t, w.Body.String(), "forged")
		})
	}
}

func captureDefaultLog(t *testing.T) *bytes.Buffer {
	t.Helper()

	var logged bytes.Buffer

	previous := slog.Default()

	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	return &logged
}
