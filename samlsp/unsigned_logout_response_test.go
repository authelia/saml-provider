// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestServiceProviderAllowUnsignedLogoutResponse(t *testing.T) {
	testCases := []struct {
		name         string
		have         func(t *testing.T, f *logoutResponseFixture) *http.Request
		inResponseTo string
		allow        bool
		expected     error
	}{
		{name: "ShouldRefuseRedirectByDefault", have: unsignedLogoutRedirect, inResponseTo: "id-request", expected: saml.ErrSignatureRequired},
		{name: "ShouldRefusePOSTByDefault", have: unsignedLogoutPOST, inResponseTo: "id-request", expected: saml.ErrSignatureRequired},
		{name: "ShouldAcceptRedirectWhenAllowed", have: unsignedLogoutRedirect, inResponseTo: "id-request", allow: true},
		{name: "ShouldAcceptPOSTWhenAllowed", have: unsignedLogoutPOST, inResponseTo: "id-request", allow: true},
		{name: "ShouldRefuseRedirectToOtherRequestWhenAllowed", have: unsignedLogoutRedirect, inResponseTo: "id-other", allow: true, expected: saml.ErrInResponseToMismatch},
		{name: "ShouldRefusePOSTToOtherRequestWhenAllowed", have: unsignedLogoutPOST, inResponseTo: "id-other", allow: true, expected: saml.ErrInResponseToMismatch},
		{name: "ShouldRefuseInvalidRedirectSignatureWhenAllowed", have: invalidLogoutRedirect, inResponseTo: "id-request", allow: true, expected: saml.ErrInvalidSignature},
		{name: "ShouldRefuseInvalidPOSTSignatureWhenAllowed", have: invalidLogoutPOST, inResponseTo: "id-request", allow: true, expected: saml.ErrInvalidSignature},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogoutResponseFixture(t)
			spConfig(&f.sp).AllowUnsignedLogoutResponse = tc.allow
			f.setMessageInResponseTo(t, spConfig(&f.sp).SloURL.String(), ` InResponseTo="`+tc.inResponseTo+`"`)

			err := f.sp.ValidateLogoutResponseRequest(tc.have(t, f), []string{"id-request"})
			if tc.expected != nil {
				require.ErrorIs(t, err, tc.expected)

				return
			}

			assert.NoError(t, err)
		})
	}
}

func unsignedLogoutRedirect(t *testing.T, f *logoutResponseFixture) *http.Request {
	t.Helper()

	return logoutRedirect(t, url.Values{"SAMLResponse": {f.message}}.Encode())
}

func invalidLogoutRedirect(t *testing.T, f *logoutResponseFixture) *http.Request {
	t.Helper()

	return logoutRedirect(t, url.Values{
		"SAMLResponse": {f.message}, "SigAlg": {dsig.RSASHA256SignatureMethod}, "Signature": {base64.StdEncoding.EncodeToString([]byte("invalid"))},
	}.Encode())
}

func logoutRedirect(t *testing.T, query string) *http.Request {
	t.Helper()

	r, err := http.NewRequest(http.MethodGet, "https://sp.example.com/saml2/slo?"+query, http.NoBody)
	require.NoError(t, err)

	return r
}

func unsignedLogoutPOST(t *testing.T, f *logoutResponseFixture) *http.Request {
	t.Helper()

	compressed, err := base64.StdEncoding.DecodeString(f.message)
	require.NoError(t, err)

	message, err := io.ReadAll(samlcore.NewSaferFlateReader(strings.NewReader(string(compressed))))
	require.NoError(t, err)

	return logoutPOST(t, string(message))
}

func invalidLogoutPOST(t *testing.T, f *logoutResponseFixture) *http.Request {
	t.Helper()

	message, err := base64.StdEncoding.DecodeString(signedLogoutResponseForm(t, f, "id-request"))
	require.NoError(t, err)

	return logoutPOST(t, strings.Replace(string(message), saml.StatusSuccess, saml.StatusResponder, 1))
}

func logoutPOST(t *testing.T, message string) *http.Request {
	t.Helper()

	form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte(message))}}

	r, err := http.NewRequest(http.MethodPost, "https://sp.example.com/saml2/slo", strings.NewReader(form.Encode()))
	require.NoError(t, err)

	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return r
}
