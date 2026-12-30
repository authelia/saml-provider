// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"context"
	"crypto/elliptic"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/testcert"
	"authelia.com/provider/saml/samlsp"
)

func TestNewCanAcceptCookieName(t *testing.T) {
	testCases := []struct {
		name       string
		testName   string
		cookieName string
		expected   string
	}{
		{"WorksWithAltName", "Works with alt name", "altCookie", "altCookie"},
		{"WorksWithDefault", "Works with default", "", "token"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{
				CookieName: tc.cookieName,
				SessionKey: testcert.ECDSA(t, elliptic.P256()),
			}
			sp, err := New(opts)
			require.NoError(t, err)

			cookieProvider := sp.Session.(CookieSessionProvider)
			require.Equal(t, tc.expected, cookieProvider.Name)
		})
	}
}

func TestNewRefusesACookieNameThatBrowsersDrop(t *testing.T) {
	testCases := []struct {
		name       string
		have       string
		haveURL    string
		haveDomain string
		expected   string
	}{
		{name: "Host", have: "__Host-token", haveURL: "https://sp.example.com/"},
		{name: "HostWithADomain", have: "__Host-token", haveURL: "https://sp.example.com/", haveDomain: "example.com", expected: "and a CookieDomain"},
		{name: "LowerCaseHostWithADomain", have: "__host-token", haveURL: "https://sp.example.com/", haveDomain: "example.com", expected: "and a CookieDomain"},
		{name: "HostOverHTTP", have: "__Host-token", haveURL: "http://sp.example.com/", expected: "isn't https"},
		{name: "Secure", have: "__Secure-token", haveURL: "https://sp.example.com/", haveDomain: "example.com"},
		{name: "SecureOverHTTP", have: "__Secure-token", haveURL: "http://sp.example.com/", expected: "isn't https"},
		{name: "HTTP", have: "__Http-token", haveURL: "https://sp.example.com/", haveDomain: "example.com"},
		{name: "HTTPOverHTTP", have: "__Http-token", haveURL: "http://sp.example.com/", expected: "isn't https"},
		{name: "HostHTTPWithADomain", have: "__Host-Http-token", haveURL: "https://sp.example.com/", haveDomain: "example.com", expected: "and a CookieDomain"},
		{name: "HostHTTPOverHTTP", have: "__Host-Http-token", haveURL: "http://sp.example.com/", expected: "isn't https"},
		{name: "OverHTTP", have: "session", haveURL: "http://sp.example.com/", haveDomain: "example.com"},
		{name: "NotAToken", have: "my session", haveURL: "https://sp.example.com/", expected: "invalid Cookie.Name"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(Options{
				URL: mustParseURL(tc.haveURL), SessionKey: testcert.ECDSA(t, elliptic.P256()), CookieName: tc.have, CookieDomain: tc.haveDomain,
			})
			if tc.expected != "" {
				require.ErrorContains(t, err, tc.expected)
				return
			}

			require.NoError(t, err)
		})
	}
}

func TestDefaultServiceProviderRequestsEncryptedNameID(t *testing.T) {
	sp := DefaultServiceProvider(Options{URL: url.URL{Scheme: "https", Host: "sp.example.com"}, EncryptNameID: true})
	assert.True(t, sp.Config.(*samlsp.Config).EncryptNameID)
	assert.False(t, sp.Config.(*samlsp.Config).AllowPlaintextNameID)

	request, err := sp.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/sso", saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	require.NoError(t, err)
	assert.Equal(t, string(saml.EncryptedNameIDFormat), *request.NameIDPolicy.Format)

	sp = DefaultServiceProvider(Options{URL: url.URL{Scheme: "https", Host: "sp.example.com"}})
	assert.False(t, sp.Config.(*samlsp.Config).EncryptNameID)

	sp = DefaultServiceProvider(Options{URL: url.URL{Scheme: "https", Host: "sp.example.com"}, EncryptNameID: true, AllowPlaintextNameID: true})
	assert.True(t, sp.Config.(*samlsp.Config).AllowPlaintextNameID)
}

func TestDefaultServiceProviderIgnoresSigningCertificateValidityPeriod(t *testing.T) {
	assert.True(t, DefaultServiceProvider(Options{IgnoreSigningCertificateValidityPeriod: true}).Config.(*samlsp.Config).IgnoreSigningCertificateValidityPeriod)
	assert.False(t, DefaultServiceProvider(Options{}).Config.(*samlsp.Config).IgnoreSigningCertificateValidityPeriod)
}

func TestDefaultServiceProviderAuthentication(t *testing.T) {
	enforcer := saml.DefaultAuthnContextEnforcer{Strength: map[string]int{"weak": 1, "strong": 2}}
	sp := DefaultServiceProvider(Options{MaxAuthnAge: time.Hour, AuthnContextEnforcer: enforcer})

	assert.Equal(t, sp.Config.(*samlsp.Config).MaxAuthnAge, time.Hour)
	assert.Equal(t, sp.Config.(*samlsp.Config).AuthnContextEnforcer, saml.AuthnContextEnforcer(enforcer))
	assert.Nil(t, DefaultServiceProvider(Options{}).Config.(*samlsp.Config).AuthnContextEnforcer)
}
