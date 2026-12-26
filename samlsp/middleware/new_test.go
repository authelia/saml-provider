// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestNewCanAcceptCookieName(t *testing.T) {
	testCases := []struct {
		testName   string
		cookieName string
		expected   string
	}{
		{"Works with alt name", "altCookie", "altCookie"},
		{"Works with default", "", "token"},
	}

	for _, tc := range testCases {
		t.Run(tc.testName, func(t *testing.T) {
			opts := Options{
				CookieName: tc.cookieName,
			}
			sp, err := New(opts)
			require.NoError(t, err)

			cookieProvider := sp.Session.(CookieSessionProvider)
			require.Equal(t, tc.expected, cookieProvider.Name)
		})
	}
}

func TestDefaultServiceProviderRequestsEncryptedNameID(t *testing.T) {
	sp := DefaultServiceProvider(Options{URL: url.URL{Scheme: "https", Host: "sp.example.com"}, EncryptNameID: true})
	assert.True(t, sp.Config.(*saml.ServiceProviderConfig).EncryptNameID)
	assert.False(t, sp.Config.(*saml.ServiceProviderConfig).AllowPlaintextNameID)

	request, err := sp.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/sso", saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	require.NoError(t, err)
	assert.Equal(t, string(saml.EncryptedNameIDFormat), *request.NameIDPolicy.Format)

	sp = DefaultServiceProvider(Options{URL: url.URL{Scheme: "https", Host: "sp.example.com"}})
	assert.False(t, sp.Config.(*saml.ServiceProviderConfig).EncryptNameID)

	sp = DefaultServiceProvider(Options{URL: url.URL{Scheme: "https", Host: "sp.example.com"}, EncryptNameID: true, AllowPlaintextNameID: true})
	assert.True(t, sp.Config.(*saml.ServiceProviderConfig).AllowPlaintextNameID)
}

func TestDefaultServiceProviderIgnoresSigningCertificateValidityPeriod(t *testing.T) {
	assert.True(t, DefaultServiceProvider(Options{IgnoreSigningCertificateValidityPeriod: true}).Config.(*saml.ServiceProviderConfig).IgnoreSigningCertificateValidityPeriod)
	assert.False(t, DefaultServiceProvider(Options{}).Config.(*saml.ServiceProviderConfig).IgnoreSigningCertificateValidityPeriod)
}

func TestDefaultServiceProviderAuthentication(t *testing.T) {
	enforcer := saml.DefaultAuthnContextEnforcer{Strength: map[string]int{"weak": 1, "strong": 2}}
	sp := DefaultServiceProvider(Options{MaxAuthnAge: time.Hour, AuthnContextEnforcer: enforcer})

	assert.Equal(t, sp.Config.(*saml.ServiceProviderConfig).MaxAuthnAge, time.Hour)
	assert.Equal(t, sp.Config.(*saml.ServiceProviderConfig).AuthnContextEnforcer, saml.AuthnContextEnforcer(enforcer))
	assert.Nil(t, DefaultServiceProvider(Options{}).Config.(*saml.ServiceProviderConfig).AuthnContextEnforcer)
}
