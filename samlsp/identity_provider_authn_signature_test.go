// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/samlidp"
)

func signatureTestIDP(t *testing.T) *IdentityProviderTest {
	t.Helper()
	test := NewIdentityProviderTest(t, applyKey)
	spConfig(&test.SP).SignatureMethod = dsig.RSASHA256SignatureMethod
	spConfig(&test.SP).SendUnsignedAuthnRequests = false

	return test
}

func signedRedirectURL(t *testing.T, test *IdentityProviderTest) *url.URL {
	t.Helper()

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	require.NoError(t, err)
	u, err := test.SP.RedirectURL(context.Background(), request, "relay")
	require.NoError(t, err)

	return u
}

func validateURL(t *testing.T, test *IdentityProviderTest, target string) error {
	t.Helper()

	req, err := samlidp.NewAuthnRequest(&test.IDP, httptest.NewRequest(http.MethodGet, target, nil))
	if err != nil {
		return err
	}

	return req.Validate()
}

func signedPostBody(t *testing.T, sp *Provider, mutate func(*saml.AuthnRequest)) []byte {
	t.Helper()

	unsigned := *cloneSP(sp)
	spConfig(&unsigned).SignatureMethod = ""
	spConfig(&unsigned).SendUnsignedAuthnRequests = true
	request, err := unsigned.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	if mutate != nil {
		mutate(request)
	}

	require.NoError(t, sp.SignAuthnRequest(context.Background(), request))

	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	return buf
}

func validatePost(t *testing.T, test *IdentityProviderTest, body []byte) error {
	t.Helper()

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
	r := httptest.NewRequest(http.MethodPost, signatureTestSSOURL, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req, err := samlidp.NewAuthnRequest(&test.IDP, r)
	require.NoError(t, err)

	return req.Validate()
}

func serviceProviderWithOtherKey(t *testing.T, test *IdentityProviderTest) Provider {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	other := *cloneSP(&test.SP)
	spConfig(&other).Key = key

	return other
}
