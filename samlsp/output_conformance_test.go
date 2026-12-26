// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/samlidp"
)

func TestRelayStateWithSemicolonIsReturnedExactly(t *testing.T) {
	test, _ := logoutTestIDP(t)
	r, _ := redirectLogoutRequest(t, &test.SP, nil)

	signed := "SAMLRequest=" + url.QueryEscape(r.URL.Query().Get("SAMLRequest")) + "&RelayState=one;two+three%2B&SigAlg=" + url.QueryEscape(dsig.RSASHA256SignatureMethod)
	digest := sha256.Sum256([]byte(signed))
	signature, err := spConfig(&test.SP).Key.Sign(saml.RandReader, digest[:], crypto.SHA256)
	require.NoError(t, err)

	w := serveSLO(test, httptest.NewRequest(http.MethodGet, logoutTestSLOURL+"?"+signed+"&Signature="+url.QueryEscape(base64.StdEncoding.EncodeToString(signature)), nil))
	location, response := redirectedLogoutResponse(t, w)
	assert.Equal(t, saml.StatusSuccess, response.Status.StatusCode.Value)
	assert.Equal(t, "one;two three+", location.Query().Get("RelayState"))

	u, err := spRedirectAuthenticationRequest(context.Background(), &test.SP, "")
	require.NoError(t, err)

	req, err := samlidp.NewAuthnRequest(&test.IDP, httptest.NewRequest(http.MethodGet, u.String()+"&RelayState=one;two", nil))
	require.NoError(t, err)
	assert.Equal(t, "one;two", req.RelayState)
}

func TestLongRelayStateOfARequestIsReturnedExactly(t *testing.T) {
	test, _ := logoutTestIDP(t)
	relayState := strings.Repeat("r", 500)
	request, err := test.SP.MakeLogoutRequest(context.Background(), logoutTestSLOURL, "alice")
	require.NoError(t, err)

	request.Signature = nil
	u, err := redirectURL(context.Background(), logoutTestSLOURL, request.Element(), relayState, &test.SP)
	require.NoError(t, err)

	location, _ := redirectedLogoutResponse(t, serveSLO(test, httptest.NewRequest(http.MethodGet, u.String(), nil)))
	assert.Equal(t, relayState, location.Query().Get("RelayState"))
}
