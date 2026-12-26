// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlidp"
)

func serveSSOModified(t *testing.T, test *IdentityProviderTest, modify func(*saml.AuthnRequest)) (*httptest.ResponseRecorder, string) {
	t.Helper()

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/saml/sso", saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	modify(request)

	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
	r := httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	test.IDP.ServeSSO(w, r)

	return w, request.ID
}

func assertRequestStatus(t *testing.T, w *httptest.ResponseRecorder, id, top, second string) {
	t.Helper()

	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	_, response := postedResponse(t, w.Body.String())

	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, top)

	if second == "" {
		assert.Nil(t, response.Status.StatusCode.StatusCode)
	} else {
		require.NotNil(t, response.Status.StatusCode.StatusCode)
		assert.Equal(t, response.Status.StatusCode.StatusCode.Value, second)
	}

	assert.True(t, statusSaysNothingOfTheRequest(response.Status))
	assert.Nil(t, response.Assertion)
	assert.Nil(t, response.EncryptedAssertion)
}

func useSession(test *IdentityProviderTest) {
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *samlidp.AuthnRequest) *saml.Session {
			return &saml.Session{ID: "f00f00", UserName: "alice", NameID: "alice"}
		},
	}
}
