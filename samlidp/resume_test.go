// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestResumeFormValues(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, _ *AuthnRequest) *saml.Session {
			return &saml.Session{ID: "f00df00df00d", NameID: "alice", UserName: "alice"}
		},
	}

	requestURL, err := spRedirectAuthenticationRequest(context.Background(), &test.SP, "ThisIsTheRelayState")
	require.NoError(t, err)

	r, _ := http.NewRequest("GET", requestURL.String(), nil)
	req, err := NewAuthnRequest(&test.IDP, r)
	require.NoError(t, err)

	req.RedirectQuery = ""

	values := req.ResumeFormValues()
	require.Equal(t, len(values), 2)
	assert.Equal(t, "ThisIsTheRelayState", values.Get("RelayState"))
	assert.True(t, values.Get("SAMLRequest") != "")

	post := func(v url.Values) *httptest.ResponseRecorder {
		pr, _ := http.NewRequest("POST", "https://idp.example.com/saml/sso", strings.NewReader(v.Encode()))
		pr.Header.Set("Content-type", "application/x-www-form-urlencoded")

		w := httptest.NewRecorder()
		test.IDP.ServeSSO(w, pr)

		return w
	}

	w := post(values)
	assert.Equal(t, 200, w.Code)
	assert.Contains(t, w.Body.String(), "SAMLResponse")
	assert.Contains(t, w.Body.String(), "https://sp.example.com/saml2/acs")

	req.RedirectQuery = requestURL.RawQuery

	values = req.ResumeFormValues()
	require.Equal(t, len(values), 3)
	assert.Equal(t, requestURL.RawQuery, values.Get(saml.RedirectQueryFormField))

	w = post(values)
	assert.Equal(t, 200, w.Code)
	assert.Contains(t, w.Body.String(), "SAMLResponse")
}
