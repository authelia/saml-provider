// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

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
)

func TestServeSSOWithoutConstraintsUsesGetSession(t *testing.T) {
	no := false
	testCases := []struct {
		name                   string
		haveForce, havePassive *bool
	}{
		{"Absent", nil, nil},
		{"False", &no, &no},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			base := &constraintSessionProvider{session: &saml.Session{ID: "s", NameID: "alice"}}
			w := serveConstrainedSSO(t, test, fullProvider{passiveProvider{base}, forceProvider{base}}, tc.haveForce, tc.havePassive)
			assertSuccessStatus(t, w)
			assert.Equal(t, base.calls, []string{"GetSession"})
		})
	}
}

func TestServeSSOIsPassiveUsesExistingSession(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	yes := true
	base := &constraintSessionProvider{session: &saml.Session{ID: "s", NameID: "alice"}}
	w := serveConstrainedSSO(t, test, passiveProvider{base}, nil, &yes)
	assertSuccessStatus(t, w)
	assert.Equal(t, base.calls, []string{"GetPassiveSession"})
}

func TestServeSSOIsPassiveWithoutSessionReturnsNoPassive(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	yes := true
	base := &constraintSessionProvider{}
	w := serveConstrainedSSO(t, test, passiveProvider{base}, nil, &yes)
	assertErrorStatus(t, w, saml.StatusNoPassive)
}

func TestServeSSOIsPassiveWithoutInterfaceReturnsNoPassive(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	yes := true
	base := &constraintSessionProvider{session: &saml.Session{ID: "s", NameID: "alice"}}
	w := serveConstrainedSSO(t, test, base, nil, &yes)
	assertErrorStatus(t, w, saml.StatusNoPassive)
	assert.Len(t, base.calls, 0)
}

func TestServeSSOForceAuthnUsesForcedSession(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	yes := true
	base := &constraintSessionProvider{session: &saml.Session{ID: "s", NameID: "alice", CreateTime: testNow()}}
	w := serveConstrainedSSO(t, test, forceProvider{base}, &yes, nil)
	assertSuccessStatus(t, w)
	assert.Equal(t, base.calls, []string{"GetForcedSession"})
}

func TestServeSSOForceAuthnLeavesResponseToProvider(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	yes := true
	base := &constraintSessionProvider{}
	w := serveConstrainedSSO(t, test, forceProvider{base}, &yes, nil)
	assert.Equal(t, w.Body.Len(), 0)
}

func TestServeSSOForceAuthnWithoutInterfaceReturnsAuthnFailed(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	yes := true
	base := &constraintSessionProvider{session: &saml.Session{ID: "s", NameID: "alice"}}
	w := serveConstrainedSSO(t, test, base, &yes, nil)
	assertErrorStatus(t, w, saml.StatusAuthnFailed)
	assert.Len(t, base.calls, 0)
}

func TestServeSSOForceAuthnAndIsPassiveUsesPassiveSession(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	yes := true
	base := &constraintSessionProvider{}
	w := serveConstrainedSSO(t, test, fullProvider{passiveProvider{base}, forceProvider{base}}, &yes, &yes)
	assertErrorStatus(t, w, saml.StatusNoPassive)
	assert.Equal(t, base.calls, []string{"GetPassiveSession"})
}

func TestServeIDPInitiatedUsesGetSession(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	base := &constraintSessionProvider{session: &saml.Session{ID: "s", NameID: "alice"}}
	useSessionProvider(&test.IDP, fullProvider{passiveProvider{base}, forceProvider{base}})

	w := httptest.NewRecorder()
	test.IDP.ServeIDPInitiated(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso", nil), IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String()})
	assert.Equal(t, w.Code, http.StatusOK)
	assert.Equal(t, base.calls, []string{"GetSession"})
}

type constraintSessionProvider struct {
	session *saml.Session
	err     error
	calls   []string
}

func (p *constraintSessionProvider) GetSession(context.Context, http.ResponseWriter, *http.Request, *AuthnRequest) (*saml.Session, error) {
	p.calls = append(p.calls, "GetSession")
	return p.session, p.err
}

type passiveProvider struct{ *constraintSessionProvider }

func (p passiveProvider) GetPassiveSession(context.Context, *http.Request, *AuthnRequest) (*saml.Session, error) {
	p.calls = append(p.calls, "GetPassiveSession")
	return p.session, p.err
}

type forceProvider struct{ *constraintSessionProvider }

func (p forceProvider) GetForcedSession(context.Context, http.ResponseWriter, *http.Request, *AuthnRequest) (*saml.Session, error) {
	p.calls = append(p.calls, "GetForcedSession")
	return p.session, p.err
}

type fullProvider struct {
	passiveProvider
	forceProvider
}

func (p fullProvider) GetSession(ctx context.Context, w http.ResponseWriter, r *http.Request, req *AuthnRequest) (*saml.Session, error) {
	return p.passiveProvider.GetSession(ctx, w, r, req)
}

func serveConstrainedSSO(t *testing.T, test *IdentityProviderTest, provider SessionProvider, force, passive *bool) *httptest.ResponseRecorder {
	t.Helper()

	useSessionProvider(&test.IDP, provider)

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/saml/sso", saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	request.ForceAuthn = force
	request.IsPassive = passive
	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
	r := httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	test.IDP.ServeSSO(w, r)

	return w
}

func assertErrorStatus(t *testing.T, w *httptest.ResponseRecorder, secondLevel string) {
	t.Helper()
	assert.Equal(t, w.Code, http.StatusOK)
	_, response := postedResponse(t, w.Body.String())
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusResponder)
	require.NotNil(t, response.Status.StatusCode.StatusCode)
	assert.Equal(t, response.Status.StatusCode.StatusCode.Value, secondLevel)
	assert.Nil(t, response.Assertion)
	assert.Nil(t, response.EncryptedAssertion)
}

func assertSuccessStatus(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	_, response := postedResponse(t, w.Body.String())
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
}
