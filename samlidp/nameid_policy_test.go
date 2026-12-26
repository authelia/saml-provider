// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/base64"
	"errors"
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

func TestServeSSOAcceptsSatisfiableNameIDPolicy(t *testing.T) {
	transient := string(saml.TransientNameIDFormat)
	email := string(saml.EmailAddressNameIDFormat)
	unspecified11 := string(saml.UnspecifiedNameIDFormat)
	unspecified20 := unspecifiedNameIDFormat20
	requester := "https://sp.example.com/saml2/metadata"
	yes := true

	testCases := []struct {
		name              string
		haveSessionFormat string
		havePolicy        *saml.NameIDPolicy
	}{
		{"NoPolicy", "", nil},
		{"EmptyPolicy", "", &saml.NameIDPolicy{}},
		{"SameFormat", "", &saml.NameIDPolicy{Format: &transient}},
		{"SessionFormat", email, &saml.NameIDPolicy{Format: &email}},
		{"Unspecified11", email, &saml.NameIDPolicy{Format: &unspecified11}},
		{"Unspecified20", email, &saml.NameIDPolicy{Format: &unspecified20}},
		{"OwnQualifier", "", &saml.NameIDPolicy{SPNameQualifier: &requester}},
		{"AllowCreate", "", &saml.NameIDPolicy{AllowCreate: &yes}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			response := serveSSOWithPolicy(t, test, &saml.Session{ID: "s", NameID: "alice", NameIDFormat: tc.haveSessionFormat}, tc.havePolicy)
			assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
		})
	}
}

func TestServeSSORejectsUnsatisfiableNameIDPolicy(t *testing.T) {
	email := string(saml.EmailAddressNameIDFormat)
	persistent := string(saml.PersistentNameIDFormat)
	other := "https://other.example.com/affiliation"

	testCases := []struct {
		name string
		have *saml.NameIDPolicy
	}{
		{name: "OtherFormat", have: &saml.NameIDPolicy{Format: &email}},
		{name: "Persistent", have: &saml.NameIDPolicy{Format: &persistent}},
		{name: "OtherQualifier", have: &saml.NameIDPolicy{SPNameQualifier: &other}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			assertInvalidNameIDPolicy(t, serveSSOWithPolicy(t, test, &saml.Session{ID: "s", NameID: "alice"}, tc.have))
		})
	}
}

func TestServeSSOUsesConfiguredNameIDPolicyEnforcer(t *testing.T) {
	email := string(saml.EmailAddressNameIDFormat)

	t.Run("AcceptsWhatTheDefaultWouldNot", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = nameIDProviderFunc{f: func(_ *http.Request, req NameIDRequest, _ *saml.Session) (*saml.NameID, error) {
			return &saml.NameID{Format: string(saml.PersistentNameIDFormat), SPNameQualifier: req.SPNameQualifier, Value: "alice"}, nil
		}}
		test.Config().NameIDPolicyEnforcer = nameIDPolicyEnforcerFunc(func(*AuthnRequest, *saml.Session) error { return nil })
		response := serveSSOWithPolicy(t, test, &saml.Session{ID: "s", NameID: "alice"}, &saml.NameIDPolicy{Format: &email})
		assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	})

	t.Run("RefusesPerServiceProvider", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)

		var seen string

		test.Config().NameIDPolicyEnforcer = nameIDPolicyEnforcerFunc(func(req *AuthnRequest, _ *saml.Session) error {
			seen = req.serviceProviderMetadata.EntityID
			return errors.New("not established for this service provider")
		})
		assertInvalidNameIDPolicy(t, serveSSOWithPolicy(t, test, &saml.Session{ID: "s", NameID: "alice"}, &saml.NameIDPolicy{}))
		assert.Equal(t, seen, "https://sp.example.com/saml2/metadata")
	})
}

func TestServeSSODoesNotSendNameIDPolicyErrorText(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().NameIDPolicyEnforcer = nameIDPolicyEnforcerFunc(func(*AuthnRequest, *saml.Session) error {
		return errors.New("alice has no identifier")
	})
	response := serveSSOWithPolicy(t, test, &saml.Session{ID: "s", NameID: "alice"}, &saml.NameIDPolicy{})
	assert.True(t, statusSaysNothingOfTheRequest(response.Status))
}

func TestServeIDPInitiatedSkipsNameIDPolicyEnforcer(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().NameIDPolicyEnforcer = nameIDPolicyEnforcerFunc(func(*AuthnRequest, *saml.Session) error {
		assert.Fail(t, "the enforcer must not run")
		return nil
	})
	w := httptest.NewRecorder()
	test.IDP.ServeIDPInitiated(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso", nil), IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String()})
	assert.Equal(t, w.Code, http.StatusOK)
}

func TestServeSSONeverAssertsEncryptedFormatFromSession(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	captured := captureNameID(test)
	encrypted := encryptedNameIDFormat
	response := serveSSOWithPolicy(t, test, &saml.Session{ID: "s", NameID: "alice", NameIDFormat: encrypted}, &saml.NameIDPolicy{Format: &encrypted})
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	require.NotNil(t, *captured)
	assert.Equal(t, (*captured).Format, string(saml.TransientNameIDFormat))
}

type nameIDPolicyEnforcerFunc func(*AuthnRequest, *saml.Session) error

func (f nameIDPolicyEnforcerFunc) EnforceNameIDPolicy(_ context.Context, req *AuthnRequest, session *saml.Session) error {
	return f(req, session)
}

func serveSSOWithPolicy(t *testing.T, test *IdentityProviderTest, session *saml.Session, policy *saml.NameIDPolicy) saml.Response {
	t.Helper()

	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session { return session },
	}

	return postSSOWithPolicy(t, test, policy)
}

func postSSOWithPolicy(t *testing.T, test *IdentityProviderTest, policy *saml.NameIDPolicy) saml.Response {
	t.Helper()

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/saml/sso", saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	request.NameIDPolicy = policy
	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
	r := httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	test.IDP.ServeSSO(w, r)
	assert.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	_, response := postedResponse(t, w.Body.String())

	return response
}

func assertInvalidNameIDPolicy(t *testing.T, response saml.Response) {
	t.Helper()
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusRequester)
	require.NotNil(t, response.Status.StatusCode.StatusCode)
	assert.Equal(t, response.Status.StatusCode.StatusCode.Value, saml.StatusInvalidNameIDPolicy)
	assert.Nil(t, response.Assertion)
	assert.Nil(t, response.EncryptedAssertion)
}
