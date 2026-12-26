// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/timeutil"
)

func TestServeSSOVersionMismatch(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{"TooHigh", "3.0", saml.StatusRequestVersionTooHigh},
		{"TooLow", "1.1", saml.StatusRequestVersionTooLow},
		{"UnknownMinor", "2.1", ""},
		{"X", "x", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			w, id := serveSSOModified(t, test, func(r *saml.AuthnRequest) { r.Version = tc.have })
			assertRequestStatus(t, w, id, saml.StatusVersionMismatch, tc.expected)
		})
	}
}

func TestServeSSOExpiredRequestDenied(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	w, id := serveSSOModified(t, test, func(r *saml.AuthnRequest) {
		r.IssueInstant = saml.RelaxedTime{Time: testNow().Add(-saml.DefaultMaxIssueDelay - timeutil.DefaultMaxClockSkew)}
	})
	assertRequestStatus(t, w, id, saml.StatusRequester, saml.StatusRequestDenied)
}

func TestServeSSOFutureRequestDenied(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	w, id := serveSSOModified(t, test, func(r *saml.AuthnRequest) {
		r.IssueInstant = saml.RelaxedTime{Time: testNow().Add(2 * timeutil.DefaultMaxClockSkew)}
	})
	assertRequestStatus(t, w, id, saml.StatusRequester, saml.StatusRequestDenied)
}

func TestServeSSOWrongDestinationDenied(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	w, id := serveSSOModified(t, test, func(r *saml.AuthnRequest) { r.Destination = "https://idp.example.com/other" })
	assertRequestStatus(t, w, id, saml.StatusRequester, saml.StatusRequestDenied)
}

func TestServeSSOUnsupportedProtocolBinding(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{name: "Artifact", have: saml.HTTPArtifactBinding},
		{name: "Redirect", have: saml.HTTPRedirectBinding},
		{name: "PAOS", have: "urn:oasis:names:tc:SAML:2.0:bindings:PAOS"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			w, id := serveSSOModified(t, test, func(r *saml.AuthnRequest) { r.ProtocolBinding = tc.have })
			assertRequestStatus(t, w, id, saml.StatusResponder, saml.StatusUnsupportedBinding)

			_, response := postedResponse(t, w.Body.String())
			assert.Equal(t, response.Destination, spConfig(&test.SP).AcsURL.String())
		})
	}
}

func TestServeSSOVersionMismatchGoesToMetadataACS(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	w, _ := serveSSOModified(t, test, func(r *saml.AuthnRequest) {
		r.Version = "3.0"
		r.AssertionConsumerServiceURL = "https://attacker.example.com/acs"
	})

	assert.Equal(t, w.Code, http.StatusBadRequest)
	assert.False(t, strings.Contains(w.Body.String(), "SAMLResponse"))
}

func TestServeSSOInvalidRequestIDStays400(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	w, _ := serveSSOModified(t, test, func(r *saml.AuthnRequest) { r.ID = "bad id" })

	assert.Equal(t, w.Code, http.StatusBadRequest)
	assert.False(t, strings.Contains(w.Body.String(), "SAMLResponse"))
}

func TestServeSSOSignedRequestFailsRequestStage(t *testing.T) {
	testCases := []struct {
		name           string
		have           func(*saml.AuthnRequest)
		expectedTop    string
		expectedSecond string
	}{
		{"Version", func(r *saml.AuthnRequest) { r.Version = "3.0" }, saml.StatusVersionMismatch, saml.StatusRequestVersionTooHigh},
		{"Destination", func(r *saml.AuthnRequest) { r.Destination = "https://idp.example.com/other" }, saml.StatusRequester, saml.StatusRequestDenied},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := signatureTestIDP(t)

			var id string

			body := signedPostBody(t, &test.SP, func(r *saml.AuthnRequest) {
				id = r.ID

				tc.have(r)
			})

			form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
			r := httptest.NewRequest(http.MethodPost, signatureTestSSOURL, strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			w := httptest.NewRecorder()
			test.IDP.ServeSSO(w, r)

			assertRequestStatus(t, w, id, tc.expectedTop, tc.expectedSecond)
		})
	}
}

func TestServeSSOResponderWhenAssertionMakerFails(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	useSession(test)

	test.Config().AssertionMaker = assertionMakerFunc(func(*AuthnRequest, *saml.Session) error { return errors.New("boom") })

	w, id := serveSSOModified(t, test, func(*saml.AuthnRequest) {})
	assertRequestStatus(t, w, id, saml.StatusResponder, "")
	assert.False(t, strings.Contains(w.Body.String(), "boom"))
}

func TestServeSSOResponderWhenEncryptionFails(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	useSession(test)

	called := false

	test.Config().EncryptionKeyEnforcer = encryptionKeyEnforcerFunc(func(*AuthnRequest, ServiceProviderEncryptionKey) error {
		called = true

		return errors.New("boom")
	})

	w, id := serveSSOModified(t, test, func(*saml.AuthnRequest) {})
	assert.True(t, called)
	assertRequestStatus(t, w, id, saml.StatusResponder, "")
	assert.False(t, strings.Contains(w.Body.String(), "boom"))
}

func TestServeSSOInvalidNameIDPolicyFromAssertionMaker(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	useSession(test)

	test.Config().AssertionMaker = assertionMakerFunc(func(*AuthnRequest, *saml.Session) error {
		return fmt.Errorf("x: %w", saml.ErrInvalidNameIDPolicy)
	})

	w, id := serveSSOModified(t, test, func(*saml.AuthnRequest) {})
	assertRequestStatus(t, w, id, saml.StatusRequester, saml.StatusInvalidNameIDPolicy)
}

func TestErrorStatusCodes(t *testing.T) {
	idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}

	testCases := []struct {
		name                        string
		expectedErr                 error
		expectedTop, expectedSecond string
	}{
		{"RequestStage", saml.ErrRequestNotCurrent.WithDebug("expired"), saml.StatusRequester, saml.StatusRequestDenied},
		{"WrappedRequestStage", fmt.Errorf("validate: %w", saml.ErrVersionMismatch), saml.StatusVersionMismatch, ""},
		{"NameIDPolicy", fmt.Errorf("cannot issue a NameID: %w", saml.ErrInvalidNameIDPolicy), saml.StatusRequester, saml.StatusInvalidNameIDPolicy},
		{"Other", errors.New("cannot find service provider"), saml.StatusResponder, ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			top, second := statusCodes(idp.ErrorStatus(nil, tc.expectedErr))
			assert.Equal(t, top, tc.expectedTop)
			assert.Equal(t, second, tc.expectedSecond)
		})
	}
}

func TestRespondableAfterValidate(t *testing.T) {
	validate := func(t *testing.T, modify func(*saml.AuthnRequest)) (*AuthnRequest, error) {
		t.Helper()

		test := NewIdentityProviderTest(t, applyKey)
		request, err := test.SP.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/saml/sso", saml.HTTPPostBinding, saml.HTTPPostBinding)
		require.NoError(t, err)
		modify(request)

		doc := etree.NewDocument()
		doc.SetRoot(request.Element())
		body, err := doc.WriteToBytes()
		require.NoError(t, err)

		req := &AuthnRequest{IDP: &test.IDP, HTTPRequest: httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", nil), RequestBuffer: body, Now: testNow()}

		return req, req.Validate()
	}

	req, err := validate(t, func(r *saml.AuthnRequest) { r.ID = "bad id" })
	assert.True(t, errors.Is(err, saml.ErrMalformedRequest), "%v", err)
	assert.False(t, req.Respondable(), "a request that fails before its endpoint is known must not get a SAML response")
	assert.NotNil(t, req.MakeErrorResponse(err))

	req, err = validate(t, func(r *saml.AuthnRequest) { r.Version = "3.0" })
	assert.True(t, errors.Is(err, saml.ErrRequestVersionTooHigh), "%v", err)
	assert.True(t, req.Respondable())
	assert.Equal(t, req.IDP.ErrorStatus(nil, err).StatusCode.Value, saml.StatusVersionMismatch)
	require.NoError(t, req.MakeErrorResponse(err))
}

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

type encryptionKeyEnforcerFunc func(*AuthnRequest, ServiceProviderEncryptionKey) error

func (f encryptionKeyEnforcerFunc) EnforceEncryptionKey(_ context.Context, req *AuthnRequest, key ServiceProviderEncryptionKey) error {
	return f(req, key)
}

func useSession(test *IdentityProviderTest) {
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session {
			return &saml.Session{ID: "f00f00", UserName: "alice", NameID: "alice"}
		},
	}
}
