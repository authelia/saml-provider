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
	for _, tc := range []struct {
		version string
		second  string
	}{
		{"3.0", saml.StatusRequestVersionTooHigh},
		{"1.1", saml.StatusRequestVersionTooLow},
		{"2.1", ""},
		{"x", ""},
	} {
		t.Run(tc.version, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			w, id := serveSSOModified(t, test, func(r *saml.AuthnRequest) { r.Version = tc.version })
			assertRequestStatus(t, w, id, saml.StatusVersionMismatch, tc.second)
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
	for name, binding := range map[string]string{
		"artifact": saml.HTTPArtifactBinding,
		"redirect": saml.HTTPRedirectBinding,
		"paos":     "urn:oasis:names:tc:SAML:2.0:bindings:PAOS",
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			w, id := serveSSOModified(t, test, func(r *saml.AuthnRequest) { r.ProtocolBinding = binding })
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
	for name, tc := range map[string]struct {
		mutate func(*saml.AuthnRequest)
		top    string
		second string
	}{
		"version":     {func(r *saml.AuthnRequest) { r.Version = "3.0" }, saml.StatusVersionMismatch, saml.StatusRequestVersionTooHigh},
		"destination": {func(r *saml.AuthnRequest) { r.Destination = "https://idp.example.com/other" }, saml.StatusRequester, saml.StatusRequestDenied},
	} {
		t.Run(name, func(t *testing.T) {
			test := signatureTestIDP(t)

			var id string

			body := signedPostBody(t, &test.SP, func(r *saml.AuthnRequest) {
				id = r.ID

				tc.mutate(r)
			})

			form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
			r := httptest.NewRequest(http.MethodPost, signatureTestSSOURL, strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			w := httptest.NewRecorder()
			test.IDP.ServeSSO(w, r)

			assertRequestStatus(t, w, id, tc.top, tc.second)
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

	for name, tc := range map[string]struct {
		err         error
		top, second string
	}{
		"request stage":         {saml.ErrRequestNotCurrent.WithDebug("expired"), saml.StatusRequester, saml.StatusRequestDenied},
		"wrapped request stage": {fmt.Errorf("validate: %w", saml.ErrVersionMismatch), saml.StatusVersionMismatch, ""},
		"name id policy":        {fmt.Errorf("cannot issue a NameID: %w", saml.ErrInvalidNameIDPolicy), saml.StatusRequester, saml.StatusInvalidNameIDPolicy},
		"other":                 {errors.New("cannot find service provider"), saml.StatusResponder, ""},
	} {
		t.Run(name, func(t *testing.T) {
			top, second := statusCodes(idp.ErrorStatus(nil, tc.err))
			assert.Equal(t, top, tc.top)
			assert.Equal(t, second, tc.second)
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
