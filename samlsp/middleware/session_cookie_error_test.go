// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/testsaml/verified"
)

func TestGetSessionKeepsTheReasonThatACookieIsNotASession(t *testing.T) {
	test := NewMiddlewareTest(t)
	provider := test.Middleware.Session.(CookieSessionProvider)

	_, err := provider.GetSession(requestWithSessionCookie(""))
	assert.Equal(t, ErrNoSession, err)

	_, err = provider.GetSession(requestWithSessionCookie(test.expectedSessionCookie))
	require.NoError(t, err)

	provider.Codec = failingSessionCodec{}
	_, err = provider.GetSession(requestWithSessionCookie("value"))
	require.ErrorIs(t, err, ErrNoSession)
	assert.ErrorIs(t, err, errTestCodec)

	_, err = provider.EndCurrentSession(httptest.NewRecorder(), requestWithSessionCookie("value"))
	assert.ErrorIs(t, err, ErrNoSession)
}

func TestGetSessionTellsAnExpiredSessionApart(t *testing.T) {
	test := NewMiddlewareTest(t)

	_, err := test.Middleware.Session.GetSession(requestWithSessionCookie("not a token"))
	require.ErrorIs(t, err, ErrNoSession)
	assert.NotErrorIs(t, err, ErrSessionExpired)

	now := testNow().Add(100 * 365 * 24 * time.Hour)
	setTestNow(t, now)

	_, err = test.Middleware.Session.GetSession(requestWithSessionCookie(test.expectedSessionCookie))
	require.ErrorIs(t, err, ErrNoSession)
	assert.ErrorIs(t, err, ErrSessionExpired)
}

func TestRequireAccountLogsWhyACookieIsNotASession(t *testing.T) {
	testCases := []struct {
		name       string
		haveCookie string
		haveLater  time.Duration
		expected   bool
	}{
		{name: "NoCookie"},
		{name: "Unreadable", haveCookie: "not-a-token", expected: true},
		{name: "Expired", haveLater: 100 * 365 * 24 * time.Hour},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewMiddlewareTest(t)

			if tc.haveLater != 0 {
				tc.haveCookie = test.expectedSessionCookie
				now := testNow().Add(tc.haveLater)
				setTestNow(t, now)
			}

			handler := test.Middleware.RequireAccount(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				assert.Fail(t, "the request has no session")
			}))
			recorder := httptest.NewRecorder()
			output := captureLog(t, func() { handler.ServeHTTP(recorder, requestWithSessionCookie(tc.haveCookie)) })

			assert.Equal(t, http.StatusFound, recorder.Code)
			assert.True(t, strings.HasPrefix(recorder.Header().Get("Location"), "https://idp.testshib.org/"), recorder.Header().Get("Location"))

			if !tc.expected {
				assert.Empty(t, output)

				return
			}

			assert.Contains(t, output, "WARN")
			assert.Contains(t, output, "saml: the session cookie is not accepted")
			assert.NotContains(t, output, tc.haveCookie)
		})
	}
}

func TestCreateSessionRefusesACookieThatABrowserDrops(t *testing.T) {
	testCases := []struct {
		name       string
		haveSize   int
		haveSuffix string
		expected   error
	}{
		{name: "Largest", haveSize: 4096},
		{name: "Larger", haveSize: 4097, expected: ErrSessionCookieTooLarge},
		{name: "LargestWithQuotationMarks", haveSize: 4093, haveSuffix: ","},
		{name: "LargerWithQuotationMarks", haveSize: 4094, haveSuffix: ",", expected: ErrSessionCookieTooLarge},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := CookieSessionProvider{Name: "token", Codec: sizedSessionCodec{size: tc.haveSize - len("token"), suffix: tc.haveSuffix}}
			recorder := httptest.NewRecorder()

			err := provider.CreateSession(recorder, httptest.NewRequest(http.MethodPost, "/saml/acs", nil), verified.NewAssertion(&saml.Assertion{}))
			if tc.expected == nil {
				require.NoError(t, err)
				assert.NotEmpty(t, recorder.Header().Values("Set-Cookie"))

				return
			}

			require.ErrorIs(t, err, tc.expected)
			assert.ErrorContains(t, err, "4097")
			assert.Empty(t, recorder.Header().Values("Set-Cookie"))
		})
	}
}

func TestMiddlewareDoesNotRedirectWithASessionThatABrowserDrops(t *testing.T) {
	test := NewMiddlewareTest(t)
	assertion := &saml.Assertion{AttributeStatements: []saml.AttributeStatement{{Attributes: []saml.Attribute{{
		Name: "groups", Values: []saml.AttributeValue{{Value: strings.Repeat("g", 4096)}},
	}}}}}

	recorder := httptest.NewRecorder()
	output := captureLog(t, func() {
		test.Middleware.CreateSessionFromAssertion(recorder, httptest.NewRequest(http.MethodPost, "/saml2/acs", nil), verified.NewAssertion(assertion), "/")
	})

	assert.Equal(t, http.StatusForbidden, recorder.Code)
	assert.Contains(t, output, "session cookie")
}

type failingSessionCodec struct{ SessionCodec }

func (failingSessionCodec) Decode(context.Context, string) (Session, error) { return nil, errTestCodec }

type sizedSessionCodec struct {
	SessionCodec

	size   int
	suffix string
}

func (sizedSessionCodec) New(context.Context, *saml.Assertion) (Session, error) {
	return struct{}{}, nil
}

func (c sizedSessionCodec) Encode(Session) (string, error) {
	return strings.Repeat("a", c.size) + c.suffix, nil
}

func requestWithSessionCookie(value string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/frob", nil)
	if value != "" {
		r.Header.Set("Cookie", "ttt="+value)
	}

	return r
}
