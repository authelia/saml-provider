// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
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
	for name, tc := range map[string]struct {
		cookie string
		later  time.Duration
		logged bool
	}{
		"no cookie":  {},
		"unreadable": {cookie: "not-a-token", logged: true},
		"expired":    {later: 100 * 365 * 24 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewMiddlewareTest(t)

			if tc.later != 0 {
				tc.cookie = test.expectedSessionCookie
				now := testNow().Add(tc.later)
				setTestNow(t, now)
			}

			handler := test.Middleware.RequireAccount(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				assert.Fail(t, "the request has no session")
			}))
			recorder := httptest.NewRecorder()
			output := captureLog(t, func() { handler.ServeHTTP(recorder, requestWithSessionCookie(tc.cookie)) })

			assert.Equal(t, http.StatusFound, recorder.Code)
			assert.True(t, strings.HasPrefix(recorder.Header().Get("Location"), "https://idp.testshib.org/"), recorder.Header().Get("Location"))

			if !tc.logged {
				assert.Empty(t, output)

				return
			}

			assert.Contains(t, output, "WARN")
			assert.Contains(t, output, "saml: the session cookie is not accepted")
			assert.NotContains(t, output, tc.cookie)
		})
	}
}

func TestCreateSessionRefusesACookieThatABrowserDrops(t *testing.T) {
	for name, tc := range map[string]struct {
		size   int
		suffix string
		err    error
	}{
		"largest":                      {size: 4096},
		"larger":                       {size: 4097, err: ErrSessionCookieTooLarge},
		"largest with quotation marks": {size: 4093, suffix: ","},
		"larger with quotation marks":  {size: 4094, suffix: ",", err: ErrSessionCookieTooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			provider := CookieSessionProvider{Name: "token", Codec: sizedSessionCodec{size: tc.size - len("token"), suffix: tc.suffix}}
			recorder := httptest.NewRecorder()

			err := provider.CreateSession(recorder, httptest.NewRequest(http.MethodPost, "/saml/acs", nil), verified.NewAssertion(&saml.Assertion{}))
			if tc.err == nil {
				require.NoError(t, err)
				assert.NotEmpty(t, recorder.Header().Values("Set-Cookie"))

				return
			}

			require.ErrorIs(t, err, tc.err)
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

func (failingSessionCodec) Decode(string) (Session, error) { return nil, errTestCodec }

type sizedSessionCodec struct {
	SessionCodec

	size   int
	suffix string
}

func (sizedSessionCodec) New(*saml.Assertion) (Session, error) { return struct{}{}, nil }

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
