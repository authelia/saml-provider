// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRequireAccountRefusesTheSessionOfAFailedLookup(t *testing.T) {
	testCases := []struct {
		name         string
		haveSession  Session
		haveErr      error
		expectedCode int
		expectedErr  string
	}{
		{name: "Session", haveSession: JWTSessionClaims{}, expectedCode: http.StatusOK},
		{name: "SessionThatIsNotAccepted", haveSession: JWTSessionClaims{}, haveErr: fmt.Errorf("%w: %w", ErrNoSession, ErrSessionExpired), expectedCode: http.StatusFound},
		{name: "SessionThatMayHaveEnded", haveSession: JWTSessionClaims{}, haveErr: errors.New("the store failed"), expectedCode: http.StatusTeapot, expectedErr: "the store failed"},
		{name: "NeitherSessionNorError", expectedCode: http.StatusTeapot, expectedErr: "saml: the session provider returned neither a session nor an error"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewMiddlewareTest(t)
			test.Middleware.Session = fixedSessionProvider{session: tc.haveSession, err: tc.haveErr}

			var got error

			test.Middleware.OnError = func(w http.ResponseWriter, _ *http.Request, err error) {
				got = err

				w.WriteHeader(http.StatusTeapot)
			}

			w := httptest.NewRecorder()
			test.Middleware.RequireAccount(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).
				ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/frob", nil))

			assert.Equal(t, tc.expectedCode, w.Code)

			if tc.expectedErr == "" {
				assert.NoError(t, got)
			} else {
				assert.EqualError(t, got, tc.expectedErr)
			}
		})
	}
}

type fixedSessionProvider struct {
	SessionProvider
	session Session
	err     error
}

func (p fixedSessionProvider) GetSession(*http.Request) (Session, error) {
	return p.session, p.err
}
