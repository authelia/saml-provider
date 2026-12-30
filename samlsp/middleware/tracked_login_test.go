// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/samlsp"
	"authelia.com/provider/saml/testsaml/verified"
)

// SAMLBind §3.5.5.2 and §3.6.5.2.
func TestCreateSessionFromAssertionFinishesTheRequestThatTheAssertionAnswers(t *testing.T) {
	bearer := func(ids ...string) []saml.SubjectConfirmation {
		confirmations := make([]saml.SubjectConfirmation, 0, len(ids))
		for _, id := range ids {
			confirmations = append(confirmations, saml.SubjectConfirmation{
				Method:                  samlcore.BearerSubjectConfirmationMethod,
				SubjectConfirmationData: &saml.SubjectConfirmationData{InResponseTo: id},
			})
		}

		return confirmations
	}

	testCases := []struct {
		name             string
		have             []saml.SubjectConfirmation
		haveID           string
		expectedLocation string
		expectedFinished bool
		expectedErr      error
	}{
		{name: "SameRequest", have: bearer("id-1"), haveID: "id-1", expectedLocation: "/frob", expectedFinished: true},
		{name: "OneOfSeveralConfirmations", have: bearer("", "id-1"), haveID: "id-1", expectedLocation: "/frob", expectedFinished: true},
		{name: "Unsolicited", have: bearer(""), haveID: "id-1", expectedLocation: "/default"},
		{name: "UnsolicitedAndTrackedWithoutAnID", have: bearer(""), expectedLocation: "/default"},
		{name: "UnsolicitedWithoutConfirmationData", have: []saml.SubjectConfirmation{{Method: samlcore.BearerSubjectConfirmationMethod}}, haveID: "id-1", expectedLocation: "/default"},
		{name: "AnotherRequest", have: bearer("id-2"), haveID: "id-1", expectedErr: saml.ErrInResponseToMismatch},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewMiddlewareTest(t)
			test.Middleware.ServiceProvider.Config.(*samlsp.Config).AllowIDPInitiated = true

			var got error

			test.Middleware.OnError = func(_ http.ResponseWriter, _ *http.Request, err error) { got = err }

			w := httptest.NewRecorder()
			index, err := test.Middleware.RequestTracker.TrackRequest(w, httptest.NewRequest(http.MethodGet, "/frob", nil), tc.haveID)
			require.NoError(t, err)
			require.Len(t, w.Result().Cookies(), 1)

			tracked := w.Result().Cookies()[0]
			r := postFields("/saml2/acs", map[string]string{"SAMLResponse": "unused", "RelayState": index})
			require.NoError(t, r.ParseForm())
			r.AddCookie(tracked)

			w = httptest.NewRecorder()
			test.Middleware.CreateSessionFromAssertion(w, r, verified.NewAssertion(&saml.Assertion{Subject: &saml.Subject{SubjectConfirmations: tc.have}}), "/default")

			cookies := w.Result().Cookies()
			names := make([]string, 0, len(cookies))

			for _, cookie := range cookies {
				names = append(names, cookie.Name)
			}

			assert.Equal(t, tc.expectedFinished, len(names) != 0 && names[0] == tracked.Name)

			if tc.expectedErr != nil {
				require.ErrorIs(t, got, tc.expectedErr)
				assert.Empty(t, names)

				return
			}

			require.NoError(t, got)
			assert.Contains(t, names, "ttt")
			assert.Equal(t, tc.expectedLocation, w.Header().Get("Location"))
		})
	}
}
