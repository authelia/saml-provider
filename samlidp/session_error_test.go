// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestServeSSOAnswersErrorOfSessionProvider(t *testing.T) {
	yes := true
	errStore := errors.New("the session store at 10.0.0.1 is down")

	testCases := []struct {
		name           string
		have           error
		force, passive *bool
		expected       *saml.StatusError
		debug          string
		calls          []string
	}{
		{
			name:     "ShouldAnswerStatusErrorOfGetSession",
			have:     saml.ErrRequestDenied,
			expected: saml.ErrRequestDenied,
			calls:    []string{"GetSession"},
		},
		{
			name:     "ShouldAnswerWrappedStatusErrorOfGetSession",
			have:     fmt.Errorf("the account is disabled: %w", saml.ErrAuthnFailed),
			expected: saml.ErrAuthnFailed,
			debug:    "the account is disabled",
			calls:    []string{"GetSession"},
		},
		{
			name:     "ShouldAnswerServerErrorForOtherErrorOfGetSession",
			have:     errStore,
			expected: saml.ErrServerError,
			debug:    "10.0.0.1",
			calls:    []string{"GetSession"},
		},
		{
			name:     "ShouldAnswerStatusErrorOfGetForcedSession",
			have:     saml.ErrAuthnFailed,
			force:    &yes,
			expected: saml.ErrAuthnFailed,
			calls:    []string{"GetForcedSession"},
		},
		{
			// SAMLCore §3.4.1: NoPassive says that the principal can't be authenticated passively, which a session
			// store that failed doesn't establish.
			name:     "ShouldAnswerServerErrorAndNotNoPassiveForErrorOfGetPassiveSession",
			have:     errStore,
			passive:  &yes,
			expected: saml.ErrServerError,
			debug:    "10.0.0.1",
			calls:    []string{"GetPassiveSession"},
		},
		{
			name:     "ShouldAnswerStatusErrorOfGetPassiveSession",
			have:     saml.ErrRequestDenied,
			passive:  &yes,
			expected: saml.ErrRequestDenied,
			calls:    []string{"GetPassiveSession"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)

			var observer saml.RecordingObserver

			test.Config().Observer = &observer

			base := &constraintSessionProvider{session: &saml.Session{ID: "s", NameID: "alice"}, err: tc.have}
			w := serveConstrainedSSO(t, test, fullProvider{passiveProvider{base}, forceProvider{base}}, tc.force, tc.passive)

			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			_, response := postedResponse(t, w.Body.String())
			top, second := statusCodes(response.Status)

			assert.Equal(t, tc.expected.TopLevelField, top)
			assert.Equal(t, tc.expected.SecondLevelField, second)
			assert.Nil(t, response.Assertion)
			assert.Nil(t, response.EncryptedAssertion)
			assert.NotContains(t, w.Body.String(), "10.0.0.1")
			assert.Equal(t, tc.calls, base.calls)

			events := eventsOfKind(&observer, saml.EventSSO)
			require.Len(t, events, 1)

			assert.Equal(t, saml.OutcomeFailure, events[0].Outcome)
			assert.ErrorIs(t, events[0].Err, tc.expected)
			assert.Contains(t, saml.ToStatusError(events[0].Err).Debug(), tc.debug)
		})
	}
}

func TestServeECPAnswersErrorOfSessionProvider(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *saml.StatusError
	}{
		{
			name:     "ShouldAnswerStatusError",
			have:     saml.ErrAuthnFailed,
			expected: saml.ErrAuthnFailed,
		},
		{
			name:     "ShouldAnswerServerErrorForOtherError",
			have:     errors.New("the directory at 10.0.0.1 is down"),
			expected: saml.ErrServerError,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, provider := ecpTestIDP(t, nil)

			var observer saml.RecordingObserver

			test.Config().Observer = &observer
			provider.err = tc.have

			w, id := serveECP(t, test, nil)

			assertECPStatus(t, w, id, tc.expected.TopLevelField, tc.expected.SecondLevelField)
			assert.NotContains(t, w.Body.String(), "10.0.0.1")

			events := eventsOfKind(&observer, saml.EventECP)
			require.Len(t, events, 1)

			assert.Equal(t, saml.OutcomeFailure, events[0].Outcome)
			assert.ErrorIs(t, events[0].Err, tc.expected)
			assert.ErrorIs(t, events[0].Err, tc.have)
		})
	}
}

func TestServeIDPInitiatedAnswersErrorOfSessionProviderWithHTTPStatus(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *saml.StatusError
	}{
		{
			name:     "ShouldAnswerStatusError",
			have:     saml.ErrRequestDenied,
			expected: saml.ErrRequestDenied,
		},
		{
			name:     "ShouldAnswerServerErrorForOtherError",
			have:     errors.New("the session store at 10.0.0.1 is down"),
			expected: saml.ErrServerError,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := issuanceTestIDP(t)

			var observer saml.RecordingObserver

			test.Config().Observer = &observer
			test.Config().SessionProvider = &mockSessionProvider{Err: tc.have}

			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/services/sp/whoami", nil)
			test.IDP.ServeIDPInitiated(w, r, IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String()})

			assert.Equal(t, tc.expected.HTTPStatus(), w.Code)
			assert.NotContains(t, w.Body.String(), "SAMLResponse")
			assert.NotContains(t, w.Body.String(), "10.0.0.1")

			events := eventsOfKind(&observer, saml.EventIDPInitiatedSSO)
			require.Len(t, events, 1)

			assert.ErrorIs(t, events[0].Err, tc.expected)
			assert.ErrorIs(t, events[0].Err, tc.have)
		})
	}
}
