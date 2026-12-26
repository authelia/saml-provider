// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

func TestAlgorithmFallbackIsVerifiedAsItsRequest(t *testing.T) {
	test := issuanceTestIDP(t)
	bits := test.Config().SigningKeys[0].Signer.(*rsa.PrivateKey).N.BitLen()

	metadata := test.SP.Metadata(context.Background())
	algorithmsListed([]saml.SigningMethod{{Algorithm: dsig.RSASHA512SignatureMethod, MinKeySize: bits * 2}}, nil)(metadata)

	for _, tc := range []struct {
		name     string
		request  *AuthnRequest
		verified bool
	}{
		{name: "unsigned request", request: &AuthnRequest{serviceProviderMetadata: metadata}},
		{name: "signed request", request: &AuthnRequest{serviceProviderMetadata: metadata, requestAuthenticated: true}, verified: true},
		{name: "chosen by the identity provider", request: &AuthnRequest{serviceProviderMetadata: metadata, serviceProviderChosen: true}, verified: true},
		{name: "no request", verified: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var observer saml.RecordingObserver

			test.Config().Observer = &observer

			_, err := test.IDP.issuance(IssuanceRequest{ServiceProviderMetadata: metadata, AuthnRequest: tc.request})
			require.NoError(t, err)

			events := eventsOfKind(&observer, saml.EventAlgorithmFallback)
			require.Len(t, events, 1)
			assert.Equal(t, events[0].Verified, tc.verified)
			assert.Equal(t, events[0].ServiceProvider, metadata.EntityID)
		})
	}
}

func TestInvalidSubjectIDWarningIsVerifiedAsItsRequest(t *testing.T) {
	wanted := service(0, nil, requested(saml.SubjectIDAttributeName, uriAttrNameFormat))

	for _, authenticated := range []bool{false, true} {
		test := NewIdentityProviderTest(t, applyKey)

		var observer saml.RecordingObserver

		test.Config().Observer = &observer

		req := attributeReleaseRequest(t, test, "", wanted)
		req.requestAuthenticated = authenticated

		releasedAttributes(t, req, &saml.Session{ID: "s", NameID: "alice", SubjectID: "alice"})

		events := eventsOfKind(&observer, saml.EventAttributeRelease)
		require.Len(t, events, 1)
		assert.Equal(t, events[0].Outcome, saml.OutcomeWarning)
		assert.Equal(t, events[0].Verified, authenticated)
	}
}

func TestLogoutParticipantPartialLogoutIsWarning(t *testing.T) {
	for _, tc := range []struct {
		code    saml.StatusCode
		outcome saml.Outcome
	}{
		{code: saml.StatusCode{Value: saml.StatusSuccess, StatusCode: &saml.StatusCode{Value: saml.StatusPartialLogout}}, outcome: saml.OutcomeWarning},
		{code: saml.StatusCode{Value: saml.StatusResponder}, outcome: saml.OutcomeFailure},
	} {
		t.Run(tc.code.Value, func(t *testing.T) {
			f := newPropagationFixture(t)

			var observer saml.RecordingObserver

			f.test.Config().Observer = &observer

			w := f.startLogout(t)
			w = serveSLO(f.test, respondAsSPWithStatusCode(t, f.a, sentLogoutRequest(t, w), tc.code))
			serveSLO(f.test, respondAsSP(t, f.b, sentLogoutRequest(t, w)))

			require.NotNil(t, f.provider.result)
			assert.True(t, f.provider.result.Partial())
			assert.Equal(t, f.provider.result.Participants[0].Outcome, saml.LogoutOutcomeFailed)

			var outcomes []saml.Outcome

			for _, event := range eventsOfKind(&observer, saml.EventLogoutPropagation) {
				if event.ServiceProvider == spConfig(f.a).MetadataURL.String() {
					outcomes = append(outcomes, event.Outcome)
					assert.True(t, event.Verified)
					assert.NotNil(t, event.Err)
				}
			}

			assert.Equal(t, outcomes, []saml.Outcome{tc.outcome})
		})
	}
}

func TestLogoutResponseWriteFailureKeepsBothCauses(t *testing.T) {
	test, _ := logoutTestIDP(t)

	policyErr := errors.New("no issuance for this service provider")
	test.Config().IssuancePolicy = issuancePolicyFunc(func(IssuanceRequest) (Issuance, error) {
		return Issuance{}, policyErr
	})

	var observer saml.RecordingObserver

	test.Config().Observer = &observer

	metadata := test.SP.Metadata(context.Background())
	req := &LogoutRequest{
		IDP:                     &test.IDP,
		HTTPRequest:             httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/slo", nil),
		serviceProviderMetadata: metadata,
		sloEndpoint:             &saml.Endpoint{Binding: saml.HTTPRedirectBinding, Location: "https://sp.example.com/saml2/slo"},
		Now:                     testNow(),
	}

	req.fail(httptest.NewRecorder(), saml.ErrRequestDenied)

	events := eventsOfKind(&observer, saml.EventLogout)
	require.Len(t, events, 1)
	assert.True(t, errors.Is(events[0].Err, saml.ErrServerError))
	assert.True(t, errors.Is(events[0].Err, policyErr))
	assert.True(t, errors.Is(events[0].Err, saml.ErrRequestDenied))
}

func TestServeSSOReportsRefusalOfSessionProvider(t *testing.T) {
	for _, tc := range []struct {
		name   string
		get    func(w http.ResponseWriter, req *AuthnRequest) *saml.Session
		err    error
		events int
	}{
		{
			name:   "refusal",
			err:    saml.ErrRequestDenied.WithDebug("the user declined"),
			events: 1,
		},
		{
			name: "login form",
			get: func(w http.ResponseWriter, _ *AuthnRequest) *saml.Session {
				_, _ = w.Write([]byte("<form></form>"))

				return nil
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test := issuanceTestIDP(t)

			var observer saml.RecordingObserver

			test.Config().Observer = &observer
			test.Config().SessionProvider = &mockSessionProvider{
				Err: tc.err,
				GetSessionFunc: func(w http.ResponseWriter, _ *http.Request, req *AuthnRequest) *saml.Session {
					return tc.get(w, req)
				},
			}

			serveSSO(test, replayPostRequest(signedPostBody(t, &test.SP, nil), nil))

			events := eventsOfKind(&observer, saml.EventSSO)
			require.Len(t, events, tc.events)

			if tc.events != 0 {
				assert.Equal(t, events[0].Outcome, saml.OutcomeFailure)
				assert.True(t, errors.Is(events[0].Err, saml.ErrRequestDenied))
				assert.True(t, events[0].Verified)
			}
		})
	}
}

func eventsOfKind(observer *saml.RecordingObserver, kind saml.EventKind) []saml.Event {
	var events []saml.Event

	for _, event := range observer.Events() {
		if event.Kind == kind {
			events = append(events, event)
		}
	}

	return events
}
