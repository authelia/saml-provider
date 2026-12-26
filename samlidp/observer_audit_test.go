// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestSSOEventNamesTheSubjectAndWhatTheAssertionSays(t *testing.T) {
	test := issuanceTestIDP(t)
	recorder := &saml.RecordingObserver{}
	test.Config().Observer = recorder
	made := recordMadeAssertion(test)

	response := serveSSOWithSession(t, test, auditSession(), nil)
	require.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)

	event := auditEvent(t, recorder, saml.EventSSO)
	require.NotNil(t, *made)
	assert.Equal(t, event.Outcome, saml.OutcomeSuccess)
	assert.Equal(t, event.Subject, auditTestUserName)
	assert.NotEqual(t, event.NameIDFormat, "")
	assert.Equal(t, event.NameIDFormat, (*made).Subject.NameID.Format)
	assert.Equal(t, event.SessionIndex, auditTestSessionIndex)
	assert.Equal(t, event.SessionIndex, (*made).AuthnStatements[0].SessionIndex)
}

func TestIDPInitiatedEventNamesTheSubjectAndWhatTheAssertionSays(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	recorder := &saml.RecordingObserver{}
	test.Config().Observer = recorder
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session { return auditSession() },
	}
	made := recordMadeAssertion(test)

	w := httptest.NewRecorder()
	test.IDP.ServeIDPInitiated(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso", nil), IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String()})
	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	event := auditEvent(t, recorder, saml.EventIDPInitiatedSSO)
	assert.Equal(t, event.Outcome, saml.OutcomeSuccess)
	assert.Equal(t, event.Subject, auditTestUserName)
	assert.NotEqual(t, event.NameIDFormat, "")
	assert.Equal(t, event.NameIDFormat, (*made).Subject.NameID.Format)
	assert.Equal(t, event.SessionIndex, auditTestSessionIndex)
}

func TestSSOEventOfAFailureNamesOnlyAPrincipalThatIsKnown(t *testing.T) {
	t.Run("RefusedBeforeTheSession", func(t *testing.T) {
		test := issuanceTestIDP(t)
		recorder := &saml.RecordingObserver{}
		test.Config().Observer = recorder
		test.Config().SessionProvider = &mockSessionProvider{Err: saml.ErrAuthnFailed}

		w := serveSSO(test, replayPostRequest(signedPostBody(t, &test.SP, nil), nil))
		require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

		event := auditEvent(t, recorder, saml.EventSSO)
		assert.Equal(t, event.Outcome, saml.OutcomeFailure)
		assert.Equal(t, []string{event.Subject, event.NameIDFormat, event.SessionIndex}, []string{"", "", ""})
	})

	t.Run("FailedAfterTheSession", func(t *testing.T) {
		test := issuanceTestIDP(t)
		recorder := &saml.RecordingObserver{}
		test.Config().Observer = recorder
		test.Config().SessionProvider = &mockSessionProvider{
			GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session { return auditSession() },
		}
		test.Config().AssertionMaker = assertionMakerFunc(func(*AuthnRequest, *saml.Session) error { return errors.New("boom") })

		serveSSO(test, replayPostRequest(signedPostBody(t, &test.SP, nil), nil))

		event := auditEvent(t, recorder, saml.EventSSO)
		assert.Equal(t, event.Outcome, saml.OutcomeFailure)
		assert.Equal(t, []string{event.Subject, event.NameIDFormat, event.SessionIndex}, []string{auditTestUserName, "", ""})
	})

	t.Run("FailedAfterTheAssertionWasMade", func(t *testing.T) {
		test := issuanceTestIDP(t)
		recorder := &saml.RecordingObserver{}
		test.Config().Observer = recorder
		test.Config().SessionProvider = &mockSessionProvider{
			GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session { return auditSession() },
		}
		test.Config().AssertionMaker = assertionMakerFunc(func(req *AuthnRequest, session *saml.Session) error {
			if err := (DefaultAssertionMaker{}).MakeAssertion(context.Background(), req, session); err != nil {
				return err
			}

			return saml.ErrAuthnFailed
		})

		serveSSO(test, replayPostRequest(signedPostBody(t, &test.SP, nil), nil))

		event := auditEvent(t, recorder, saml.EventSSO)
		assert.Equal(t, event.Outcome, saml.OutcomeFailure)
		assert.Equal(t, []string{event.Subject, event.NameIDFormat, event.SessionIndex}, []string{auditTestUserName, "", ""})
	})
}

func TestIDPInitiatedEventOfAFailureNamesOnlyAPrincipalThatIsKnown(t *testing.T) {
	t.Run("UnknownServiceProvider", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		recorder := &saml.RecordingObserver{}
		test.Config().Observer = recorder
		test.Config().SessionProvider = &mockSessionProvider{
			GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session { return auditSession() },
		}

		w := httptest.NewRecorder()
		test.IDP.ServeIDPInitiated(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso", nil), IDPInitiatedRequest{ServiceProviderID: "https://unknown.example.com/"})
		require.Equal(t, w.Code, http.StatusNotFound)

		event := auditEvent(t, recorder, saml.EventIDPInitiatedSSO)
		assert.Equal(t, []string{event.Subject, event.NameIDFormat, event.SessionIndex}, []string{"", "", ""})
	})

	t.Run("FailedAfterTheSession", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		recorder := &saml.RecordingObserver{}
		test.Config().Observer = recorder
		test.Config().SessionProvider = &mockSessionProvider{
			GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session { return auditSession() },
		}
		test.Config().AssertionMaker = assertionMakerFunc(func(*AuthnRequest, *saml.Session) error { return errors.New("boom") })

		w := httptest.NewRecorder()
		test.IDP.ServeIDPInitiated(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso", nil), IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String()})
		require.Equal(t, w.Code, http.StatusInternalServerError)

		event := auditEvent(t, recorder, saml.EventIDPInitiatedSSO)
		assert.Equal(t, event.Outcome, saml.OutcomeFailure)
		assert.Equal(t, []string{event.Subject, event.NameIDFormat, event.SessionIndex}, []string{auditTestUserName, "", ""})
	})
}

func TestEventsOfOtherKindsNameNoSubject(t *testing.T) {
	f := newPropagationFixture(t)
	recorder := &saml.RecordingObserver{}
	f.test.Config().Observer = recorder
	f.session.UserName = auditTestUserName

	w, _ := f.serveSLOFromA(t)
	serveSLO(f.test, respondAsSP(t, f.b, sentLogoutRequest(t, w)))

	events := recorder.Events()
	require.Len(t, events, 2)

	for _, event := range events {
		assert.Equal(t, []string{event.Subject, event.NameIDFormat, event.SessionIndex}, []string{"", "", ""}, "%s", event)
	}
}

func auditSession() *saml.Session {
	return &saml.Session{
		ID:           "session-audit",
		UserName:     auditTestUserName,
		NameID:       "alice@example.com",
		NameIDFormat: string(saml.EmailAddressNameIDFormat),
		Index:        auditTestSessionIndex,
	}
}

func recordMadeAssertion(test *IdentityProviderTest) **saml.Assertion {
	made := new(*saml.Assertion)

	test.Config().AssertionMaker = assertionMakerFunc(func(req *AuthnRequest, session *saml.Session) error {
		if err := (DefaultAssertionMaker{}).MakeAssertion(context.Background(), req, session); err != nil {
			return err
		}

		*made = req.Assertion

		return nil
	})

	return made
}

func auditEvent(t *testing.T, recorder *saml.RecordingObserver, kind saml.EventKind) saml.Event {
	t.Helper()

	var found []saml.Event

	for _, event := range recorder.Events() {
		if event.Kind == kind {
			found = append(found, event)
		}
	}

	require.Len(t, found, 1, "%v", recorder.Events())

	return found[0]
}
