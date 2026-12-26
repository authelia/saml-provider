// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSSOEventNamesTheSubjectAndWhatTheAssertionSays(t *testing.T) {
	test := issuanceTestIDP(t)
	recorder := &RecordingObserver{}
	test.Config().Observer = recorder
	made := recordMadeAssertion(test)

	response := serveSSOWithSession(t, test, auditSession(), nil)
	require.Equal(t, response.Status.StatusCode.Value, StatusSuccess)

	event := auditEvent(t, recorder, EventSSO)
	require.NotNil(t, *made)
	assert.Equal(t, event.Outcome, OutcomeSuccess)
	assert.Equal(t, event.Subject, auditTestUserName)
	assert.NotEqual(t, event.NameIDFormat, "")
	assert.Equal(t, event.NameIDFormat, (*made).Subject.NameID.Format)
	assert.Equal(t, event.SessionIndex, auditTestSessionIndex)
	assert.Equal(t, event.SessionIndex, (*made).AuthnStatements[0].SessionIndex)
}

func TestIDPInitiatedEventNamesTheSubjectAndWhatTheAssertionSays(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	recorder := &RecordingObserver{}
	test.Config().Observer = recorder
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session { return auditSession() },
	}
	made := recordMadeAssertion(test)

	w := httptest.NewRecorder()
	test.IDP.ServeIDPInitiated(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso", nil), IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String()})
	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	event := auditEvent(t, recorder, EventIDPInitiatedSSO)
	assert.Equal(t, event.Outcome, OutcomeSuccess)
	assert.Equal(t, event.Subject, auditTestUserName)
	assert.NotEqual(t, event.NameIDFormat, "")
	assert.Equal(t, event.NameIDFormat, (*made).Subject.NameID.Format)
	assert.Equal(t, event.SessionIndex, auditTestSessionIndex)
}

func TestSSOEventOfAFailureNamesOnlyAPrincipalThatIsKnown(t *testing.T) {
	t.Run("RefusedBeforeTheSession", func(t *testing.T) {
		test := issuanceTestIDP(t)
		recorder := &RecordingObserver{}
		test.Config().Observer = recorder
		test.Config().SessionProvider = &mockSessionProvider{
			GetSessionFunc: func(w http.ResponseWriter, _ *http.Request, req *IdpAuthnRequest) *Session {
				require.NoError(t, req.WriteErrorResponse(w, ErrAuthnFailed))

				return nil
			},
		}

		w := serveSSO(test, replayPostRequest(signedPostBody(t, &test.SP, nil), nil))
		require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

		event := auditEvent(t, recorder, EventSSO)
		assert.Equal(t, event.Outcome, OutcomeFailure)
		assert.Equal(t, []string{event.Subject, event.NameIDFormat, event.SessionIndex}, []string{"", "", ""})
	})

	t.Run("FailedAfterTheSession", func(t *testing.T) {
		test := issuanceTestIDP(t)
		recorder := &RecordingObserver{}
		test.Config().Observer = recorder
		test.Config().SessionProvider = &mockSessionProvider{
			GetSessionFunc: func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session { return auditSession() },
		}
		test.Config().AssertionMaker = assertionMakerFunc(func(*IdpAuthnRequest, *Session) error { return errors.New("boom") })

		serveSSO(test, replayPostRequest(signedPostBody(t, &test.SP, nil), nil))

		event := auditEvent(t, recorder, EventSSO)
		assert.Equal(t, event.Outcome, OutcomeFailure)
		assert.Equal(t, []string{event.Subject, event.NameIDFormat, event.SessionIndex}, []string{auditTestUserName, "", ""})
	})

	t.Run("FailedAfterTheAssertionWasMade", func(t *testing.T) {
		test := issuanceTestIDP(t)
		recorder := &RecordingObserver{}
		test.Config().Observer = recorder
		test.Config().SessionProvider = &mockSessionProvider{
			GetSessionFunc: func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session { return auditSession() },
		}
		test.Config().AssertionMaker = assertionMakerFunc(func(req *IdpAuthnRequest, session *Session) error {
			if err := (DefaultAssertionMaker{}).MakeAssertion(context.Background(), req, session); err != nil {
				return err
			}

			return ErrAuthnFailed
		})

		serveSSO(test, replayPostRequest(signedPostBody(t, &test.SP, nil), nil))

		event := auditEvent(t, recorder, EventSSO)
		assert.Equal(t, event.Outcome, OutcomeFailure)
		assert.Equal(t, []string{event.Subject, event.NameIDFormat, event.SessionIndex}, []string{auditTestUserName, "", ""})
	})
}

func TestIDPInitiatedEventOfAFailureNamesOnlyAPrincipalThatIsKnown(t *testing.T) {
	t.Run("UnknownServiceProvider", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		recorder := &RecordingObserver{}
		test.Config().Observer = recorder
		test.Config().SessionProvider = &mockSessionProvider{
			GetSessionFunc: func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session { return auditSession() },
		}

		w := httptest.NewRecorder()
		test.IDP.ServeIDPInitiated(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso", nil), IDPInitiatedRequest{ServiceProviderID: "https://unknown.example.com/"})
		require.Equal(t, w.Code, http.StatusNotFound)

		event := auditEvent(t, recorder, EventIDPInitiatedSSO)
		assert.Equal(t, []string{event.Subject, event.NameIDFormat, event.SessionIndex}, []string{"", "", ""})
	})

	t.Run("FailedAfterTheSession", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		recorder := &RecordingObserver{}
		test.Config().Observer = recorder
		test.Config().SessionProvider = &mockSessionProvider{
			GetSessionFunc: func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session { return auditSession() },
		}
		test.Config().AssertionMaker = assertionMakerFunc(func(*IdpAuthnRequest, *Session) error { return errors.New("boom") })

		w := httptest.NewRecorder()
		test.IDP.ServeIDPInitiated(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso", nil), IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String()})
		require.Equal(t, w.Code, http.StatusInternalServerError)

		event := auditEvent(t, recorder, EventIDPInitiatedSSO)
		assert.Equal(t, event.Outcome, OutcomeFailure)
		assert.Equal(t, []string{event.Subject, event.NameIDFormat, event.SessionIndex}, []string{auditTestUserName, "", ""})
	})
}

func TestEventFormatsTheSubjectAndWhatTheAssertionSays(t *testing.T) {
	event := Event{
		Kind:         EventSSO,
		Outcome:      OutcomeSuccess,
		Subject:      "alice\nforged line",
		NameIDFormat: string(PersistentNameIDFormat),
		SessionIndex: auditTestSessionIndex,
	}

	assert.Equal(t, event.String(), `sso success subject="alice\nforged line" name_id_format=`+string(PersistentNameIDFormat)+` session_index=`+auditTestSessionIndex)

	group := slogGroup(t, event.LogValue())
	assert.Equal(t, group["subject"].String(), event.Subject)
	assert.Equal(t, group["name_id_format"].String(), event.NameIDFormat)
	assert.Equal(t, group["session_index"].String(), event.SessionIndex)

	assert.Equal(t, event.Fields(), map[string]any{
		"kind":           "sso",
		"outcome":        "success",
		"subject":        event.Subject,
		"name_id_format": event.NameIDFormat,
		"session_index":  event.SessionIndex,
	})
}

func TestEventsOfOtherKindsNameNoSubject(t *testing.T) {
	f := newPropagationFixture(t)
	recorder := &RecordingObserver{}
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

func TestEventsOfOtherKindsAboutARequestForAnAssertionNameNoSubject(t *testing.T) {
	state := requestState{subject: auditTestUserName, nameIDFormat: string(EmailAddressNameIDFormat), sessionIndex: auditTestSessionIndex}

	for _, kind := range []EventKind{EventSSO, EventIDPInitiatedSSO, EventECP} {
		event := state.event(kind, nil)
		assert.Equal(t, []string{event.Subject, event.NameIDFormat, event.SessionIndex}, []string{auditTestUserName, string(EmailAddressNameIDFormat), auditTestSessionIndex}, "%s", kind)

		event = state.event(kind, errors.New("refused"))
		assert.Equal(t, []string{event.Subject, event.NameIDFormat, event.SessionIndex}, []string{auditTestUserName, "", ""}, "%s", kind)
	}

	for _, kind := range []EventKind{EventStore, EventStatusDetail} {
		for _, event := range []Event{state.event(kind, nil), state.warning(kind, errors.New("failed"))} {
			assert.Equal(t, []string{event.Subject, event.NameIDFormat, event.SessionIndex}, []string{"", "", ""}, "%s", event)
		}
	}
}

func auditSession() *Session {
	return &Session{
		ID:           "session-audit",
		UserName:     auditTestUserName,
		NameID:       "alice@example.com",
		NameIDFormat: string(EmailAddressNameIDFormat),
		Index:        auditTestSessionIndex,
	}
}

func recordMadeAssertion(test *IdentityProviderTest) **Assertion {
	made := new(*Assertion)

	test.Config().AssertionMaker = assertionMakerFunc(func(req *IdpAuthnRequest, session *Session) error {
		if err := (DefaultAssertionMaker{}).MakeAssertion(context.Background(), req, session); err != nil {
			return err
		}

		*made = req.Assertion

		return nil
	})

	return made
}

func auditEvent(t *testing.T, recorder *RecordingObserver, kind EventKind) Event {
	t.Helper()

	var found []Event

	for _, event := range recorder.Events() {
		if event.Kind == kind {
			found = append(found, event)
		}
	}

	require.Len(t, found, 1, "%v", recorder.Events())

	return found[0]
}
