// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/testcert"
	"authelia.com/provider/saml/samlsp"
	"authelia.com/provider/saml/xmlenc"
)

func TestStartLogoutVisitsEveryParticipant(t *testing.T) {
	for _, binding := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding} {
		t.Run(binding, func(t *testing.T) {
			f := newPropagationFixture(t)
			spConfig(f.b).LogoutBindings = []string{binding}

			w := f.startLogout(t)
			assert.Equal(t, f.provider.calls, []string{"participants session-one", "save", "terminate session-one", "save"})
			assert.False(t, f.provider.writtenBeforeTerminate)
			assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})

			err := f.provider.AddSessionParticipant(context.Background(), f.session, SessionParticipant{ServiceProviderEntityID: "https://sp-c.example.com"})
			assert.True(t, errors.Is(err, saml.ErrSessionParticipantsClosed))

			w = serveSLO(f.test, respondAsSP(t, f.a, sentLogoutRequest(t, w)))
			assert.Nil(t, f.provider.result)

			w = serveSLO(f.test, respondAsSP(t, f.b, sentLogoutRequest(t, w)))
			assert.Equal(t, w.Code, http.StatusNoContent)
			assert.Equal(t, "strict-origin", w.Header().Get("Referrer-Policy"))
			assert.Equal(t, "no-cache, no-store", w.Header().Get("Cache-Control"))

			require.NotNil(t, f.provider.result)
			assert.True(t, f.provider.result.SessionTerminated)
			assert.False(t, f.provider.result.Partial())
			assert.Equal(t, participantOutcomes(f.provider.result.Participants), map[string]saml.LogoutOutcome{
				spConfig(f.a).MetadataURL.String(): saml.LogoutOutcomeSuccess,
				spConfig(f.b).MetadataURL.String(): saml.LogoutOutcomeSuccess,
			})
			assert.Len(t, f.provider.states, 0)
			assert.Len(t, f.provider.deleted, 1)
		})
	}
}

func TestStartLogoutWithoutResultHandlerRedirects(t *testing.T) {
	f := newPropagationFixture(t)
	useSessionProvider(&f.test.IDP, withoutResultHandler{f.provider, f.provider, f.provider, f.provider})

	w := f.startLogout(t)
	w = serveSLO(f.test, respondAsSP(t, f.a, sentLogoutRequest(t, w)))
	w = serveSLO(f.test, respondAsSP(t, f.b, sentLogoutRequest(t, w)))

	assert.Equal(t, w.Code, http.StatusFound)
	assert.Equal(t, w.Header().Get("Location"), propagationReturnURL)
	assert.Nil(t, f.provider.result)
	assert.Len(t, f.provider.states, 0)
}

func TestStartLogoutNoParticipants(t *testing.T) {
	f := newPropagationFixture(t)
	f.provider.participants = map[string][]SessionParticipant{}
	useSessionProvider(&f.test.IDP, withoutResultHandler{f.provider, f.provider, f.provider, f.provider})

	w := f.startLogout(t)
	assert.Equal(t, w.Code, http.StatusFound)
	assert.Equal(t, w.Header().Get("Location"), propagationReturnURL)
	assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})
	assert.Len(t, f.provider.states, 0)
	assert.Len(t, f.provider.deleted, 1)
}

func TestStartLogoutRequiresInterfaces(t *testing.T) {
	f := newPropagationFixture(t)
	useSessionProvider(&f.test.IDP, withoutLogoutState{f.provider, f.provider, f.provider})

	w := httptest.NewRecorder()
	err := f.test.IDP.StartLogout(w, httptest.NewRequest(http.MethodGet, "/logout", nil), f.session, propagationReturnURL)
	assert.ErrorContains(t, err, "LogoutStateProvider")
	assert.Equal(t, w.Code, http.StatusOK)
	assert.Equal(t, w.Body.Len(), 0)
	assert.Len(t, w.Header(), 0)
	assert.Len(t, f.provider.terminated, 0)
}

func TestStartLogoutRequiresReturnURLWithoutResultHandler(t *testing.T) {
	f := newPropagationFixture(t)
	useSessionProvider(&f.test.IDP, withoutResultHandler{f.provider, f.provider, f.provider, f.provider})

	w := httptest.NewRecorder()
	err := f.test.IDP.StartLogout(w, httptest.NewRequest(http.MethodGet, "/logout", nil), f.session, "")
	assert.ErrorContains(t, err, "without a return URL")
	assert.False(t, errors.Is(err, saml.ErrLogoutNotPropagated))
	assert.Equal(t, w.Code, http.StatusOK)
	assert.Equal(t, w.Body.Len(), 0)
	assert.Len(t, w.Header(), 0)
	assert.Len(t, f.provider.calls, 0)
	assert.Len(t, f.provider.terminated, 0)
}

func TestStartLogoutWithResultHandlerAllowsEmptyReturnURL(t *testing.T) {
	f := newPropagationFixture(t)

	w := httptest.NewRecorder()
	require.NoError(t, f.test.IDP.StartLogout(w, httptest.NewRequest(http.MethodGet, "/logout", nil), f.session, ""))
	assert.Equal(t, w.Code, http.StatusFound)
}

func TestStartLogoutWritesNothingWhenItCannotBegin(t *testing.T) {
	testCases := []struct {
		name string
		have func(*propagationSessionProvider)
	}{
		{name: "Participants", have: func(p *propagationSessionProvider) { p.participantsErr = errors.New("storage unavailable") }},
		{name: "Save", have: func(p *propagationSessionProvider) { p.saveErr = errors.New("storage unavailable") }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPropagationFixture(t)
			tc.have(f.provider)

			w := httptest.NewRecorder()
			err := f.test.IDP.StartLogout(w, httptest.NewRequest(http.MethodGet, "/logout", nil), f.session, propagationReturnURL)
			assert.True(t, errors.Is(err, saml.ErrLogoutNotPropagated), "error: %v", err)
			assert.ErrorContains(t, err, "storage unavailable")
			assert.Equal(t, w.Code, http.StatusOK)
			assert.Equal(t, w.Body.Len(), 0)
			assert.Equal(t, w.Header().Get("Location"), "")
			assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})
			assert.Nil(t, f.provider.result)
		})
	}
}

func TestStartLogoutCannotBeginAndTerminationFails(t *testing.T) {
	testCases := []struct {
		name string
		have func(*propagationSessionProvider)
	}{
		{name: "Participants", have: func(p *propagationSessionProvider) { p.participantsErr = errors.New("storage unavailable") }},
		{name: "Save", have: func(p *propagationSessionProvider) { p.saveErr = errors.New("storage unavailable") }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPropagationFixture(t)
			tc.have(f.provider)
			f.provider.terminateErr = errors.New("session store down")

			w := httptest.NewRecorder()
			err := f.test.IDP.StartLogout(w, httptest.NewRequest(http.MethodGet, "/logout", nil), f.session, propagationReturnURL)
			require.NotNil(t, err)
			assert.False(t, errors.Is(err, saml.ErrLogoutNotPropagated), "error: %v", err)
			assert.ErrorContains(t, err, "storage unavailable")
			assert.ErrorContains(t, err, "session store down")
			assert.Equal(t, w.Code, http.StatusOK)
			assert.Equal(t, w.Body.Len(), 0)
			assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})
		})
	}
}

func TestStartLogoutCannotBeginWithPartialTermination(t *testing.T) {
	f := newPropagationFixture(t)
	f.provider.saveErr = errors.New("storage unavailable")
	f.provider.terminateErr = saml.ErrPartialLogout

	err := f.test.IDP.StartLogout(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/logout", nil), f.session, propagationReturnURL)
	assert.True(t, errors.Is(err, saml.ErrLogoutNotPropagated), "error: %v", err)
}

func TestStartLogoutSaveFailureDuringSequenceFinishes(t *testing.T) {
	f := newPropagationFixture(t)
	f.provider.saveErrAfter, f.provider.saveErrLater = 1, errors.New("storage unavailable")

	w := f.startLogout(t)
	assert.Equal(t, w.Code, http.StatusNoContent)
	assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})

	require.NotNil(t, f.provider.result)
	assert.True(t, f.provider.result.SessionTerminated)
	assert.True(t, f.provider.result.Partial())
	assert.Equal(t, f.provider.result.ReturnURL, propagationReturnURL)
	assert.True(t, f.provider.result.StateID != "")

	for _, participant := range f.provider.result.Participants {
		assert.Equal(t, participant.Outcome, saml.LogoutOutcomeFailed)
		assert.Contains(t, participant.Reason, "storage unavailable")
	}

	assert.Len(t, f.provider.result.Participants, 2)
}

func TestServeSLOPropagates(t *testing.T) {
	f := newPropagationFixture(t)

	w, id := f.serveSLOFromA(t)
	assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})
	assert.False(t, f.provider.writtenBeforeTerminate)

	w = serveSLO(f.test, respondAsSP(t, f.b, sentLogoutRequest(t, w)))

	location, response := redirectedLogoutResponse(t, w)
	assert.Equal(t, location.Scheme+"://"+location.Host+location.Path, spConfig(f.a).SloURL.String())
	assert.Equal(t, location.Query().Get("RelayState"), "relay")
	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	assert.Nil(t, response.Status.StatusCode.StatusCode)
	assert.NoError(t, f.a.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}))
	assert.True(t, f.provider.result == nil, "the service provider is answered, not the result handler")
	assert.Len(t, f.provider.states, 0)
}

func TestServeSLOPartialWhenParticipantFails(t *testing.T) {
	f := newPropagationFixture(t)

	w, id := f.serveSLOFromA(t)
	w = serveSLO(f.test, respondAsSPWithStatus(t, f.b, sentLogoutRequest(t, w), saml.StatusRequester))

	location, response := redirectedLogoutResponse(t, w)
	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	require.NotNil(t, response.Status.StatusCode.StatusCode)
	assert.Equal(t, response.Status.StatusCode.StatusCode.Value, saml.StatusPartialLogout)
	assert.ErrorIs(t, f.a.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}), saml.ErrPartialLogout)
}

func TestServeSLOPartialWhenParticipantPartiallyLogsOut(t *testing.T) {
	f := newPropagationFixture(t)

	w, id := f.serveSLOFromA(t)
	w = serveSLO(f.test, respondAsSPWithStatusCode(t, f.b, sentLogoutRequest(t, w), saml.StatusCode{
		Value:      saml.StatusSuccess,
		StatusCode: &saml.StatusCode{Value: saml.StatusPartialLogout},
	}))

	location, response := redirectedLogoutResponse(t, w)
	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	require.NotNil(t, response.Status.StatusCode.StatusCode)
	assert.Equal(t, response.Status.StatusCode.StatusCode.Value, saml.StatusPartialLogout)
	assert.ErrorIs(t, f.a.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}), saml.ErrPartialLogout)
}

func TestStartLogoutParticipantPartialLogoutIsFailed(t *testing.T) {
	f := newPropagationFixture(t)

	w := f.startLogout(t)
	w = serveSLO(f.test, respondAsSPWithStatusCode(t, f.a, sentLogoutRequest(t, w), saml.StatusCode{
		Value:      saml.StatusSuccess,
		StatusCode: &saml.StatusCode{Value: saml.StatusPartialLogout},
	}))
	w = serveSLO(f.test, respondAsSP(t, f.b, sentLogoutRequest(t, w)))
	assert.Equal(t, w.Code, http.StatusNoContent)

	require.NotNil(t, f.provider.result)
	assert.True(t, f.provider.result.Partial())
	assert.Equal(t, f.provider.result.Participants[0].Outcome, saml.LogoutOutcomeFailed)
	assert.Equal(t, f.provider.result.Participants[0].Reason, saml.StatusPartialLogout)
	assert.Equal(t, f.provider.result.Participants[1].Outcome, saml.LogoutOutcomeSuccess)
}

func TestServeSLOPartialWhenSaveFailsDuringSequence(t *testing.T) {
	f := newPropagationFixture(t)
	f.provider.saveErrAfter, f.provider.saveErrLater = 1, errors.New("storage unavailable")

	w, id := f.serveSLOFromA(t)

	location, response := redirectedLogoutResponse(t, w)
	assert.Equal(t, location.Scheme+"://"+location.Host+location.Path, spConfig(f.a).SloURL.String())
	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	require.NotNil(t, response.Status.StatusCode.StatusCode)
	assert.Equal(t, response.Status.StatusCode.StatusCode.Value, saml.StatusPartialLogout)
	assert.ErrorIs(t, f.a.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}), saml.ErrPartialLogout)
	assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})

	assert.Len(t, f.provider.deleted, 0)
}

func TestServeSLOResponderWhenTerminationFails(t *testing.T) {
	f := newPropagationFixture(t)
	f.provider.terminateErr = errors.New("storage unavailable")

	w, id := f.serveSLOFromA(t)
	w = serveSLO(f.test, respondAsSP(t, f.b, sentLogoutRequest(t, w)))

	_, response := redirectedLogoutResponse(t, w)
	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusResponder)
	assert.True(t, statusSaysNothingOfTheRequest(response.Status))
}

func TestServeSLOResponseUnknownState(t *testing.T) {
	f := newPropagationFixture(t)

	u, err := spRedirectLogoutResponse(context.Background(), f.a, "id-unknown", "unknown-state")
	require.NoError(t, err)

	w := serveSLO(f.test, httptest.NewRequest(http.MethodGet, u.String(), nil))
	assert.Equal(t, w.Code, http.StatusBadRequest)
	assert.Nil(t, f.provider.result)
	assert.Len(t, f.provider.deleted, 0)
}

func TestServeSLOResponseExpiredState(t *testing.T) {
	f := newPropagationFixture(t)

	w := f.startLogout(t)
	location := sentLogoutRequest(t, w)
	stateID := location.Query().Get("RelayState")
	f.provider.states[stateID].ExpireTime = testNow().Add(-time.Second)

	w = serveSLO(f.test, respondAsSP(t, f.a, location))
	assert.Equal(t, w.Code, http.StatusBadRequest)
	assert.Nil(t, f.provider.result)
	assert.Len(t, f.provider.deleted, 0)
	assert.Equal(t, f.provider.states[stateID].Participants[0].Outcome, saml.LogoutOutcomePending)
}

func TestServeSLOResponseForgedMarksFailed(t *testing.T) {
	f := newPropagationFixture(t)

	w := f.startLogout(t)

	unsigned := *cloneSP(f.a)
	spConfig(&unsigned).SignatureMethod, spConfig(&unsigned).Key = "", nil
	w = serveSLO(f.test, respondAsSP(t, &unsigned, sentLogoutRequest(t, w)))
	w = serveSLO(f.test, respondAsSP(t, f.b, sentLogoutRequest(t, w)))
	assert.Equal(t, w.Code, http.StatusNoContent)

	require.NotNil(t, f.provider.result)
	assert.True(t, f.provider.result.Partial())
	assert.Equal(t, participantOutcomes(f.provider.result.Participants), map[string]saml.LogoutOutcome{
		spConfig(f.a).MetadataURL.String(): saml.LogoutOutcomeFailed,
		spConfig(f.b).MetadataURL.String(): saml.LogoutOutcomeSuccess,
	})
	assert.Contains(t, f.provider.result.Participants[0].Reason, "not signed")
}

func TestServeSLOResponseReplayedLeavesOutstandingParticipant(t *testing.T) {
	f := newPropagationFixture(t)

	w := f.startLogout(t)
	stale := respondAsSP(t, f.a, sentLogoutRequest(t, w))
	w = serveSLO(f.test, stale)
	toB := sentLogoutRequest(t, w)
	stateID := toB.Query().Get("RelayState")
	before := *f.provider.states[stateID]

	w = serveSLO(f.test, httptest.NewRequest(http.MethodGet, stale.URL.String(), nil))
	assert.Equal(t, w.Code, http.StatusBadRequest)
	assert.Nil(t, f.provider.result)

	after := f.provider.states[stateID]
	assert.Equal(t, outstandingIndex(after), outstandingIndex(&before))
	assert.Equal(t, outstandingRequestID(after), outstandingRequestID(&before))
	assert.Equal(t, after.Participants[1].Outcome, saml.LogoutOutcomePending)

	w = serveSLO(f.test, respondAsSP(t, f.b, toB))
	assert.Equal(t, w.Code, http.StatusNoContent)
	require.NotNil(t, f.provider.result)
	assert.False(t, f.provider.result.Partial())
}

func TestServeSLOResponseConcurrentCopiesConflict(t *testing.T) {
	f := newPropagationFixture(t)

	w := f.startLogout(t)
	fromA := respondAsSP(t, f.a, sentLogoutRequest(t, w))
	stateID := fromA.URL.Query().Get("RelayState")

	stale, err := f.provider.memoryLogoutStateProvider.LoadLogoutState(context.Background(), stateID)
	require.NoError(t, err)

	w = serveSLO(f.test, fromA)
	toB := sentLogoutRequest(t, w)
	advanced := *f.provider.states[stateID]

	f.provider.stale = stale
	w = serveSLO(f.test, httptest.NewRequest(http.MethodGet, fromA.URL.String(), nil))
	assert.Equal(t, w.Code, http.StatusConflict)
	assert.Equal(t, f.provider.states[stateID].Revision, advanced.Revision)
	assert.Equal(t, outstandingRequestID(f.provider.states[stateID]), outstandingRequestID(&advanced))

	fromB := respondAsSP(t, f.b, toB)
	stale, err = f.provider.memoryLogoutStateProvider.LoadLogoutState(context.Background(), stateID)
	require.NoError(t, err)

	w = serveSLO(f.test, fromB)
	assert.Equal(t, w.Code, http.StatusNoContent)
	require.NotNil(t, f.provider.result)
	assert.False(t, f.provider.result.Partial())

	f.provider.stale = stale
	w = serveSLO(f.test, httptest.NewRequest(http.MethodGet, fromB.URL.String(), nil))
	assert.Equal(t, w.Code, http.StatusConflict)
	assert.Equal(t, f.provider.finished, 1)
	assert.Len(t, f.provider.states, 0)
}

func TestServeSLOResponsePost(t *testing.T) {
	f := newPropagationFixture(t)

	w := f.startLogout(t)
	w = serveSLO(f.test, postedInstead(t, f.a, respondAsSP(t, f.a, sentLogoutRequest(t, w))))
	w = serveSLO(f.test, postedInstead(t, f.b, respondAsSP(t, f.b, sentLogoutRequest(t, w))))
	assert.Equal(t, w.Code, http.StatusNoContent)

	require.NotNil(t, f.provider.result)
	assert.False(t, f.provider.result.Partial())
}

func TestServeSLOEndsSessionWhenPropagationCannotBegin(t *testing.T) {
	testCases := []struct {
		name string
		have func(*propagationSessionProvider)
	}{
		{name: "Participants", have: func(p *propagationSessionProvider) { p.participantsErr = errors.New("storage unavailable") }},
		{name: "Save", have: func(p *propagationSessionProvider) { p.saveErr = errors.New("storage unavailable") }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPropagationFixture(t)
			tc.have(f.provider)

			w, id := f.serveSLOFromA(t)

			location, response := redirectedLogoutResponse(t, w)
			assert.Equal(t, response.InResponseTo, id)
			assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
			require.NotNil(t, response.Status.StatusCode.StatusCode)
			assert.Equal(t, response.Status.StatusCode.StatusCode.Value, saml.StatusPartialLogout)
			assert.ErrorIs(t, f.a.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}), saml.ErrPartialLogout)
			assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})
		})
	}
}

func TestServeSLOResponderWhenPropagationCannotBeginAndTerminationFails(t *testing.T) {
	f := newPropagationFixture(t)
	f.provider.saveErr = errors.New("storage unavailable")
	f.provider.terminateErr = errors.New("storage unavailable")

	w, id := f.serveSLOFromA(t)

	_, response := redirectedLogoutResponse(t, w)
	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusResponder)
	assert.Nil(t, response.Status.StatusCode.StatusCode)
	assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})
}

func TestServeSLOMatchesTransientNameIDThroughParticipant(t *testing.T) {
	f := newPropagationFixture(t)
	useSessionProvider(&f.test.IDP, matchingLogoutSessionProvider{f.provider})
	f.provider.participants = map[string][]SessionParticipant{}

	issued := f.sso(t, f.a, nil)
	require.True(t, issued.Value != f.session.NameID, "the fallback is only exercised when the NameID is not that of the session")
	require.Len(t, f.provider.participants[f.session.ID], 1)

	f.sloWithNameID(t, f.a, issued)
}

func TestServeSLOMatchesAffiliationNameIDThroughParticipant(t *testing.T) {
	f := newPropagationFixture(t)
	withAffiliation(f.test, nil)
	useSessionProvider(&f.test.IDP, matchingLogoutSessionProvider{f.provider})
	f.provider.participants = map[string][]SessionParticipant{}

	affiliation := testAffiliationID
	issued := f.sso(t, f.a, &saml.NameIDPolicy{SPNameQualifier: &affiliation})
	require.Equal(t, issued.SPNameQualifier, testAffiliationID)

	f.sloWithNameID(t, f.a, issued)
}

func TestStartLogoutSendsOneRequestForRepeatedTransientSSO(t *testing.T) {
	f := newPropagationFixture(t)
	f.provider.participants = map[string][]SessionParticipant{}

	first := f.sso(t, f.a, nil)
	second := f.sso(t, f.a, nil)
	assert.Equal(t, first.Format, string(saml.TransientNameIDFormat))
	assert.True(t, first.Value != f.session.NameID)
	assert.Equal(t, first, second)
	require.Len(t, f.provider.participants[f.session.ID], 2)

	w := f.startLogout(t)
	w = serveSLO(f.test, respondAsSPForNameID(t, f.a, sentLogoutRequest(t, w), saml.StatusCode{Value: saml.StatusSuccess}, first.Value))
	assert.Equal(t, w.Code, http.StatusNoContent, "body: %s", w.Body.String())

	require.NotNil(t, f.provider.result)
	assert.Len(t, f.provider.result.Participants, 1)
	assert.Equal(t, participantOutcomes(f.provider.result.Participants), map[string]saml.LogoutOutcome{
		spConfig(f.a).MetadataURL.String(): saml.LogoutOutcomeSuccess,
	})
}

type propagationSessionProvider struct {
	mockSessionProvider
	memoryLogoutStateProvider

	sessions        []*saml.Session
	participants    map[string][]SessionParticipant
	closed          map[string]bool
	participantsErr error

	participantsErrSession string

	sessionParticipantsErr error
	terminateErr           error

	saveErrAfter int
	saveErrLater error
	saves        int
	conflicts    int

	calls      []string
	terminated []*saml.Session

	stale *LogoutState

	finished int

	writtenBeforeTerminate bool

	result *LogoutResult
}

func (p *propagationSessionProvider) GetLogoutSessions(_ context.Context, _ *http.Request, _ *LogoutRequest) ([]*saml.Session, error) {
	return p.sessions, nil
}

func (p *propagationSessionProvider) TerminateSession(_ context.Context, w http.ResponseWriter, _ *http.Request, session *saml.Session) error {
	p.calls = append(p.calls, "terminate "+session.ID)
	p.terminated = append(p.terminated, session)

	if recorder, ok := w.(*httptest.ResponseRecorder); ok && (recorder.Header().Get("Location") != "" || recorder.Body.Len() != 0) {
		p.writtenBeforeTerminate = true
	}

	return p.terminateErr
}

func (p *propagationSessionProvider) AddSessionParticipant(_ context.Context, session *saml.Session, participant SessionParticipant) error {
	if p.closed[session.ID] {
		return saml.ErrSessionParticipantsClosed
	}

	p.participants[session.ID] = append(p.participants[session.ID], participant)

	return nil
}

func (p *propagationSessionProvider) CloseSessionParticipants(_ context.Context, session *saml.Session) ([]SessionParticipant, error) {
	p.calls = append(p.calls, "participants "+session.ID)

	if p.participantsErr != nil && (p.participantsErrSession == "" || p.participantsErrSession == session.ID) {
		return nil, p.participantsErr
	}

	if p.closed == nil {
		p.closed = map[string]bool{}
	}

	p.closed[session.ID] = true

	return p.participants[session.ID], nil
}

func (p *propagationSessionProvider) SessionParticipants(_ context.Context, session *saml.Session) ([]SessionParticipant, error) {
	if p.sessionParticipantsErr != nil {
		return nil, p.sessionParticipantsErr
	}

	return p.participants[session.ID], nil
}

func (p *propagationSessionProvider) SaveLogoutState(ctx context.Context, state *LogoutState) error {
	p.calls = append(p.calls, "save")
	p.saves++

	if p.saveErrAfter != 0 && p.saves > p.saveErrAfter {
		return p.saveErrLater
	}

	if p.conflicts > 0 {
		p.conflicts--

		return saml.ErrLogoutStateConflict
	}

	return p.memoryLogoutStateProvider.SaveLogoutState(ctx, state)
}

func (p *propagationSessionProvider) LoadLogoutState(ctx context.Context, id string) (*LogoutState, error) {
	if stale := p.stale; stale != nil {
		p.stale = nil

		return stale, nil
	}

	return p.memoryLogoutStateProvider.LoadLogoutState(ctx, id)
}

func (p *propagationSessionProvider) FinishLogout(_ context.Context, w http.ResponseWriter, _ *http.Request, result *LogoutResult) {
	p.result = result
	p.finished++

	w.WriteHeader(http.StatusNoContent)
}

type withoutResultHandler struct {
	SessionProvider
	LogoutSessionProvider
	SessionParticipantProvider
	LogoutStateProvider
}

type withoutLogoutState struct {
	SessionProvider
	LogoutSessionProvider
	SessionParticipantProvider
}

type propagationFixture struct {
	test     *IdentityProviderTest
	a, b     *samlsp.Provider
	provider *propagationSessionProvider
	session  *saml.Session
}

func newPropagationFixture(t *testing.T) *propagationFixture {
	t.Helper()

	test, _ := logoutTestIDP(t)
	spConfig(&test.SP).LogoutBindings = []string{saml.HTTPRedirectBinding}

	b := *cloneSP(&test.SP)
	spConfig(&b).MetadataURL = mustParseURL("https://sp-b.example.com/saml2/metadata")
	spConfig(&b).AcsURL = mustParseURL("https://sp-b.example.com/saml2/acs")
	spConfig(&b).SloURL = mustParseURL("https://sp-b.example.com/saml2/slo")
	spConfig(&b).Key, spConfig(&b).Certificate = propagationServiceProviderKey(t)

	f := &propagationFixture{test: test, a: &test.SP, b: &b, session: &saml.Session{ID: "session-one", NameID: "alice", Index: "index-one"}}

	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			for _, sp := range []*samlsp.Provider{f.a, f.b} {
				if serviceProviderID == spConfig(sp).MetadataURL.String() {
					return sp.Metadata(context.Background()), nil
				}
			}

			return nil, os.ErrNotExist
		},
	}

	f.provider = &propagationSessionProvider{sessions: []*saml.Session{f.session}, participants: map[string][]SessionParticipant{}}
	useSessionProvider(&test.IDP, f.provider)

	for i, sp := range []*samlsp.Provider{f.a, f.b} {
		require.NoError(t, f.provider.AddSessionParticipant(context.Background(), f.session, SessionParticipant{
			ServiceProviderEntityID: spConfig(sp).MetadataURL.String(),
			NameID: saml.NameID{
				Format:          string(saml.PersistentNameIDFormat),
				Value:           "alice",
				NameQualifier:   test.IDP.Metadata(context.Background()).EntityID,
				SPNameQualifier: spConfig(sp).MetadataURL.String(),
			},
			SessionIndex: f.session.Index,
			IssueInstant: testNow().Add(time.Duration(i) * time.Second),
		}))
	}

	return f
}

func propagationServiceProviderKey(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()

	key := testcert.RSA(t)

	return key, testcert.New(t, key, testcert.CommonName("sp-b"), testcert.Validity(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)))
}

func (f *propagationFixture) startLogout(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()

	w := httptest.NewRecorder()
	require.NoError(t, f.test.IDP.StartLogout(w, httptest.NewRequest(http.MethodGet, "/logout", nil), f.session, propagationReturnURL))

	return w
}

func sentLogoutRequest(t *testing.T, w *httptest.ResponseRecorder) *url.URL {
	t.Helper()

	if w.Code == http.StatusFound {
		location, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)

		return location
	}

	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())
	body := w.Body.String()
	attribute := func(marker string) string {
		start := strings.Index(body, marker)
		require.True(t, start >= 0, "no %s in %q", marker, body)
		value, _, _ := strings.Cut(body[start+len(marker):], `"`)

		return html.UnescapeString(value)
	}

	location, err := url.Parse(attribute(`action="`))
	require.NoError(t, err)

	fields := formValues(body)
	require.True(t, fields.Has("SAMLRequest"))
	require.True(t, fields.Has("RelayState"))

	location.RawQuery = fields.Encode()

	return location
}

func respondAsSP(t *testing.T, sp *samlsp.Provider, location *url.URL) *http.Request {
	t.Helper()

	return respondAsSPWithStatus(t, sp, location, saml.StatusSuccess)
}

func respondAsSPWithStatus(t *testing.T, sp *samlsp.Provider, location *url.URL, status string) *http.Request {
	t.Helper()

	return respondAsSPWithStatusCode(t, sp, location, saml.StatusCode{Value: status})
}

func respondAsSPWithStatusCode(t *testing.T, sp *samlsp.Provider, location *url.URL, code saml.StatusCode) *http.Request {
	t.Helper()

	return respondAsSPForNameID(t, sp, location, code, "alice")
}

func respondAsSPForNameID(t *testing.T, sp *samlsp.Provider, location *url.URL, code saml.StatusCode, value string) *http.Request {
	t.Helper()

	assert.Equal(t, location.Scheme+"://"+location.Host+location.Path, spConfig(sp).SloURL.String())

	certificates, err := spIDPSigningCerts(context.Background(), sp)
	require.NoError(t, err)

	encoded, err := base64.StdEncoding.DecodeString(location.Query().Get("SAMLRequest"))
	require.NoError(t, err)

	var request saml.LogoutRequest

	if location.Query().Has("SigAlg") {
		require.NoError(t, sigverify.VerifyRedirect(location.RawQuery, "SAMLRequest", sigverify.CertificateKeys(certificates), anySignaturePolicy))

		buf, err := io.ReadAll(flate.NewReader(bytes.NewReader(encoded)))
		require.NoError(t, err)
		require.NoError(t, xml.Unmarshal(buf, &request))
	} else {
		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromBytes(encoded))
		verified, err := sigverify.VerifyEnveloped(doc.Root(), sigverify.CertificateKeys(certificates), anySignaturePolicy)
		require.NoError(t, err)
		require.NoError(t, samlcore.UnmarshalElement(verified, &request))
	}

	require.NotNil(t, request.NameID)
	assert.Equal(t, request.NameID.Value, value)
	assert.Equal(t, request.NameID.SPNameQualifier, spConfig(sp).MetadataURL.String())
	assert.Equal(t, request.SessionIndexes, []saml.SessionIndex{{Value: "index-one"}})
	assert.Equal(t, request.Destination, spConfig(sp).SloURL.String())

	relayState := location.Query().Get("RelayState")

	var u *url.URL

	if code.Value == saml.StatusSuccess && code.StatusCode == nil {
		u, err = spRedirectLogoutResponse(context.Background(), sp, request.ID, relayState)
		require.NoError(t, err)
	} else {
		response, err := sp.MakeLogoutResponse(context.Background(), sp.GetSLOBindingLocation(context.Background(), saml.HTTPRedirectBinding), request.ID)
		require.NoError(t, err)

		response.Status.StatusCode = code
		u, err = sp.RedirectURL(context.Background(), response, relayState)
		require.NoError(t, err)
	}

	return httptest.NewRequest(http.MethodGet, u.String(), nil)
}

func participantOutcomes(participants []LogoutParticipant) map[string]saml.LogoutOutcome {
	outcomes := map[string]saml.LogoutOutcome{}
	for _, participant := range participants {
		outcomes[participant.ServiceProviderEntityID] = participant.Outcome
	}

	return outcomes
}

func (f *propagationFixture) serveSLOFromA(t *testing.T) (*httptest.ResponseRecorder, string) {
	t.Helper()

	r, id := redirectLogoutRequest(t, f.a, nil)

	return serveSLO(f.test, r), id
}

func postedInstead(t *testing.T, sp *samlsp.Provider, r *http.Request) *http.Request {
	t.Helper()

	compressed, err := base64.StdEncoding.DecodeString(r.URL.Query().Get("SAMLResponse"))
	require.NoError(t, err)
	buf, err := io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
	require.NoError(t, err)

	var response saml.LogoutResponse
	require.NoError(t, xml.Unmarshal(buf, &response))
	require.NoError(t, sp.SignLogoutResponse(context.Background(), &response))

	doc := etree.NewDocument()
	doc.SetRoot(response.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(body)}, "RelayState": {r.URL.Query().Get("RelayState")}}
	posted := httptest.NewRequest(http.MethodPost, logoutTestSLOURL, strings.NewReader(form.Encode()))
	posted.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return posted
}

type matchingLogoutSessionProvider struct {
	*propagationSessionProvider
}

func (p matchingLogoutSessionProvider) GetLogoutSessions(_ context.Context, r *http.Request, req *LogoutRequest) ([]*saml.Session, error) {
	var matched []*saml.Session

	for _, session := range p.sessions {
		if err := req.MatchesSession(r, session); err != nil {
			if errors.Unwrap(err) != nil && !errors.Is(err, saml.ErrNotSessionParticipant) {
				return nil, err
			}

			continue
		}

		matched = append(matched, session)
	}

	return matched, nil
}

func (f *propagationFixture) sso(t *testing.T, sp *samlsp.Provider, policy *saml.NameIDPolicy) saml.NameID {
	t.Helper()

	f.provider.GetSessionFunc = func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session { return f.session }

	request, err := sp.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/saml/sso", saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	if policy != nil {
		request.NameIDPolicy = policy
		request.Signature = nil

		if spConfig(sp).SignatureMethod != "" {
			require.NoError(t, sp.SignAuthnRequest(context.Background(), request))
		}
	}

	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
	r := httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	f.test.IDP.ServeSSO(w, r)
	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	posted, response := postedResponse(t, w.Body.String())
	require.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)

	plaintext, err := xmlenc.Decrypt(spConfig(sp).Key, posted.FindElement("//EncryptedAssertion/EncryptedData"))
	require.NoError(t, err)

	var assertion saml.Assertion
	require.NoError(t, xml.Unmarshal(plaintext, &assertion))
	require.True(t, assertion.Subject != nil && assertion.Subject.NameID != nil)

	return *assertion.Subject.NameID
}

func (f *propagationFixture) sloWithNameID(t *testing.T, sp *samlsp.Provider, nameID saml.NameID) {
	t.Helper()

	r, id := redirectLogoutRequest(t, sp, func(req *saml.LogoutRequest) {
		req.NameID = &nameID
	})

	w := serveSLO(f.test, r)

	location, logoutResponse := redirectedLogoutResponse(t, w)
	assert.Equal(t, logoutResponse.InResponseTo, id)
	assert.Equal(t, logoutResponse.Status.StatusCode.Value, saml.StatusSuccess)
	assert.NoError(t, sp.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}))
	assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})
}
