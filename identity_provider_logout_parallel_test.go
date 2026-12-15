package saml

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParallelLogoutSendsEveryRequestAtOnce(t *testing.T) {
	for _, binding := range []string{HTTPRedirectBinding, HTTPPostBinding} {
		t.Run(binding, func(t *testing.T) {
			f, handler := newParallelLogoutFixture(t)
			f.b.LogoutBindings = []string{binding}

			w := f.startLogout(t)
			assert.Equal(t, w.Code, http.StatusOK)
			assert.Equal(t, w.Header().Get("Cache-Control"), "no-cache, no-store")
			assert.Equal(t, f.provider.terminated, []*Session{f.session})
			assert.Nil(t, f.provider.result)

			require.Len(t, handler.logouts, 1)
			logout := handler.logouts[0]
			require.Len(t, logout.Requests, 2)

			a, b := logout.Requests[0], logout.Requests[1]
			assert.Equal(t, a.ServiceProviderEntityID, f.a.MetadataURL.String())
			assert.Equal(t, a.Binding, HTTPRedirectBinding)
			assert.NotEmpty(t, a.URL)
			assert.Nil(t, a.Form)
			assert.Equal(t, b.ServiceProviderEntityID, f.b.MetadataURL.String())
			assert.Equal(t, b.Binding, binding)

			if binding == HTTPPostBinding {
				require.NotNil(t, b.Form)
				assert.Empty(t, b.URL)
				assert.Equal(t, b.Form.URL, f.b.SloURL.String())
				assert.Equal(t, b.Form.RelayState, logout.StateID)
			}

			state := f.provider.states[logout.StateID]
			require.NotNil(t, state)
			assert.True(t, state.Parallel)
			assert.Equal(t, state.ExpireTime, logout.ExpireTime)
			assert.NotEmpty(t, state.Participants[0].RequestID)
			assert.NotEmpty(t, state.Participants[1].RequestID)
			assert.NotEqual(t, state.Participants[0].RequestID, state.Participants[1].RequestID)

			w = serveSLO(f.test, respondAsSP(t, f.b, parallelLogoutLocation(t, b)))
			assert.Equal(t, w.Code, http.StatusAccepted)
			assert.Equal(t, w.Header().Get("Cache-Control"), "no-cache, no-store")

			w = serveSLO(f.test, respondAsSP(t, f.a, parallelLogoutLocation(t, a)))
			assert.Equal(t, w.Code, http.StatusAccepted)

			require.Len(t, handler.frames, 2)
			assert.Equal(t, handler.frames[0].Participant.ServiceProviderEntityID, f.b.MetadataURL.String())
			assert.Equal(t, handler.frames[0].Participant.Outcome, LogoutOutcomeSuccess)
			assert.Equal(t, handler.frames[0].Pending, 1)
			assert.Equal(t, handler.frames[1].Participant.ServiceProviderEntityID, f.a.MetadataURL.String())
			assert.Equal(t, handler.frames[1].Pending, 0)
			assert.Equal(t, handler.frames[1].StateID, logout.StateID)
			assert.Nil(t, f.provider.result)

			w = httptest.NewRecorder()
			require.NoError(t, f.test.IDP.FinishParallelLogout(w, httptest.NewRequest(http.MethodGet, "/logout/done", nil), logout.StateID))
			assert.Equal(t, w.Code, http.StatusNoContent)

			require.NotNil(t, f.provider.result)
			assert.False(t, f.provider.result.Partial())
			assert.Equal(t, participantOutcomes(f.provider.result.Participants), map[string]LogoutOutcome{
				f.a.MetadataURL.String(): LogoutOutcomeSuccess,
				f.b.MetadataURL.String(): LogoutOutcomeSuccess,
			})
			assert.Len(t, f.provider.states, 0)
		})
	}
}

func TestParallelLogoutFinishFailsParticipantsThatDidNotAnswer(t *testing.T) {
	f, handler := newParallelLogoutFixture(t)

	f.startLogout(t)
	require.Len(t, handler.logouts, 1)
	logout := handler.logouts[0]

	w := serveSLO(f.test, respondAsSP(t, f.a, parallelLogoutLocation(t, logout.Requests[0])))
	assert.Equal(t, w.Code, http.StatusAccepted)

	w = httptest.NewRecorder()
	require.NoError(t, f.test.IDP.FinishParallelLogout(w, httptest.NewRequest(http.MethodGet, "/logout/done", nil), logout.StateID))

	require.NotNil(t, f.provider.result)
	assert.True(t, f.provider.result.Partial())
	assert.Equal(t, f.provider.result.Participants[1].Outcome, LogoutOutcomeFailed)
	assert.Equal(t, f.provider.result.Participants[1].Reason, ErrNoLogoutResponse.Error())
	assert.Empty(t, f.provider.result.Participants[1].RequestID)

	w = serveSLO(f.test, respondAsSP(t, f.b, parallelLogoutLocation(t, logout.Requests[1])))
	assert.NotEqual(t, w.Code, http.StatusAccepted)
	assert.Len(t, handler.frames, 1)

	err := f.test.IDP.FinishParallelLogout(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/logout/done", nil), logout.StateID)
	assert.True(t, errors.Is(err, os.ErrNotExist), "error: %v", err)
	assert.Equal(t, f.provider.finished, 1)
}

func TestParallelLogoutRecordsResponsesThatSaveAtTheSameTime(t *testing.T) {
	f, handler := newParallelLogoutFixture(t)

	f.startLogout(t)

	logout := handler.logouts[0]

	stale, err := f.provider.memoryLogoutStateProvider.LoadLogoutState(context.Background(), logout.StateID)
	require.NoError(t, err)

	w := serveSLO(f.test, respondAsSP(t, f.a, parallelLogoutLocation(t, logout.Requests[0])))
	assert.Equal(t, w.Code, http.StatusAccepted)

	f.provider.stale = stale

	w = serveSLO(f.test, respondAsSP(t, f.b, parallelLogoutLocation(t, logout.Requests[1])))
	assert.Equal(t, w.Code, http.StatusAccepted)
	require.Len(t, handler.frames, 2)
	assert.Equal(t, handler.frames[1].Pending, 0)

	state := f.provider.states[logout.StateID]
	assert.Equal(t, participantOutcomes(state.Participants), map[string]LogoutOutcome{
		f.a.MetadataURL.String(): LogoutOutcomeSuccess,
		f.b.MetadataURL.String(): LogoutOutcomeSuccess,
	})
	assert.Equal(t, state.Revision, stale.Revision+2)
}

func TestParallelLogoutRetriesAConflictOncePerParticipant(t *testing.T) {
	f, handler := newParallelLogoutFixture(t)

	f.startLogout(t)

	logout := handler.logouts[0]

	f.provider.conflicts = 2
	w := serveSLO(f.test, respondAsSP(t, f.a, parallelLogoutLocation(t, logout.Requests[0])))
	assert.Equal(t, w.Code, http.StatusAccepted)
	assert.Equal(t, f.provider.conflicts, 0)

	saves := f.provider.saves
	f.provider.conflicts = 100
	w = serveSLO(f.test, respondAsSP(t, f.b, parallelLogoutLocation(t, logout.Requests[1])))
	assert.Equal(t, w.Code, http.StatusConflict)
	assert.Equal(t, f.provider.saves-saves, 3)
	assert.Len(t, handler.frames, 1)
}

func TestFinishParallelLogoutFinishesOnceWhenTheStateCannotBeSaved(t *testing.T) {
	f, handler := newParallelLogoutFixture(t)

	f.startLogout(t)

	logout := handler.logouts[0]

	f.provider.saveErrAfter, f.provider.saveErrLater = f.provider.saves, errors.New("storage unavailable")

	w := httptest.NewRecorder()
	err := f.test.IDP.FinishParallelLogout(w, httptest.NewRequest(http.MethodGet, "/logout/done", nil), logout.StateID)
	require.ErrorContains(t, err, "storage unavailable")
	assert.Empty(t, w.Body.String())
	assert.Nil(t, f.provider.result)
	assert.Equal(t, f.provider.finished, 0)

	f.provider.saveErrAfter = 0

	require.NoError(t, f.test.IDP.FinishParallelLogout(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/logout/done", nil), logout.StateID))
	require.NotNil(t, f.provider.result)
	assert.True(t, f.provider.result.Partial())
	assert.Equal(t, f.provider.finished, 1)
}

func TestParallelLogoutRefusesAReplayedResponse(t *testing.T) {
	f, handler := newParallelLogoutFixture(t)

	f.startLogout(t)

	logout := handler.logouts[0]

	r := respondAsSP(t, f.a, parallelLogoutLocation(t, logout.Requests[0]))
	replay := r.Clone(context.Background())

	w := serveSLO(f.test, r)
	assert.Equal(t, w.Code, http.StatusAccepted)

	revision := f.provider.states[logout.StateID].Revision

	w = serveSLO(f.test, replay)
	assert.Equal(t, w.Code, http.StatusBadRequest)
	assert.Len(t, handler.frames, 1)
	assert.Equal(t, f.provider.states[logout.StateID].Revision, revision)
	assert.Equal(t, f.provider.states[logout.StateID].Participants[1].Outcome, LogoutOutcomePending)
}

func TestParallelLogoutRecordsAFailedParticipant(t *testing.T) {
	f, handler := newParallelLogoutFixture(t)

	f.startLogout(t)

	logout := handler.logouts[0]

	w := serveSLO(f.test, respondAsSPWithStatus(t, f.b, parallelLogoutLocation(t, logout.Requests[1]), StatusResponder))
	assert.Equal(t, w.Code, http.StatusAccepted)
	require.Len(t, handler.frames, 1)
	assert.Equal(t, handler.frames[0].Participant.Outcome, LogoutOutcomeFailed)
	assert.Equal(t, handler.frames[0].Participant.Reason, StatusResponder)
	assert.Equal(t, handler.frames[0].Pending, 1)
}

func TestParallelLogoutStartedByAServiceProvider(t *testing.T) {
	f, handler := newParallelLogoutFixture(t)

	w, requestID := f.serveSLOFromA(t)
	assert.Equal(t, w.Code, http.StatusOK)
	require.Len(t, handler.logouts, 1)

	logout := handler.logouts[0]
	require.Len(t, logout.Requests, 1)
	assert.Equal(t, logout.Requests[0].ServiceProviderEntityID, f.b.MetadataURL.String())

	w = serveSLO(f.test, respondAsSP(t, f.b, parallelLogoutLocation(t, logout.Requests[0])))
	assert.Equal(t, w.Code, http.StatusAccepted)

	w = httptest.NewRecorder()
	require.NoError(t, f.test.IDP.FinishParallelLogout(w, httptest.NewRequest(http.MethodGet, "/logout/done", nil), logout.StateID))

	location, response := redirectedLogoutResponse(t, w)
	assert.Equal(t, location.Scheme+"://"+location.Host+location.Path, f.a.SloURL.String())
	assert.Equal(t, response.InResponseTo, requestID)
	assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
	assert.Nil(t, response.Status.StatusCode.StatusCode)
	assert.NoError(t, f.a.ValidateLogoutResponseRedirect(location, []string{requestID}))
}

func TestParallelLogoutWithoutFrontChannelParticipantsFinishesAtOnce(t *testing.T) {
	f, handler := newParallelLogoutFixture(t)
	f.provider.participants = map[string][]SessionParticipant{}

	w := f.startLogout(t)
	assert.Equal(t, w.Code, http.StatusNoContent)
	assert.Empty(t, handler.logouts)
	require.NotNil(t, f.provider.result)
	assert.Len(t, f.provider.states, 0)
}

func TestFinishParallelLogoutRefusesWhatItCannotFinish(t *testing.T) {
	f, handler := newParallelLogoutFixture(t)

	err := f.test.IDP.FinishParallelLogout(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/logout/done", nil), "unknown")
	assert.True(t, errors.Is(err, os.ErrNotExist), "error: %v", err)

	f.startLogout(t)

	logout := handler.logouts[0]

	f.provider.states[logout.StateID].ExpireTime = testNow().Add(-1)
	err = f.test.IDP.FinishParallelLogout(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/logout/done", nil), logout.StateID)
	assert.True(t, errors.Is(err, os.ErrNotExist), "error: %v", err)

	f.provider.states[logout.StateID].ExpireTime = testNow().Add(parallelLogoutTestLifetime)
	f.provider.states[logout.StateID].Parallel = false

	w := httptest.NewRecorder()
	err = f.test.IDP.FinishParallelLogout(w, httptest.NewRequest(http.MethodGet, "/logout/done", nil), logout.StateID)
	require.Error(t, err)
	assert.Equal(t, w.Code, http.StatusOK)
	assert.Empty(t, w.Body.String())
	assert.Nil(t, f.provider.result)
}

func TestSequentialLogoutIsTheDefault(t *testing.T) {
	f := newPropagationFixture(t)

	w := f.startLogout(t)
	assert.Equal(t, w.Code, http.StatusFound)

	for _, state := range f.provider.states {
		assert.False(t, state.Parallel)
		assert.Equal(t, outstandingIndex(state), 0)
		assert.Empty(t, state.Participants[1].RequestID)
	}
}

type recordingParallelLogoutHandler struct {
	logouts []*ParallelLogout
	frames  []*ParallelLogoutFrame
}

func (h *recordingParallelLogoutHandler) WriteParallelLogout(_ context.Context, w http.ResponseWriter, _ *http.Request, logout *ParallelLogout) {
	h.logouts = append(h.logouts, logout)

	w.WriteHeader(http.StatusOK)
}

func (h *recordingParallelLogoutHandler) WriteParallelLogoutFrame(_ context.Context, w http.ResponseWriter, _ *http.Request, frame *ParallelLogoutFrame) {
	h.frames = append(h.frames, frame)

	w.WriteHeader(http.StatusAccepted)
}

func newParallelLogoutFixture(t *testing.T) (*propagationFixture, *recordingParallelLogoutHandler) {
	t.Helper()

	f := newPropagationFixture(t)
	handler := &recordingParallelLogoutHandler{}
	f.test.Config().ParallelLogoutHandler = handler

	return f, handler
}

func parallelLogoutLocation(t *testing.T, request ParallelLogoutRequest) *url.URL {
	t.Helper()

	if request.Form == nil {
		location, err := url.Parse(request.URL)
		require.NoError(t, err)

		return location
	}

	location, err := url.Parse(request.Form.URL)
	require.NoError(t, err)

	location.RawQuery = url.Values{"SAMLRequest": {request.Form.SAMLRequest}, "RelayState": {request.Form.RelayState}}.Encode()

	return location
}
