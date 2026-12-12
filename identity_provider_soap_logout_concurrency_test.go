package saml

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rendezvous returns a function that blocks until n callers are in it, or until the deadline, and reports whether
// the n callers met.
func rendezvous(n int) func() bool {
	var (
		mu      sync.Mutex
		arrived int
		met     = make(chan struct{})
	)

	return func() bool {
		mu.Lock()

		if arrived++; arrived == n {
			close(met)
		}

		mu.Unlock()

		select {
		case <-met:
			return true
		case <-time.After(5 * time.Second):
			return false
		}
	}
}

// repeatParticipant returns n pending participants which are all of the service provider of p, with a session index
// each.
func repeatParticipant(p LogoutParticipant, n int) []LogoutParticipant {
	participants := make([]LogoutParticipant, n)

	for i := range participants {
		participants[i] = p
		participants[i].Outcome, participants[i].Reason = LogoutOutcomePending, ""
		participants[i].SessionIndexes = []string{string(rune('a' + i))}
	}

	return participants
}

func TestBackChannelLogoutIsConcurrent(t *testing.T) {
	const n = 12

	meet := rendezvous(n)

	f, _, recorder := newSOAPLogoutFixture(t, func(_ http.ResponseWriter, request *LogoutRequest, response *LogoutResponse) bool {
		// Each service provider only answers once all of them have been sent their request.
		if !meet() {
			response.Status.StatusCode.Value = StatusResponder
		}

		// One of them fails, which must be recorded against it and no other.
		if request.SessionIndexes[0].Value == "c" {
			response.Status.StatusCode.Value = StatusRequester
		}

		return true
	})

	state := newLogoutState(&f.test.IDP, f.provider.participants[f.session.ID], f.a.MetadataURL.String())
	require.Len(t, state.Participants, 1)
	state.Participants = repeatParticipant(state.Participants[0], n)

	f.test.IDP.backChannelLogout(httptest.NewRequest(http.MethodPost, soapLogoutTestURL, nil), state)

	assert.Len(t, recorder.Received(), n)

	for i, participant := range state.Participants {
		if i == 2 {
			assert.Equal(t, LogoutOutcomeFailed, participant.Outcome)
			assert.Equal(t, StatusRequester, participant.Reason)

			continue
		}

		assert.Equal(t, LogoutOutcomeSuccess, participant.Outcome, "participant %d: %s", i, participant.Reason)
	}

	assert.Equal(t, -1, state.Current)
	assert.Equal(t, "", state.PendingRequestID)
}

// The age of an answer is what it was when it arrived, and not once those of the participants before it have.
func TestBackChannelLogoutAnswersAgeFromTheirArrival(t *testing.T) {
	var offset atomic.Int64

	fast := make(chan struct{})

	f, _, _ := newSOAPLogoutFixture(t, func(_ http.ResponseWriter, request *LogoutRequest, response *LogoutResponse) bool {
		if request.SessionIndexes[0].Value == "a" {
			<-fast
			time.Sleep(250 * time.Millisecond)
			offset.Store(int64(285 * time.Second))

			response.IssueInstant = TimeNow()
		}

		return true
	})

	now, previous := TimeNow(), TimeNow

	t.Cleanup(func() { TimeNow = previous })

	TimeNow = func() time.Time { return now.Add(time.Duration(offset.Load())) }

	f.test.IDP.HTTPClient.Transport = &firstAnswer{RoundTripper: f.test.IDP.HTTPClient.Transport, arrived: fast}

	state := newLogoutState(&f.test.IDP, f.provider.participants[f.session.ID], f.a.MetadataURL.String())
	state.Participants = repeatParticipant(state.Participants[0], 2)

	f.test.IDP.backChannelLogout(httptest.NewRequest(http.MethodPost, soapLogoutTestURL, nil), state)

	for i, participant := range state.Participants {
		assert.Equal(t, LogoutOutcomeSuccess, participant.Outcome, "participant %d: %s", i, participant.Reason)
	}
}

// firstAnswer closes arrived when the first answer has come.
type firstAnswer struct {
	http.RoundTripper
	once    sync.Once
	arrived chan struct{}
}

func (a *firstAnswer) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := a.RoundTripper.RoundTrip(r)

	a.once.Do(func() { close(a.arrived) })

	return res, err
}

// SAMLCore §3.7.3.2: the session authority should attempt to contact each participant even if an attempt fails. The
// timeout of the HTTPClient bounds the logout as a whole, and not each participant in turn.
func TestBackChannelLogoutTimeoutBoundsTheLogout(t *testing.T) {
	const timeout = 500 * time.Millisecond

	release := make(chan struct{})

	f, _, recorder := newSOAPLogoutFixture(t, func(_ http.ResponseWriter, request *LogoutRequest, _ *LogoutResponse) bool {
		if request.SessionIndexes[0].Value != "f" {
			<-release
		}

		return true
	})
	t.Cleanup(func() { close(release) })

	f.test.IDP.HTTPClient.Timeout = timeout

	state := newLogoutState(&f.test.IDP, f.provider.participants[f.session.ID], f.a.MetadataURL.String())
	state.SessionTerminated = true
	state.Participants = repeatParticipant(state.Participants[0], 6)

	start := time.Now()

	f.test.IDP.backChannelLogout(httptest.NewRequest(http.MethodPost, soapLogoutTestURL, nil), state)

	assert.Less(t, time.Since(start), 3*timeout)
	assert.Len(t, recorder.Received(), 6)

	for _, participant := range state.Participants[:5] {
		assert.Equal(t, LogoutOutcomeFailed, participant.Outcome)
	}

	assert.Equal(t, LogoutOutcomeSuccess, state.Participants[5].Outcome, state.Participants[5].Reason)
	assert.Equal(t, StatusPartialLogout, state.status().StatusCode.StatusCode.Value)
}

// The participants that are only reached over SOAP are logged out together while the browser waits, and one that the
// browser is sent to is left for it.
func TestContinueLogoutSendsSOAPRequestsTogether(t *testing.T) {
	const n = 4

	meet := rendezvous(n)

	f, _, recorder := newSOAPLogoutFixture(t, func(_ http.ResponseWriter, _ *LogoutRequest, response *LogoutResponse) bool {
		if !meet() {
			response.Status.StatusCode.Value = StatusResponder
		}

		return true
	})

	state := newLogoutState(&f.test.IDP, f.provider.participants[f.session.ID], "")
	require.Len(t, state.Participants, 2)
	require.Equal(t, f.b.MetadataURL.String(), state.Participants[1].ServiceProviderEntityID)

	browser, soap := state.Participants[0], repeatParticipant(state.Participants[1], n)
	state.Participants = append(append(soap[:1:1], browser), soap[1:]...)

	w := httptest.NewRecorder()
	require.NoError(t, f.test.IDP.continueLogout(w, httptest.NewRequest(http.MethodGet, "/logout", nil), f.provider, state))

	assert.Equal(t, http.StatusFound, w.Code)
	assert.Len(t, recorder.Received(), n)
	assert.Equal(t, 1, state.Current)
	assert.NotEqual(t, "", state.PendingRequestID)

	for i, participant := range state.Participants {
		if i == 1 {
			assert.Equal(t, LogoutOutcomePending, participant.Outcome)

			continue
		}

		assert.Equal(t, LogoutOutcomeSuccess, participant.Outcome, "participant %d: %s", i, participant.Reason)
	}
}
