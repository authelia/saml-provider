// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestBackChannelLogoutIsConcurrent(t *testing.T) {
	const n = 12

	meet := rendezvous(n)

	f, _, recorder := newSOAPLogoutFixture(t, func(_ http.ResponseWriter, request *saml.LogoutRequest, response *saml.LogoutResponse) bool {
		if !meet() {
			response.Status.StatusCode.Value = saml.StatusResponder
		}

		if request.SessionIndexes[0].Value == "c" {
			response.Status.StatusCode.Value = saml.StatusRequester
		}

		return true
	})

	state := newLogoutState(context.Background(), &f.test.IDP, f.provider.participants[f.session.ID], spConfig(f.a).MetadataURL.String())
	require.Len(t, state.Participants, 1)
	state.Participants = repeatParticipant(state.Participants[0], n)

	f.test.IDP.backChannelLogout(httptest.NewRequest(http.MethodPost, soapLogoutTestURL, nil), state)

	assert.Len(t, recorder.Received(), n)

	for i, participant := range state.Participants {
		if i == 2 {
			assert.Equal(t, saml.LogoutOutcomeFailed, participant.Outcome)
			assert.Equal(t, saml.StatusRequester, participant.Reason)

			continue
		}

		assert.Equal(t, saml.LogoutOutcomeSuccess, participant.Outcome, "participant %d: %s", i, participant.Reason)
	}

	assert.Equal(t, -1, outstandingIndex(state))
	assert.Equal(t, "", outstandingRequestID(state))
}

func TestBackChannelLogoutAnswersAgeFromTheirArrival(t *testing.T) {
	var offset atomic.Int64

	fast := make(chan struct{})

	f, _, _ := newSOAPLogoutFixture(t, func(_ http.ResponseWriter, request *saml.LogoutRequest, response *saml.LogoutResponse) bool {
		if request.SessionIndexes[0].Value == "a" {
			<-fast
			time.Sleep(250 * time.Millisecond)
			offset.Store(int64(285 * time.Second))

			response.IssueInstant = saml.RelaxedTime{Time: testNow()}
		}

		return true
	})

	now := testNow()

	setTestClock(t, func() time.Time { return now.Add(time.Duration(offset.Load())) })

	f.test.Config().HTTPClient.Transport = &firstAnswer{RoundTripper: f.test.Config().HTTPClient.Transport, arrived: fast}

	state := newLogoutState(context.Background(), &f.test.IDP, f.provider.participants[f.session.ID], spConfig(f.a).MetadataURL.String())
	state.Participants = repeatParticipant(state.Participants[0], 2)

	f.test.IDP.backChannelLogout(httptest.NewRequest(http.MethodPost, soapLogoutTestURL, nil), state)

	for i, participant := range state.Participants {
		assert.Equal(t, saml.LogoutOutcomeSuccess, participant.Outcome, "participant %d: %s", i, participant.Reason)
	}
}

func TestBackChannelLogoutTimeoutBoundsTheLogout(t *testing.T) {
	const timeout = 500 * time.Millisecond

	release := make(chan struct{})

	f, _, recorder := newSOAPLogoutFixture(t, func(_ http.ResponseWriter, request *saml.LogoutRequest, _ *saml.LogoutResponse) bool {
		if request.SessionIndexes[0].Value != "f" {
			<-release
		}

		return true
	})
	t.Cleanup(func() { close(release) })

	f.test.Config().HTTPClient.Timeout = timeout

	state := newLogoutState(context.Background(), &f.test.IDP, f.provider.participants[f.session.ID], spConfig(f.a).MetadataURL.String())
	state.SessionTerminated = true
	state.Participants = repeatParticipant(state.Participants[0], 6)

	start := time.Now()

	f.test.IDP.backChannelLogout(httptest.NewRequest(http.MethodPost, soapLogoutTestURL, nil), state)

	assert.Less(t, time.Since(start), 3*timeout)
	assert.Len(t, recorder.Received(), 6)

	for _, participant := range state.Participants[:5] {
		assert.Equal(t, saml.LogoutOutcomeFailed, participant.Outcome)
	}

	assert.Equal(t, saml.LogoutOutcomeSuccess, state.Participants[5].Outcome, state.Participants[5].Reason)
	assert.Equal(t, saml.StatusPartialLogout, state.status().StatusCode.StatusCode.Value)
}

func TestContinueLogoutSendsSOAPRequestsTogether(t *testing.T) {
	const n = 4

	meet := rendezvous(n)

	f, _, recorder := newSOAPLogoutFixture(t, func(_ http.ResponseWriter, _ *saml.LogoutRequest, response *saml.LogoutResponse) bool {
		if !meet() {
			response.Status.StatusCode.Value = saml.StatusResponder
		}

		return true
	})

	state := newLogoutState(context.Background(), &f.test.IDP, f.provider.participants[f.session.ID], "")
	require.Len(t, state.Participants, 2)
	require.Equal(t, spConfig(f.b).MetadataURL.String(), state.Participants[1].ServiceProviderEntityID)

	browser, soap := state.Participants[0], repeatParticipant(state.Participants[1], n)
	state.Participants = append(append(soap[:1:1], browser), soap[1:]...)

	w := httptest.NewRecorder()
	require.NoError(t, f.test.IDP.continueLogout(w, httptest.NewRequest(http.MethodGet, "/logout", nil), f.provider, state))

	assert.Equal(t, http.StatusFound, w.Code)
	assert.Len(t, recorder.Received(), n)
	assert.Equal(t, 1, outstandingIndex(state))
	assert.NotEqual(t, "", outstandingRequestID(state))

	for i, participant := range state.Participants {
		if i == 1 {
			assert.Equal(t, saml.LogoutOutcomePending, participant.Outcome)

			continue
		}

		assert.Equal(t, saml.LogoutOutcomeSuccess, participant.Outcome, "participant %d: %s", i, participant.Reason)
	}
}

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

func repeatParticipant(p LogoutParticipant, n int) []LogoutParticipant {
	participants := make([]LogoutParticipant, n)

	for i := range participants {
		participants[i] = p
		participants[i].Outcome, participants[i].Reason = saml.LogoutOutcomePending, ""
		participants[i].SessionIndexes = []string{string(rune('a' + i))}
	}

	return participants
}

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
