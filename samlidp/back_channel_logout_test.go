// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestBackChannelLogoutSendsEverySOAPParticipantARequest(t *testing.T) {
	f, recorder := newSOAPPropagationFixture(t, nil)
	spConfig(f.b).LogoutBindings = []string{saml.HTTPRedirectBinding, saml.SOAPBinding}

	var events []saml.Event

	f.test.Config().Observer = saml.ObserverFunc(func(_ context.Context, event saml.Event) { events = append(events, event) })

	state, err := f.test.IDP.BackChannelLogout(context.Background(), []*saml.Session{f.session})
	require.NoError(t, err)

	assert.Equal(t, []string{"participants session-one", "logout B"}, f.provider.calls)
	assert.Empty(t, f.provider.terminated)
	assert.Empty(t, f.provider.states)
	assert.Nil(t, f.provider.result)

	require.Len(t, state.Participants, 2)
	assert.Equal(t, map[string]saml.LogoutOutcome{
		spConfig(f.a).MetadataURL.String(): saml.LogoutOutcomeSkipped,
		spConfig(f.b).MetadataURL.String(): saml.LogoutOutcomeSuccess,
	}, participantOutcomes(state.Participants))
	assert.False(t, state.SessionTerminated)
	assert.False(t, state.outstanding())

	received := recorder.Received()
	require.Len(t, received, 1)
	require.NotNil(t, received[0].Request)
	require.NotNil(t, received[0].Request.NameID)
	assert.Equal(t, "alice", received[0].Request.NameID.Value)
	assert.Equal(t, []saml.SessionIndex{{Value: "index-one"}}, received[0].Request.SessionIndexes)
	assert.Equal(t, f.test.IDP.Metadata(context.Background()).EntityID, received[0].Request.Issuer.Value)
	require.NotNil(t, received[0].Request.NotOnOrAfter)
	assert.Equal(t, state.ExpireTime, received[0].Request.NotOnOrAfter.Time)

	require.NotEmpty(t, events)
	last := events[len(events)-1]
	assert.Equal(t, saml.EventLogout, last.Kind)
	assert.Equal(t, saml.OutcomeWarning, last.Outcome)
	assert.Equal(t, state.ID, last.RequestID)
	assert.ErrorIs(t, last.Err, saml.ErrPartialLogout)
}

func TestBackChannelLogoutReportsSuccess(t *testing.T) {
	f, _ := newSOAPPropagationFixture(t, nil)
	f.provider.participants[f.session.ID] = f.provider.participants[f.session.ID][1:]

	var events []saml.Event

	f.test.Config().Observer = saml.ObserverFunc(func(_ context.Context, event saml.Event) { events = append(events, event) })

	state, err := f.test.IDP.BackChannelLogout(context.Background(), []*saml.Session{f.session})
	require.NoError(t, err)
	require.Len(t, state.Participants, 1)
	assert.Equal(t, saml.LogoutOutcomeSuccess, state.Participants[0].Outcome)

	require.NotEmpty(t, events)
	assert.Equal(t, saml.EventLogout, events[len(events)-1].Kind)
	assert.Equal(t, saml.OutcomeSuccess, events[len(events)-1].Outcome)
}

func TestBackChannelLogoutCarriesTheContext(t *testing.T) {
	f, _ := newSOAPPropagationFixture(t, nil)

	var values []any

	f.test.Config().Observer = saml.ObserverFunc(func(ctx context.Context, _ saml.Event) {
		values = append(values, ctx.Value(backChannelLogoutTestKey{}))
	})

	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), backChannelLogoutTestKey{}, "value"))
	cancel()

	state, err := f.test.IDP.BackChannelLogout(ctx, []*saml.Session{f.session})
	require.NoError(t, err)
	assert.Equal(t, saml.LogoutOutcomeSuccess, participantOutcomes(state.Participants)[spConfig(f.b).MetadataURL.String()])

	require.NotEmpty(t, values)

	for _, value := range values {
		assert.Equal(t, "value", value)
	}
}

func TestBackChannelLogoutErrors(t *testing.T) {
	t.Run("no session participant provider", func(t *testing.T) {
		f, recorder := newSOAPPropagationFixture(t, nil)
		f.test.Store().SessionParticipantProvider = nil

		state, err := f.test.IDP.BackChannelLogout(context.Background(), []*saml.Session{f.session})
		assert.ErrorContains(t, err, "SessionParticipantProvider")
		assert.Nil(t, state)
		assert.Empty(t, recorder.Received())
	})

	t.Run("participants of a later session cannot be read", func(t *testing.T) {
		f, recorder := newSOAPPropagationFixture(t, nil)
		f.provider.participantsErr = errors.New("storage unavailable")
		f.provider.participantsErrSession = "session-two"

		var events []saml.Event

		f.test.Config().Observer = saml.ObserverFunc(func(_ context.Context, event saml.Event) { events = append(events, event) })

		state, err := f.test.IDP.BackChannelLogout(context.Background(), []*saml.Session{f.session, {ID: "session-two"}})
		assert.ErrorContains(t, err, "storage unavailable")
		require.NotNil(t, state)
		assert.Equal(t, saml.LogoutOutcomeSuccess, participantOutcomes(state.Participants)[spConfig(f.b).MetadataURL.String()])
		assert.Len(t, recorder.Received(), 1)
		assert.Empty(t, f.provider.terminated)

		require.NotEmpty(t, events)
		assert.Equal(t, saml.EventLogout, events[len(events)-1].Kind)
	})

	t.Run("participants cannot be read", func(t *testing.T) {
		f, recorder := newSOAPPropagationFixture(t, nil)
		f.provider.participantsErr = errors.New("storage unavailable")

		state, err := f.test.IDP.BackChannelLogout(context.Background(), []*saml.Session{f.session})
		assert.ErrorContains(t, err, "storage unavailable")
		assert.Nil(t, state)
		assert.Empty(t, recorder.Received())
		assert.Empty(t, f.provider.terminated)
	})
}

func TestBackChannelLogoutParticipantRetriesAFailure(t *testing.T) {
	failures := 1

	f, recorder := newSOAPPropagationFixture(t, func(_ http.ResponseWriter, _ *saml.LogoutRequest, response *saml.LogoutResponse) bool {
		if failures > 0 {
			failures--

			response.Status.StatusCode = saml.StatusCode{Value: saml.StatusResponder}
		}

		return true
	})

	state, err := f.test.IDP.BackChannelLogout(context.Background(), []*saml.Session{f.session})
	require.NoError(t, err)

	failed := state.Participants[1]
	require.Equal(t, spConfig(f.b).MetadataURL.String(), failed.ServiceProviderEntityID)
	assert.Equal(t, saml.LogoutOutcomeFailed, failed.Outcome)
	assert.Equal(t, saml.StatusResponder, failed.Reason)

	var events []saml.Event

	f.test.Config().Observer = saml.ObserverFunc(func(_ context.Context, event saml.Event) { events = append(events, event) })

	retried := f.test.IDP.BackChannelLogoutParticipant(context.Background(), failed)
	assert.Equal(t, saml.LogoutOutcomeSuccess, retried.Outcome)
	assert.Empty(t, retried.Reason)
	assert.Empty(t, retried.RequestID)
	assert.Equal(t, failed.NameID, retried.NameID)

	received := recorder.Received()
	require.Len(t, received, 2)
	assert.NotEqual(t, received[0].Request.ID, received[1].Request.ID)
	assert.Equal(t, received[0].Request.NameID, received[1].Request.NameID)
	assert.Equal(t, received[0].Request.SessionIndexes, received[1].Request.SessionIndexes)

	require.NotEmpty(t, events)
	assert.Equal(t, saml.EventLogout, events[len(events)-1].Kind)
	assert.Equal(t, saml.OutcomeSuccess, events[len(events)-1].Outcome)

	assert.Equal(t, saml.LogoutOutcomeSkipped, f.test.IDP.BackChannelLogoutParticipant(context.Background(), state.Participants[0]).Outcome)
	assert.Len(t, recorder.Received(), 2)
}

func TestBackChannelLogoutParticipantReportsARequestThatCannotBeMade(t *testing.T) {
	f, recorder := newSOAPPropagationFixture(t, nil)

	state, err := f.test.IDP.BackChannelLogout(context.Background(), []*saml.Session{f.session})
	require.NoError(t, err)

	var (
		events []saml.Event
		values []any
	)

	f.test.Config().Observer = saml.ObserverFunc(func(ctx context.Context, event saml.Event) {
		events = append(events, event)
		values = append(values, ctx.Value(backChannelLogoutTestKey{}))
	})
	f.test.Config().LogoutURL = url.URL{Scheme: "http", Host: "a b"}

	ctx := context.WithValue(context.Background(), backChannelLogoutTestKey{}, "value")

	retried := f.test.IDP.BackChannelLogoutParticipant(ctx, state.Participants[1])
	assert.Equal(t, saml.LogoutOutcomeSkipped, retried.Outcome)
	assert.NotEmpty(t, retried.Reason)
	assert.Len(t, recorder.Received(), 1)

	require.Len(t, events, 2)
	assert.Equal(t, saml.EventLogoutPropagation, events[0].Kind)
	assert.Equal(t, saml.EventLogout, events[1].Kind)
	assert.Equal(t, saml.OutcomeWarning, events[1].Outcome)
	assert.ErrorIs(t, events[1].Err, saml.ErrPartialLogout)
	assert.Equal(t, []any{"value", "value"}, values)
}

type backChannelLogoutTestKey struct{}
