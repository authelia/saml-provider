// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestDefaultObserverLogs(t *testing.T) {
	logged := captureDefaultLog(t)

	testCases := []struct {
		name     string
		have     saml.Event
		expected string
	}{
		{"Success", RequestState{}.Event(saml.EventSSO, nil), "level=INFO"},
		{"Warning", RequestState{}.Warning(saml.EventStore, errors.New("boom")), "level=WARN"},
		{"Refusal", RequestState{}.Event(saml.EventSSO, saml.ErrRequestDenied.WithDebug("evil\nline")), "level=WARN"},
		{"Failure", RequestState{}.Event(saml.EventSSO, errors.New("boom")), "level=ERROR"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			logged.Reset()

			Observe(context.Background(), nil, nil, tc.have)

			assert.Contains(t, logged.String(), tc.expected)
			assert.Contains(t, logged.String(), "saml.kind="+string(tc.have.Kind))
			assert.Equal(t, strings.Count(logged.String(), "\n"), 1, logged.String())
		})
	}
}

func TestObserverFuncAndRecordingObserver(t *testing.T) {
	type key struct{}

	recorder := &saml.RecordingObserver{}

	var seen any

	observer := saml.ObserverFunc(func(ctx context.Context, event saml.Event) {
		seen = ctx.Value(key{})

		recorder.Observe(ctx, event)
	})

	clock := testNow()

	Observe(context.WithValue(context.Background(), key{}, "request-1"), observer, testClock{}, RequestState{RequestID: "id-1"}.Event(saml.EventSSO, nil))
	assert.Equal(t, seen, "request-1")

	Observe(nil, observer, testClock{}, RequestState{}.Event(saml.EventLogout, errors.New("boom"))) //nolint:staticcheck // A nil context is replaced.
	assert.Equal(t, seen, nil)

	events := recorder.Events()
	require.Len(t, events, 2)
	assert.Equal(t, events[0].Kind, saml.EventSSO)
	assert.Equal(t, events[0].RequestID, "id-1")
	assert.False(t, events[0].Time.Before(clock))
	assert.Equal(t, events[1].Outcome, saml.OutcomeFailure)
	assert.True(t, errors.Is(events[1].Err, saml.ErrServerError))

	recorder.Reset()
	assert.Len(t, recorder.Events(), 0)
}

func TestVersionError(t *testing.T) {
	require.NoError(t, VersionError("2.0"))

	testCases := []struct {
		name     string
		have     string
		expected *saml.StatusError
	}{
		{"TooHigh", "3.0", saml.ErrRequestVersionTooHigh},
		{"TooLow", "1.1", saml.ErrRequestVersionTooLow},
		{"UnknownMinor", "2.1", saml.ErrVersionMismatch},
		{"NoMinor", "2", saml.ErrVersionMismatch},
		{"MajorIsNotANumber", "x.0", saml.ErrVersionMismatch},
		{"MinorIsNotANumber", "2.x", saml.ErrVersionMismatch},
		{"Empty", "", saml.ErrVersionMismatch},
		{"LineFeed", "\n.0", saml.ErrVersionMismatch},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := VersionError(tc.have)

			assert.ErrorIs(t, err, tc.expected)
			assert.Equal(t, saml.ToStatusError(err).TopLevelField, saml.StatusVersionMismatch)
			assert.Contains(t, saml.ToStatusError(err).Debug(), tc.have)
			assert.NotContains(t, err.Error(), "\n")
		})
	}
}
