// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

type operationKeyType struct{}

type recordedOperation struct {
	saml.Operation

	results []saml.OperationResult
	events  []saml.Event
}

// operationRecorder records the operations and, for each, the events that were observed with its context.
type operationRecorder struct {
	mu         sync.Mutex
	operations []*recordedOperation
	stray      []saml.Event
}

func (o *operationRecorder) StartOperation(ctx context.Context, operation saml.Operation) (context.Context, func(saml.OperationResult)) {
	recorded := &recordedOperation{Operation: operation}

	o.mu.Lock()
	defer o.mu.Unlock()

	o.operations = append(o.operations, recorded)

	return context.WithValue(ctx, operationKeyType{}, recorded), func(result saml.OperationResult) {
		o.mu.Lock()
		defer o.mu.Unlock()

		recorded.results = append(recorded.results, result)
	}
}

func (o *operationRecorder) Observe(ctx context.Context, event saml.Event) {
	o.mu.Lock()
	defer o.mu.Unlock()

	if recorded, ok := ctx.Value(operationKeyType{}).(*recordedOperation); ok {
		recorded.events = append(recorded.events, event)

		return
	}

	o.stray = append(o.stray, event)
}

func (o *operationRecorder) only(t *testing.T) *recordedOperation {
	t.Helper()

	require.Len(t, o.operations, 1)
	require.Len(t, o.operations[0].results, 1, "the operation ends once")
	assert.Empty(t, o.stray)

	return o.operations[0]
}

func TestOperationResult(t *testing.T) {
	cause := errors.New("cause")
	failed := &saml.StatusError{ErrorField: "failed"}

	for name, tc := range map[string]struct {
		events []saml.Event
		err    error
		panics bool
		want   saml.OperationResult
	}{
		"nothing":            {},
		"returned error":     {err: cause, want: saml.OperationResult{Outcome: saml.OutcomeFailure, Err: cause}},
		"success":            {events: []saml.Event{{Kind: saml.EventLogout, Outcome: saml.OutcomeSuccess}}, want: saml.OperationResult{Outcome: saml.OutcomeSuccess}},
		"another kind":       {events: []saml.Event{{Kind: saml.EventStore, Outcome: saml.OutcomeWarning, Err: failed}}},
		"the event says why": {events: []saml.Event{{Kind: saml.EventLogout, Outcome: saml.OutcomeFailure, Err: failed}}, err: cause, want: saml.OperationResult{Outcome: saml.OutcomeFailure, Err: failed}},
		"the last event": {events: []saml.Event{{Kind: saml.EventLogout, Outcome: saml.OutcomeSuccess}, {Kind: saml.EventLogout, Outcome: saml.OutcomeWarning, Err: failed}},
			want: saml.OperationResult{Outcome: saml.OutcomeWarning, Err: failed}},
		"panic":                {panics: true, want: saml.OperationResult{Outcome: saml.OutcomeFailure, Err: saml.ErrOperationPanicked}},
		"panic after an event": {events: []saml.Event{{Kind: saml.EventLogout, Outcome: saml.OutcomeSuccess}}, panics: true, want: saml.OperationResult{Outcome: saml.OutcomeFailure, Err: saml.ErrOperationPanicked}},
	} {
		t.Run(name, func(t *testing.T) {
			recorder := &operationRecorder{}

			do := func() error {
				return Operate(t.Context(), recorder, saml.Operation{Kind: saml.EventLogout}, func(ctx context.Context) error {
					for _, event := range tc.events {
						Observe(ctx, recorder, nil, event)
					}

					if tc.panics {
						panic(http.ErrAbortHandler)
					}

					return tc.err
				})
			}

			if tc.panics {
				assert.PanicsWithValue(t, http.ErrAbortHandler, func() { _ = do() }, "the panic goes on")
			} else {
				assert.Equal(t, tc.err, do())
			}

			result := recorder.only(t).results[0]
			assert.Equal(t, tc.want.Outcome, result.Outcome)
			assert.Equal(t, tc.want.Err, result.Err)

			var last *saml.Event

			for i := range tc.events {
				if tc.events[i].Kind == saml.EventLogout {
					last = &recorder.operations[0].events[i]
				}
			}

			assert.Equal(t, last, result.Event)
		})
	}
}

func TestObservers(t *testing.T) {
	var order []string

	named := func(name string) saml.Observer { return &orderObserver{name: name, order: &order} }

	observers := saml.Observers{named("a"), nil, named("b")}

	require.NoError(t, Operate(t.Context(), observers, saml.Operation{Kind: saml.EventSSO}, func(ctx context.Context) error {
		assert.Equal(t, "b", ctx.Value(operationKeyType{}))
		Observe(ctx, observers, nil, saml.Event{Kind: saml.EventSSO, Outcome: saml.OutcomeSuccess})

		return nil
	}))

	assert.Equal(t, []string{"start a", "start b after a", "observe a", "observe b", "end b success", "end a success"}, order)
}

type orderObserver struct {
	name  string
	order *[]string
}

func (o *orderObserver) StartOperation(ctx context.Context, _ saml.Operation) (context.Context, func(saml.OperationResult)) {
	line := "start " + o.name
	if before, ok := ctx.Value(operationKeyType{}).(string); ok {
		line += " after " + before
	}

	*o.order = append(*o.order, line)

	return context.WithValue(ctx, operationKeyType{}, o.name), func(result saml.OperationResult) {
		*o.order = append(*o.order, "end "+o.name+" "+string(result.Outcome))
	}
}

func (o *orderObserver) Observe(context.Context, saml.Event) {
	*o.order = append(*o.order, "observe "+o.name)
}
