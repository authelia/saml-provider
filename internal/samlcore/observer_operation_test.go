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

func TestOperationResult(t *testing.T) {
	cause := errors.New("cause")
	failed := &saml.StatusError{ErrorField: "failed"}

	testCases := []struct {
		name        string
		haveEvents  []saml.Event
		expectedErr error
		havePanics  bool
		expected    saml.OperationResult
	}{
		{name: "Nothing"},
		{name: "ReturnedError", expectedErr: cause, expected: saml.OperationResult{Outcome: saml.OutcomeFailure, Err: cause}},
		{name: "Success", haveEvents: []saml.Event{{Kind: saml.EventLogout, Outcome: saml.OutcomeSuccess}}, expected: saml.OperationResult{Outcome: saml.OutcomeSuccess}},
		{name: "AnotherKind", haveEvents: []saml.Event{{Kind: saml.EventStore, Outcome: saml.OutcomeWarning, Err: failed}}},
		{name: "TheEventSaysWhy", haveEvents: []saml.Event{{Kind: saml.EventLogout, Outcome: saml.OutcomeFailure, Err: failed}}, expectedErr: cause, expected: saml.OperationResult{Outcome: saml.OutcomeFailure, Err: failed}},
		{name: "TheLastEvent", haveEvents: []saml.Event{{Kind: saml.EventLogout, Outcome: saml.OutcomeSuccess}, {Kind: saml.EventLogout, Outcome: saml.OutcomeWarning, Err: failed}},
			expected: saml.OperationResult{Outcome: saml.OutcomeWarning, Err: failed}},
		{name: "Panic", havePanics: true, expected: saml.OperationResult{Outcome: saml.OutcomeFailure, Err: saml.ErrOperationPanicked}},
		{name: "PanicAfterAnEvent", haveEvents: []saml.Event{{Kind: saml.EventLogout, Outcome: saml.OutcomeSuccess}}, havePanics: true, expected: saml.OperationResult{Outcome: saml.OutcomeFailure, Err: saml.ErrOperationPanicked}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := &operationRecorder{}

			do := func() error {
				return Operate(t.Context(), recorder, saml.Operation{Kind: saml.EventLogout}, func(ctx context.Context) error {
					for _, event := range tc.haveEvents {
						Observe(ctx, recorder, nil, event)
					}

					if tc.havePanics {
						panic(http.ErrAbortHandler)
					}

					return tc.expectedErr
				})
			}

			if tc.havePanics {
				assert.PanicsWithValue(t, http.ErrAbortHandler, func() { _ = do() }, "the panic goes on")
			} else {
				assert.Equal(t, tc.expectedErr, do())
			}

			result := recorder.only(t).results[0]
			assert.Equal(t, tc.expected.Outcome, result.Outcome)
			assert.Equal(t, tc.expected.Err, result.Err)

			var last *saml.Event

			for i := range tc.haveEvents {
				if tc.haveEvents[i].Kind == saml.EventLogout {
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

type operationKeyType struct{}

type recordedOperation struct {
	saml.Operation

	results []saml.OperationResult
	events  []saml.Event
}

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
