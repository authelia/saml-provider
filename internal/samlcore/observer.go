// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"context"
	"sync"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/timeutil"
)

// OperationContextKey is the key of the operationState in the context of an operation.
type OperationContextKey struct{}

// OperationState keeps the event that an operation completes with for its OperationResult.
type OperationState struct {
	Kind saml.EventKind

	// ASVS v5.0.0-15.4.1: what several goroutines share has to be accessed safely, so event and otherwise are only used
	// while mu is held.
	mu    sync.Mutex
	event *saml.Event

	// otherwise is the kind of event that the operation completes with if there is none of kind, or empty.
	otherwise saml.EventKind
}

// CompletesOtherwise makes the first event of the kind the one that the operation of ctx completes with, if there is
// one and it has no event of its own kind.
func CompletesOtherwise(ctx context.Context, kind saml.EventKind) {
	if state, ok := ctx.Value(OperationContextKey{}).(*OperationState); ok {
		state.mu.Lock()
		defer state.mu.Unlock()

		state.otherwise = kind
	}
}

// Observed keeps event if it is one that the operation completes with. A later one of the kind of the operation
// replaces it.
func (s *OperationState) Observed(event saml.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if event.Kind == s.Kind || (event.Kind == s.otherwise && s.event == nil) {
		s.event = &event
	}
}

// Result returns the result of the operation, whose function returned err, or panicked.
func (s *OperationState) Result(err error, panicked bool) saml.OperationResult {
	s.mu.Lock()
	defer s.mu.Unlock()

	result := saml.OperationResult{Event: s.event, Err: err}

	if s.event != nil {
		result.Outcome, result.Err = s.event.Outcome, nil

		if s.event.Err != nil {
			result.Err = s.event.Err
		}
	} else if err != nil {
		result.Outcome = saml.OutcomeFailure
	}

	if panicked {
		result.Outcome, result.Err = saml.OutcomeFailure, saml.ErrOperationPanicked
	}

	return result
}

// Operate does the operation with the function do, and tells observer, or the default one if it is nil, that it starts
// and how it ends. The error is that of do, which is only reported if there is no event that says how the operation
// ended. A panic is reported and not recovered.
func Operate(ctx context.Context, observer saml.Observer, operation saml.Operation, do func(ctx context.Context) error) error {
	if observer == nil {
		observer = saml.SlogObserver{}
	}

	state := &OperationState{Kind: operation.Kind}

	ctx, end := observer.StartOperation(context.WithValue(ctx, OperationContextKey{}, state), operation)

	var err error

	panicked := true

	defer func() { end(state.Result(err, panicked)) }()

	err = do(ctx)
	panicked = false

	return err
}

// Observe gives event to observer, or to the default one if it is nil, with the time of clock if it has none.
//
// ASVS v5.0.0-16.3.3, v5.0.0-16.3.4: security events, attempts to bypass controls, and failures have to be logged. An
// observer that isn't set is one that logs with slog, so none is lost by default.
func Observe(ctx context.Context, observer saml.Observer, clock saml.Clock, event saml.Event) {
	if observer == nil {
		observer = saml.SlogObserver{}
	}

	if ctx == nil {
		ctx = context.Background()
	}

	if event.Time.IsZero() {
		event.Time = timeutil.Now(clock)
	}

	if state, ok := ctx.Value(OperationContextKey{}).(*OperationState); ok {
		state.Observed(event)
	}

	observer.Observe(ctx, event)
}

// RequestState is what is established of a request when it is answered or fails. It decides how a failure is
// reported, and says who an Event is about.
type RequestState struct {
	// serviceProvider is the entity ID of the requester: that of its metadata once it is established, and until
	// then the Issuer of the message.
	ServiceProvider string

	// verified is whether the requester is established, as Event.Verified describes.
	Verified bool

	// requestID is the ID of the request if it can be used as an InResponseTo, and otherwise empty.
	RequestID string

	// signingKeyID is the ID of the key that the answer was signed with, once it was.
	SigningKeyID string

	// subject, nameIDFormat and sessionIndex are what Event describes, for a request for an assertion.
	Subject      string
	NameIDFormat string
	SessionIndex string

	// respondable is whether a failure may be reported with everything the error has to say: on the front
	// channel and for the Enhanced Client or Proxy profile, that the endpoint for the response was chosen from
	// the metadata of the service provider, without which no SAML response is sent at all; on the SOAP
	// binding, where the response goes back on the connection of the request, that the requester was
	// authenticated, without which the response has the status codes of the error and nothing else.
	Respondable bool
}

// Event returns the event of the kind for a request in this state: a success if err is nil, and otherwise a
// failure with err.
func (s RequestState) Event(kind saml.EventKind, err error) saml.Event {
	event := saml.Event{
		Kind:            kind,
		Outcome:         saml.OutcomeSuccess,
		ServiceProvider: s.ServiceProvider,
		Verified:        s.Verified,
		RequestID:       s.RequestID,
		SigningKeyID:    s.SigningKeyID,
	}

	// Only the events of a request for an assertion say who it is for. A warning about the same request, such as of
	// EventStore or EventStatusDetail, doesn't.
	assertion := kind == saml.EventSSO || kind == saml.EventIDPInitiatedSSO || kind == saml.EventECP
	if assertion {
		event.Subject = s.Subject
	}

	// Until the requester is established its entity ID is the Issuer of the message, which anyone can make as long
	// as the request allows.
	//
	// ASVS v5.0.0-1.3.3: untrusted input has to be trimmed if it is too long for where it goes, here a log.
	if !s.Verified {
		event.ServiceProvider = UntrustedValue(event.ServiceProvider)
	}

	if err != nil {
		event.Outcome, event.Err = saml.OutcomeFailure, saml.ToStatusError(err)
	} else if assertion {
		event.NameIDFormat, event.SessionIndex = s.NameIDFormat, s.SessionIndex
	}

	return event
}

// Warning returns the event of the kind for something that went wrong for a request in this state without
// failing it.
func (s RequestState) Warning(kind saml.EventKind, err error) saml.Event {
	event := s.Event(kind, err)
	event.Outcome = saml.OutcomeWarning

	return event
}
