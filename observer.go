// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"authelia.com/provider/saml/internal/timeutil"
)

// Observer follows everything that this package does for a request and would otherwise have logged. It is told when an
// operation starts and ends, for a trace of it and its duration, and of what came of it. It is the audit trail of an
// identity provider, as it receives one Event for each operation that completes, whether it succeeds or fails, and it
// receives the warnings: what went wrong without failing the operation.
//
// The methods are called on the goroutine that does the work, before a handler returns, so they must not block for long.
// They may be called concurrently. Use Observers for more than one Observer, and ObserverFunc for one that only needs the
// events. Package [authelia.com/provider/saml/otel] has one for OpenTelemetry.
type Observer interface {
	// StartOperation is called when an operation starts, with the context of its HTTP request, or that of the refresh of
	// metadata. Everything that is done for the operation is then done with the context it returns, which must be derived
	// from ctx: it is the one that Observe, the storage, the configuration and every provider and hook of the application are
	// given, and that messages are sent to other parties with.
	//
	// The function it returns is called exactly once, with the result, when the operation ends, and must not be nil. The
	// Event that the operation completes with, if there is one, is observed before that.
	//
	// An operation that the application puts together itself, from functions such as NewIdpAuthnRequest, is not started,
	// but its events are still observed.
	StartOperation(ctx context.Context, operation Operation) (context.Context, func(OperationResult))

	// Observe receives the event. The ctx is the one that StartOperation returned for the operation that the event
	// belongs to, or one derived from it, so that it can be related to the operation and to what the application knows of
	// the request. It is the background context for an event that belongs to neither.
	Observe(ctx context.Context, event Event)
}

// Operation is what an Observer is told of an operation when it starts, which is before anything of the request is read.
type Operation struct {
	// Kind is the kind of the Event that the operation completes with. It is EventLogout for every request at ServeSLO,
	// including one with the LogoutResponse of a session participant, as OperationResult.Event describes.
	Kind EventKind

	// MetadataSource is Event.MetadataSource, for an EventMetadataRefresh, and is otherwise empty.
	MetadataSource string
}

// OperationResult is what an Observer is told of an operation when it ends.
type OperationResult struct {
	// Event is the event that the operation completed with, which Observe has been given, or nil if there is none. That is
	// so for an operation that leaves the answer to the application, such as with a login form of the SessionProvider, for
	// one whose Kind is only reported when it fails, and for a logout that goes on with the next session participant.
	//
	// It has the Kind of the Operation, but for a request at ServeSLO with the LogoutResponse of a session participant. That
	// completes with the EventLogoutPropagation of the response, unless it completes the logout as well.
	Event *Event

	// Outcome is that of the Event. Without one it is OutcomeFailure if there is an Err, and otherwise empty.
	Outcome Outcome

	// Err is the reason for an OutcomeFailure or an OutcomeWarning: the Err of the Event, or without one the error that a
	// function such as StartLogout or Refresh returned to the application. It is ErrOperationPanicked if the operation
	// panicked, whatever the Event. It may hold untrusted text and personal data.
	Err error
}

// ObserverFunc is a function that is an Observer, which is only called with the events.
type ObserverFunc func(ctx context.Context, event Event)

// StartOperation implements Observer. It does nothing.
func (f ObserverFunc) StartOperation(ctx context.Context, _ Operation) (context.Context, func(OperationResult)) {
	return ctx, func(OperationResult) {}
}

// Observe implements Observer.
func (f ObserverFunc) Observe(ctx context.Context, event Event) {
	f(ctx, event)
}

// Observers is an Observer that tells each of its elements, such as one that writes the audit trail and one for
// telemetry. A nil element is skipped.
type Observers []Observer

// StartOperation implements Observer. Each is given the context that the one before it returned, and they are told of the
// end in the opposite order.
func (o Observers) StartOperation(ctx context.Context, operation Operation) (context.Context, func(OperationResult)) {
	ends := make([]func(OperationResult), 0, len(o))

	for _, observer := range o {
		if observer == nil {
			continue
		}

		var end func(OperationResult)

		ctx, end = observer.StartOperation(ctx, operation)
		ends = append(ends, end)
	}

	return ctx, func(result OperationResult) {
		for _, end := range slices.Backward(ends) {
			end(result)
		}
	}
}

// Observe implements Observer.
func (o Observers) Observe(ctx context.Context, event Event) {
	for _, observer := range o {
		if observer != nil {
			observer.Observe(ctx, event)
		}
	}
}

// EventKind is what an Event is about: an operation of a profile, or something that went wrong within one.
type EventKind string

// Outcome is how what an Event reports ended.
type Outcome string

// Event is what an Observer is told.
type Event struct {
	// Kind is what the event is about.
	Kind EventKind

	// Outcome is how it ended.
	Outcome Outcome

	// Err is the reason for an OutcomeFailure or an OutcomeWarning, and nil for an OutcomeSuccess.
	Err *StatusError

	// ServiceProvider is the entity ID of the service provider that the event concerns, if any is known. Unless
	// Verified, it is the Issuer of a message that was not authenticated, which is untrusted text.
	ServiceProvider string

	// Verified is whether the message that the event is about was authenticated as one of ServiceProvider: its
	// signature was verified with a key in the metadata of that service provider. It is also true when the
	// identity provider itself chose the service provider, as for ServeIDPInitiated and for a session
	// participant of a logout. It is false for an AuthnRequest that is not signed, even once the service
	// provider is found and the response goes to an endpoint of its metadata, as anybody can send one.
	Verified bool

	// RequestID is the ID of the message that the event is about, when it is one that may be used as an
	// InResponseTo, and is otherwise empty. For a logout that the identity provider started, it is the ID of
	// the logout.
	RequestID string

	// SigningKeyID is the SigningKey.ID of the key that the message which answered the request was signed with, so that
	// it can be seen whether a key is still used. It is empty if nothing was signed or the key has no ID. An event of a
	// message that the identity provider sent on its own account, such as a LogoutRequest, doesn't have it.
	SigningKeyID string

	// Subject is the Session.UserName of the principal that an event of EventSSO, EventIDPInitiatedSSO or EventECP is
	// about, once the SessionProvider has given the session, so that a request which is then refused for a known
	// principal says who it was. It is empty before then, and for every other kind of event. It is personal data.
	Subject string

	// NameIDFormat and SessionIndex are the Format of the NameID and the SessionIndex of the AuthnStatement of the
	// assertion that a successful event of EventSSO, EventIDPInitiatedSSO or EventECP issued, so that the event which
	// proves the issuance is enough for an audit record. Either is empty if the assertion has none, and both are
	// empty for a failure, as nothing was issued, and for every other kind of event. The value of the NameID is not
	// given, as that of a persistent or transient identifier is a secret shared with the service provider.
	NameIDFormat string
	SessionIndex string

	// MetadataSource is the source of metadata that an EventMetadataRefresh is about, as MetadataSourceStatus.Source
	// names it: the URL, without its password, or the file of a source of a ServiceProviderMetadataResolver or of an
	// IdentityProviderMetadataResolver, or the base URL of the responder of a ServiceProviderMetadataQuery, so that
	// failures can be counted per source. It is empty for every other kind of event. ServiceProvider is then the
	// service provider whose metadata was asked for, which is untrusted text, for a ServiceProviderMetadataQuery, and
	// for a ServiceProviderMetadataResolver the one service provider that the source had when it was last loaded, if
	// it had exactly one, which is Verified as it came from metadata that was. It is empty otherwise.
	MetadataSource string

	// Time is when the event happened.
	Time time.Time
}

// String returns the event on one line, as %+v prints it.
func (e Event) String() string {
	s := string(e.Kind) + " " + string(e.Outcome)

	if e.ServiceProvider != "" {
		s += " service_provider=" + logToken(e.ServiceProvider) + " verified=" + strconv.FormatBool(e.Verified)
	}

	if e.RequestID != "" {
		s += " request_id=" + logToken(e.RequestID)
	}

	if e.SigningKeyID != "" {
		s += " signing_key_id=" + logToken(e.SigningKeyID)
	}

	if e.Subject != "" {
		s += " subject=" + logToken(e.Subject)
	}

	if e.NameIDFormat != "" {
		s += " name_id_format=" + logToken(e.NameIDFormat)
	}

	if e.SessionIndex != "" {
		s += " session_index=" + logToken(e.SessionIndex)
	}

	if e.MetadataSource != "" {
		s += " metadata_source=" + logToken(e.MetadataSource)
	}

	if e.Err != nil {
		s += " error=" + fmt.Sprintf("%+v", e.Err)
	}

	return s
}

// LogValue implements [slog.LogValuer]. The value is a group with the keys kind, outcome, service_provider,
// verified, request_id, signing_key_id, subject, name_id_format, session_index, metadata_source and error, of which
// all but kind and outcome are left out when they have no value. The error is the group that StatusError.LogValue returns.
func (e Event) LogValue() slog.Value {
	attrs := []slog.Attr{
		slog.String("kind", string(e.Kind)),
		slog.String("outcome", string(e.Outcome)),
	}

	if e.ServiceProvider != "" {
		attrs = append(attrs, slog.String("service_provider", e.ServiceProvider), slog.Bool("verified", e.Verified))
	}

	if e.RequestID != "" {
		attrs = append(attrs, slog.String("request_id", e.RequestID))
	}

	if e.SigningKeyID != "" {
		attrs = append(attrs, slog.String("signing_key_id", e.SigningKeyID))
	}

	if e.Subject != "" {
		attrs = append(attrs, slog.String("subject", e.Subject))
	}

	if e.NameIDFormat != "" {
		attrs = append(attrs, slog.String("name_id_format", e.NameIDFormat))
	}

	if e.SessionIndex != "" {
		attrs = append(attrs, slog.String("session_index", e.SessionIndex))
	}

	if e.MetadataSource != "" {
		attrs = append(attrs, slog.String("metadata_source", e.MetadataSource))
	}

	if e.Err != nil {
		attrs = append(attrs, slog.Any("error", e.Err))
	}

	return slog.GroupValue(attrs...)
}

// Fields returns what LogValue does as a map, with the same keys, for a logger that takes the fields of a record
// as one, such as logrus. The error is the map that StatusError.Fields returns. The service provider and what the
// error holds of the request are untrusted text, and are not escaped: the formatter of the logger must do that.
func (e Event) Fields() map[string]any {
	fields := map[string]any{
		"kind":    string(e.Kind),
		"outcome": string(e.Outcome),
	}

	if e.ServiceProvider != "" {
		fields["service_provider"], fields["verified"] = e.ServiceProvider, e.Verified
	}

	if e.RequestID != "" {
		fields["request_id"] = e.RequestID
	}

	if e.SigningKeyID != "" {
		fields["signing_key_id"] = e.SigningKeyID
	}

	if e.Subject != "" {
		fields["subject"] = e.Subject
	}

	if e.NameIDFormat != "" {
		fields["name_id_format"] = e.NameIDFormat
	}

	if e.SessionIndex != "" {
		fields["session_index"] = e.SessionIndex
	}

	if e.MetadataSource != "" {
		fields["metadata_source"] = e.MetadataSource
	}

	if e.Err != nil {
		fields["error"] = e.Err.Fields()
	}

	return fields
}

// SlogObserver is an Observer that logs each event: a success at the level of information, a warning as a warning, and a
// failure as a warning if it is the fault of the other party and as an error if it is the fault of this one. The zero
// value is the Observer that is used when none is set.
type SlogObserver struct {
	// Logger is what the events are logged with. If it is nil that is [slog.Default], as it is at the time.
	Logger *slog.Logger
}

// StartOperation implements Observer. It does nothing.
func (o SlogObserver) StartOperation(ctx context.Context, _ Operation) (context.Context, func(OperationResult)) {
	return ctx, func(OperationResult) {}
}

// Observe implements Observer.
func (o SlogObserver) Observe(ctx context.Context, event Event) {
	logger := o.Logger
	if logger == nil {
		logger = slog.Default()
	}

	level := slog.LevelInfo

	switch {
	case event.Outcome == OutcomeFailure && event.Err != nil && event.Err.HTTPStatus() >= http.StatusInternalServerError:
		level = slog.LevelError
	case event.Outcome != OutcomeSuccess:
		level = slog.LevelWarn
	}

	logger.LogAttrs(ctx, level, "saml "+string(event.Kind)+" "+string(event.Outcome), slog.Any("saml", event))
}

// operationContextKey is the key of the operationState in the context of an operation.
type operationContextKey struct{}

// operationState keeps the event that an operation completes with for its OperationResult.
type operationState struct {
	kind EventKind

	mu    sync.Mutex
	event *Event

	// otherwise is the kind of event that the operation completes with if there is none of kind, or empty.
	otherwise EventKind
}

// completesOtherwise makes the first event of the kind the one that the operation of ctx completes with, if there is one and
// it has no event of its own kind.
func completesOtherwise(ctx context.Context, kind EventKind) {
	if state, ok := ctx.Value(operationContextKey{}).(*operationState); ok {
		state.mu.Lock()
		defer state.mu.Unlock()

		state.otherwise = kind
	}
}

// observed keeps event if it is one that the operation completes with. A later one of the kind of the operation replaces it.
func (s *operationState) observed(event Event) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if event.Kind == s.kind || (event.Kind == s.otherwise && s.event == nil) {
		s.event = &event
	}
}

// result returns the result of the operation, whose function returned err, or panicked.
func (s *operationState) result(err error, panicked bool) OperationResult {
	s.mu.Lock()
	defer s.mu.Unlock()

	result := OperationResult{Event: s.event, Err: err}

	if s.event != nil {
		result.Outcome, result.Err = s.event.Outcome, nil

		if s.event.Err != nil {
			result.Err = s.event.Err
		}
	} else if err != nil {
		result.Outcome = OutcomeFailure
	}

	if panicked {
		result.Outcome, result.Err = OutcomeFailure, ErrOperationPanicked
	}

	return result
}

// operate does the operation with the function do, and tells observer, or the default one if it is nil, that it starts and
// how it ends. The error is that of do, which is only reported if there is no event that says how the operation ended. A
// panic is reported and not recovered.
func operate(ctx context.Context, observer Observer, operation Operation, do func(ctx context.Context) error) error {
	if observer == nil {
		observer = SlogObserver{}
	}

	state := &operationState{kind: operation.Kind}

	ctx, end := observer.StartOperation(context.WithValue(ctx, operationContextKey{}, state), operation)

	var err error

	panicked := true

	defer func() { end(state.result(err, panicked)) }()

	err = do(ctx)
	panicked = false

	return err
}

// observe gives event to observer, or to the default one if it is nil, with the time of clock if it has none.
func observe(ctx context.Context, observer Observer, clock Clock, event Event) {
	if observer == nil {
		observer = SlogObserver{}
	}

	if ctx == nil {
		ctx = context.Background()
	}

	if event.Time.IsZero() {
		event.Time = timeutil.Now(clock)
	}

	if state, ok := ctx.Value(operationContextKey{}).(*operationState); ok {
		state.observed(event)
	}

	observer.Observe(ctx, event)
}

// RecordingObserver is an Observer that keeps the events it is given, for tests. The zero value is ready to
// use, and it is safe for concurrent use.
type RecordingObserver struct {
	mu     sync.Mutex
	events []Event
}

// StartOperation implements Observer. It does nothing.
func (o *RecordingObserver) StartOperation(ctx context.Context, _ Operation) (context.Context, func(OperationResult)) {
	return ctx, func(OperationResult) {}
}

// Observe implements Observer.
func (o *RecordingObserver) Observe(_ context.Context, event Event) {
	o.mu.Lock()
	defer o.mu.Unlock()

	o.events = append(o.events, event)
}

// Events returns a copy of the events that were observed, in order.
func (o *RecordingObserver) Events() []Event {
	o.mu.Lock()
	defer o.mu.Unlock()

	return append([]Event(nil), o.events...)
}

// Reset forgets the events that were observed.
func (o *RecordingObserver) Reset() {
	o.mu.Lock()
	defer o.mu.Unlock()

	o.events = nil
}

// requestState is what is established of a request when it is answered or fails. It decides how a failure is
// reported, and says who an Event is about.
type requestState struct {
	// serviceProvider is the entity ID of the requester: that of its metadata once it is established, and until
	// then the Issuer of the message.
	serviceProvider string

	// verified is whether the requester is established, as Event.Verified describes.
	verified bool

	// requestID is the ID of the request if it can be used as an InResponseTo, and otherwise empty.
	requestID string

	// signingKeyID is the ID of the key that the answer was signed with, once it was.
	signingKeyID string

	// subject, nameIDFormat and sessionIndex are what Event describes, for a request for an assertion.
	subject      string
	nameIDFormat string
	sessionIndex string

	// respondable is whether a failure may be reported with everything the error has to say: on the front
	// channel and for the Enhanced Client or Proxy profile, that the endpoint for the response was chosen from
	// the metadata of the service provider, without which no SAML response is sent at all; on the SOAP
	// binding, where the response goes back on the connection of the request, that the requester was
	// authenticated, without which the response has the status codes of the error and nothing else.
	respondable bool
}

// event returns the event of the kind for a request in this state: a success if err is nil, and otherwise a
// failure with err.
func (s requestState) event(kind EventKind, err error) Event {
	event := Event{
		Kind:            kind,
		Outcome:         OutcomeSuccess,
		ServiceProvider: s.serviceProvider,
		Verified:        s.verified,
		RequestID:       s.requestID,
		SigningKeyID:    s.signingKeyID,
	}

	// Only the events of a request for an assertion say who it is for. A warning about the same request, such as of
	// EventStore or EventStatusDetail, doesn't.
	assertion := kind == EventSSO || kind == EventIDPInitiatedSSO || kind == EventECP
	if assertion {
		event.Subject = s.subject
	}

	// Until the requester is established its entity ID is the Issuer of the message, which anyone can make as long
	// as the request allows.
	if !s.verified {
		event.ServiceProvider = untrustedValue(event.ServiceProvider)
	}

	if err != nil {
		event.Outcome, event.Err = OutcomeFailure, ToStatusError(err)
	} else if assertion {
		event.NameIDFormat, event.SessionIndex = s.nameIDFormat, s.sessionIndex
	}

	return event
}

// warning returns the event of the kind for something that went wrong for a request in this state without
// failing it.
func (s requestState) warning(kind EventKind, err error) Event {
	event := s.event(kind, err)
	event.Outcome = OutcomeWarning

	return event
}

// operate does an operation of the kind with the function do, as the function operate does, which is given r with the context
// to do it with.
func (idp *IdentityProvider) operate(r *http.Request, kind EventKind, do func(r *http.Request) error) error {
	return operate(r.Context(), idp.Config.GetObserver(r.Context()), Operation{Kind: kind}, func(ctx context.Context) error {
		return do(r.WithContext(ctx))
	})
}

// serve is operate for a handler, which has no error to return.
func (idp *IdentityProvider) serve(w http.ResponseWriter, r *http.Request, kind EventKind, handler http.HandlerFunc) {
	_ = idp.operate(r, kind, func(r *http.Request) error {
		handler(w, r)

		return nil
	})
}

// observe gives event to the Observer of the identity provider.
func (idp *IdentityProvider) observe(r *http.Request, event Event) {
	observe(requestContext(r), idp.Config.GetObserver(requestContext(r)), idp.Config.GetClock(requestContext(r)), event)
}

// ErrorStatus returns the Status that reports err to a party that is established, for an application that
// answers a request with its own handler: the status codes, the StatusMessage and the StatusDetail of the
// StatusError that ToStatusError finds in err or makes of it, and its debug message if ExposeDebug is set. It
// must not be used for a request whose requester is not established, as IdpAuthnRequest.Respondable describes.
//
// An error that Validate would refuse is still encoded: a top-level code that an error may not have becomes
// Responder, a second-level code that is not an absolute URI is left out, and so is a child of the
// StatusDetail that is not in a namespace of its own, which the Observer is told of.
func (idp *IdentityProvider) ErrorStatus(r *http.Request, err error) Status {
	return idp.status(r, err, requestState{respondable: true})
}

// status is the one place where an error becomes the Status of a response, for every profile. A request that
// is not respondable only gets the status codes, as requestState describes.
func (idp *IdentityProvider) status(r *http.Request, err error, state requestState) Status {
	status, refused := ToStatusError(err).status(state.respondable, idp.Config.GetExposeDebug(requestContext(r)))

	for _, reason := range refused {
		idp.observe(r, state.warning(EventStatusDetail, ErrServerError.WithDebugError(reason)))
	}

	return status
}

// writeHTTPError answers a request that failed and can't be answered with a SAML response, with the
// HTTPErrorHandler or else with the HTTP status of the error and its text.
func (idp *IdentityProvider) writeHTTPError(w http.ResponseWriter, r *http.Request, err error) {
	e := ToStatusError(err)

	if idp.Config.GetHTTPErrorHandler(requestContext(r)) != nil {
		idp.Config.GetHTTPErrorHandler(requestContext(r))(w, r, e)

		return
	}

	http.Error(w, http.StatusText(e.HTTPStatus()), e.HTTPStatus())
}
