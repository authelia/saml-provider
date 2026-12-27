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
)

// Observer follows everything that this package does for a request and would otherwise have logged. It is told when an
// operation starts and ends, for a trace of it and its duration, and of what came of it. It is the audit trail of an
// identity provider, as it receives one Event for each operation that completes, whether it succeeds or fails, and it
// receives the warnings: what went wrong without failing the operation.
//
// The methods are called on the goroutine that does the work, before a handler returns, so they must not block for
// long. They may be called concurrently. Use Observers for more than one Observer, and ObserverFunc for one that only
// needs the events. Package [authelia.com/provider/saml/otel] has one for OpenTelemetry.
//
// ASVS v5.0.0-16.3.1, v5.0.0-16.3.2, v5.0.0-16.3.3: authentication operations, refused requests and attempts to bypass
// a control must be logged. An Event is given for each operation that completes, whether it succeeds or fails, but none
// for those of a service provider.
type Observer interface {
	// StartOperation is called when an operation starts, with the context of its HTTP request, or that of the refresh
	// of metadata. Everything that is done for the operation is then done with the context it returns, which must be
	// derived from ctx: it is the one that Observe, the storage, the configuration and every provider and hook of the
	// application are given, and that messages are sent to other parties with.
	//
	// The function it returns is called exactly once, with the result, when the operation ends, and must not be nil.
	// The Event that the operation completes with, if there is one, is observed before that.
	//
	// An operation that the application puts together itself, from functions such as samlidp.NewAuthnRequest, is not
	// started, but its events are still observed.
	StartOperation(ctx context.Context, operation Operation) (context.Context, func(OperationResult))

	// Observe receives the event. The ctx is the one that StartOperation returned for the operation that the event
	// belongs to, or one derived from it, so that it can be related to the operation and to what the application knows
	// of the request. It is the background context for an event that belongs to neither.
	Observe(ctx context.Context, event Event)
}

// Operation is what an Observer is told of an operation when it starts, which is before anything of the request is
// read.
type Operation struct {
	// Kind is the kind of the Event that the operation completes with. It is EventLogout for every request at ServeSLO,
	// including one with the LogoutResponse of a session participant, as OperationResult.Event describes.
	Kind EventKind

	// MetadataSource is Event.MetadataSource, for an EventMetadataRefresh, and is otherwise empty.
	MetadataSource string
}

// OperationResult is what an Observer is told of an operation when it ends.
type OperationResult struct {
	// Event is the event that the operation completed with, which Observe has been given, or nil if there is none. That
	// is so for an operation that leaves the answer to the application, such as with a login form of the
	// SessionProvider, for one whose Kind is only reported when it fails, and for a logout that goes on with the next
	// session participant.
	//
	// It has the Kind of the Operation, but for a request at ServeSLO with the LogoutResponse of a session participant.
	// That completes with the EventLogoutPropagation of the response, unless it completes the logout as well.
	Event *Event

	// Outcome is that of the Event. Without one it is OutcomeFailure if there is an Err, and otherwise empty.
	Outcome Outcome

	// Err is the reason for an OutcomeFailure or an OutcomeWarning: the Err of the Event, or without one the error that
	// a function such as StartLogout or Refresh returned to the application. It is ErrOperationPanicked if the
	// operation panicked, whatever the Event. It may hold untrusted text and personal data.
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

// StartOperation implements Observer. Each is given the context that the one before it returned, and they are told of
// the end in the opposite order.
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

// The operations. An identity provider reports one event of these kinds for each request that it has finished
// with: OutcomeSuccess when it was answered as asked, OutcomeFailure with the error otherwise, and
// OutcomeWarning when it was answered with less than was asked, as a partial logout is. A request that is
// handed to the SessionProvider, such as to show a login form, is not finished and reports nothing.
const (
	// EventSSO is an AuthnRequest at ServeSSO.
	EventSSO EventKind = "sso"

	// EventIDPInitiatedSSO is a response without a request, from ServeIDPInitiated.
	EventIDPInitiatedSSO EventKind = "idp_initiated_sso"

	// EventECP is an AuthnRequest at ServeECP.
	EventECP EventKind = "ecp"

	// EventLogout is a LogoutRequest of a service provider, at ServeSLO or ServeSOAPLogout, and a logout that
	// the identity provider started with StartLogout, once it has ended.
	EventLogout EventKind = "logout"

	// EventLogoutPropagation is the logout of one session participant during a logout: its LogoutResponse at ServeSLO,
	// or the exchange with it over SOAP. The samlsp.Provider is the participant.
	EventLogoutPropagation EventKind = "logout_propagation"

	// EventArtifactResolve is an ArtifactResolve at ServeArtifactResolution. An artifact that is not resolved is
	// answered with success and no message, and is reported as OutcomeWarning with the reason.
	EventArtifactResolve EventKind = "artifact_resolve"

	// EventAttributeQuery is an AttributeQuery at ServeAttributeQuery.
	EventAttributeQuery EventKind = "attribute_query"

	// EventAuthnQuery is an AuthnQuery at ServeAuthnQuery.
	EventAuthnQuery EventKind = "authn_query"

	// EventAssertionIDRequest is an AssertionIDRequest at ServeAssertionIDRequest.
	EventAssertionIDRequest EventKind = "assertion_id_request"

	// EventAssertionURI is a request for an assertion by its ID at ServeAssertionURI, on the SAML URI binding.
	EventAssertionURI EventKind = "assertion_uri"

	// EventNameIDManagement is a ManageNameIDRequest at ServeManageNameID or ServeSOAPManageNameID.
	EventNameIDManagement EventKind = "name_id_management"

	// EventNameIDMapping is a NameIDMappingRequest at ServeNameIDMapping.
	EventNameIDMapping EventKind = "name_id_mapping"

	// EventMetadata is a request for the metadata of the identity provider at ServeMetadata, which is only
	// reported when it fails.
	EventMetadata EventKind = "metadata"

	// EventMetadataRefresh is a refresh of a source of a samlidp.ServiceProviderMetadataResolver or of an
	// samlsp.IdentityProviderMetadataResolver, or a request of a samlidp.ServiceProviderMetadataQuery, which is only
	// reported when it fails.
	EventMetadataRefresh EventKind = "metadata_refresh"
)

// The things that go wrong within an operation without failing it. They are reported with OutcomeWarning.
const (
	// EventAlgorithmFallback is a signature or an encryption for which no algorithm was negotiated with the
	// service provider, so that a default was used.
	EventAlgorithmFallback EventKind = "algorithm_fallback"

	// EventSessionTermination is a session that the SessionProvider could not end during a logout.
	EventSessionTermination EventKind = "session_termination"

	// EventAttributeRelease is an attribute, or a subject identifier, that was left out of an assertion.
	EventAttributeRelease EventKind = "attribute_release"

	// EventPrincipalUnidentified is a request whose principal could not be identified, such as one with an
	// EncryptedID that can't be decrypted, which is answered like one that names nobody.
	EventPrincipalUnidentified EventKind = "principal_unidentified"

	// EventStore is a failure to save or delete something that the operation could do without: a stored
	// artifact or assertion, the state of a logout, or what a provider knows of a NameID.
	EventStore EventKind = "store"

	// EventMetadataExpired is a service provider whose metadata the ServiceProviderProvider returned although
	// it has expired, which is then unknown.
	EventMetadataExpired EventKind = "metadata_expired"

	// EventMetadataMismatch is a service provider for which the ServiceProviderProvider returned the metadata of
	// an entity with another entity ID, which is then unknown.
	EventMetadataMismatch EventKind = "metadata_mismatch"

	// EventStatusDetail is a child of the StatusDetail of an error that was left out of the response, as
	// StatusError.WithStatusDetail describes.
	EventStatusDetail EventKind = "status_detail"

	// EventLogoutContext is a service provider that started a logout which could not be answered in the context that
	// samlidp.Config.LogoutContext derives for it, as the identity provider has another entity ID there than the one it
	// asked, and which is answered in the context of the request instead.
	EventLogoutContext EventKind = "logout_context"
)

// Outcome is how what an Event reports ended.
type Outcome string

const (
	// OutcomeSuccess is an operation that did what was asked.
	OutcomeSuccess Outcome = "success"

	// OutcomeWarning is an operation that did less than was asked, or something that went wrong without
	// failing an operation.
	OutcomeWarning Outcome = "warning"

	// OutcomeFailure is an operation that failed.
	OutcomeFailure Outcome = "failure"
)

// Event is what an Observer is told.
//
// ASVS v5.0.0-16.2.1: a log entry must say when, where, who and what, which the fields of the event do for the
// operation, the service provider and the principal.
type Event struct {
	// Kind is what the event is about.
	Kind EventKind

	// Outcome is how it ended.
	Outcome Outcome

	// Err is the reason for an OutcomeFailure or an OutcomeWarning, and nil for an OutcomeSuccess.
	Err *StatusError

	// samlsp.Provider is the entity ID of the service provider that the event concerns, if any is known. Unless
	// Verified, it is the Issuer of a message that was not authenticated, which is untrusted text.
	ServiceProvider string

	// Verified is whether the message that the event is about was authenticated as one of samlsp.Provider: its
	// signature was verified with a key in the metadata of that service provider. It is also true when the identity
	// provider itself chose the service provider, as for ServeIDPInitiated and for a session participant of a logout.
	// It is false for an AuthnRequest that is not signed, even once the service provider is found and the response goes
	// to an endpoint of its metadata, as anybody can send one.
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
	// names it: the URL, without its password, or the file of a source of a samlidp.ServiceProviderMetadataResolver or
	// of an samlsp.IdentityProviderMetadataResolver, or the base URL of the responder of a
	// samlidp.ServiceProviderMetadataQuery, so that failures can be counted per source. It is empty for every other
	// kind of event. samlsp.Provider is then the service provider whose metadata was asked for, which is untrusted
	// text, for a samlidp.ServiceProviderMetadataQuery, and for a samlidp.ServiceProviderMetadataResolver the one
	// service provider that the source had when it was last loaded, if it had exactly one, which is Verified as it came
	// from metadata that was. It is empty otherwise.
	MetadataSource string

	// Time is when the event happened.
	Time time.Time
}

// String returns the event on one line, as %+v prints it.
//
// ASVS v5.0.0-16.4.1: log data must be encoded to prevent log injection. Each value that can hold untrusted text is
// quoted if it has any character that is not plain in a log line.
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

// LogValue implements [slog.LogValuer]. The value is a group with the keys kind, outcome, service_provider, verified,
// request_id, signing_key_id, subject, name_id_format, session_index, metadata_source and error, of which all but kind
// and outcome are left out when they have no value. The error is the group that StatusError.LogValue returns.
//
// ASVS v5.0.0-16.2.5: sensitive data may only be logged as its protection level allows. The value of the NameID, the
// attributes and the messages are not fields of an event, so they are not logged with it.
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

// SlogObserver is an Observer that logs each event: a success at the level of information, a warning as a warning, and
// a failure as a warning if it is the fault of the other party and as an error if it is the fault of this one. The zero
// value is the Observer that is used when none is set.
//
// ASVS v5.0.0-16.3.1: successful and unsuccessful authentication operations must be logged, which this does when no
// Observer is set.
//
// DEFAULT MISS ASVS v5.0.0-16.2.2: a timestamp must be in UTC or have a time zone offset. Until the application sets
// another default, that of package slog writes the local time without one, and the Time of the event is not logged. Set
// Logger to one with a handler of slog, which writes the offset.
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

	// ASVS v5.0.0-16.3.4: unexpected errors must be logged, and are told apart from a refused request by their level.
	switch {
	case event.Outcome == OutcomeFailure && event.Err != nil && event.Err.HTTPStatus() >= http.StatusInternalServerError:
		level = slog.LevelError
	case event.Outcome != OutcomeSuccess:
		level = slog.LevelWarn
	}

	logger.LogAttrs(ctx, level, "saml "+string(event.Kind)+" "+string(event.Outcome), slog.Any("saml", event))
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
