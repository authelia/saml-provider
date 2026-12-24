// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// Package samlotel instruments an identity provider built with authelia.com/provider/saml with OpenTelemetry. It is a
// module of its own, so an application which does not import it does not depend on OpenTelemetry, and has another name than
// its directory to not be confused with go.opentelemetry.io/otel:
//
//	import samlotel "authelia.com/provider/saml/otel"
//
//	instrumentation, err := samlotel.New()
//
//	config.Observer = saml.Observers{saml.SlogObserver{}, instrumentation.Observer()}
//	config.HTTPClient = instrumentation.HTTPClient(config.HTTPClient)
//
// An Observer replaces the default one, which logs, so [saml.Observers] keeps the log as well. Put an observer whose logger
// adds the trace to each record anywhere in it: the context that every observer is given has the span.
//
// The resolvers of metadata take the same Observer and HTTP client, those that a service provider uses included, and so
// does the HTTPClient of a [saml.ServiceProvider], which has no Observer. Requests to the identity provider are themselves
// for HTTP middleware, such as otelhttp.
//
// # Traces
//
// There is a span for each [saml.Operation], named after its kind, such as 'saml.sso'. It is a child of the span in the
// context of the request, and its context is the one that the storage, the providers and the hooks of the application are
// called with, so the spans of an instrumented database driver are its children. What else is reported during the operation,
// such as a warning or the logout of each session participant, is an event of the span, such as 'saml.logout_propagation'.
// An event outside of an operation is one of the span in the context, if there is one.
//
// The status of a span is only an error when the identity provider failed: the operation panicked, or its error has an HTTP
// status of 500 or more. A request that was refused only has the attributes of the error.
//
// # Metrics
//
//   - saml.operation.duration is a histogram of the duration of each operation in seconds, by saml.operation, saml.outcome
//     and error.type. There is no saml.outcome if the operation reported none, as when the user is sent to a login form.
//   - saml.events is a counter of the events, those that operations complete with included, by saml.event, saml.outcome and
//     error.type.
//
// The entity ID of a service provider, and any other value that the sender of a message chooses, is never an attribute of a
// metric.
//
// # Outbound requests
//
// [Instrumentation.HTTPClient] instruments requests, such as a LogoutRequest over SOAP or one for metadata, with
// github.com/go-resilient/resilient/otel, which adds a span and the http.client.request.duration histogram. The trace
// context and baggage are not sent, as these requests are for other parties, unless [WithPropagator] is used.
//
// # Privacy
//
// The subject, the value of a NameID, the session index, the attributes and the messages are never recorded. The spans have
// the entity ID of the service provider, the ID of the request, and the name and StatusMessage of an error. The debug
// message and the cause of an error can hold anything, so they are only recorded with [WithErrorDebug]. The user
// information, query and fragment of the URL of an outbound request, and of a source of metadata, are removed.
package samlotel
