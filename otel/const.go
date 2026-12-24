// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlotel

import "go.opentelemetry.io/otel/attribute"

// ScopeName is the name of the instrumentation scope of the spans and metrics of this package.
const ScopeName = "authelia.com/provider/saml/otel"

// The names of the metrics.
const (
	// MetricOperationDuration is the name of the histogram of the duration of operations.
	MetricOperationDuration = "saml.operation.duration"

	// MetricEvents is the name of the counter of the events that a saml.Observer is given.
	MetricEvents = "saml.events"
)

// The attributes of the spans and metrics, besides the 'error.type' of the semantic conventions.
const (
	// AttributeOperation is the saml.EventKind of the operation.
	AttributeOperation = attribute.Key("saml.operation")

	// AttributeEvent is the saml.EventKind of the event.
	AttributeEvent = attribute.Key("saml.event")

	// AttributeOutcome is the saml.Outcome of the operation or the event. An operation that reports none doesn't have it.
	AttributeOutcome = attribute.Key("saml.outcome")

	// AttributeServiceProvider is the entity ID of the service provider. Unless AttributeServiceProviderVerified is true,
	// it is untrusted text.
	AttributeServiceProvider = attribute.Key("saml.service_provider")

	// AttributeServiceProviderVerified is true when the message was authenticated as one of the service provider.
	AttributeServiceProviderVerified = attribute.Key("saml.service_provider.verified")

	// AttributeRequestID is the ID of the message that the event is about.
	AttributeRequestID = attribute.Key("saml.request.id")

	// AttributeSigningKeyID is the ID of the key that the answer was signed with.
	AttributeSigningKeyID = attribute.Key("saml.signing_key.id")

	// AttributeNameIDFormat is the format of the NameID of the assertion that was issued.
	AttributeNameIDFormat = attribute.Key("saml.name_id.format")

	// AttributeMetadataSource is the source of metadata that was refreshed.
	AttributeMetadataSource = attribute.Key("saml.metadata.source")

	// AttributeErrorDescription is the StatusMessage of an error, which is constant text.
	AttributeErrorDescription = attribute.Key("saml.error.description")

	// AttributeErrorStatusCode is the HTTP status code of an error, which it is only answered with when it isn't answered
	// with a SAML response.
	AttributeErrorStatusCode = attribute.Key("saml.error.status_code")

	// AttributeErrorDebug is the debug message and the cause of an error, which are only recorded with WithErrorDebug.
	AttributeErrorDebug = attribute.Key("saml.error.debug")
)

const (
	other = "_OTHER"

	errorTypePanic    = "panic"
	errorTypeCanceled = "canceled"
	errorTypeTimeout  = "timeout"

	// spanPrefix is before the kind in the name of a span, and in that of the event of a span.
	spanPrefix = "saml."

	maxValueLength       = 256
	maxDescriptionLength = 1024
)

// durationBuckets are the bucket boundaries the semantic conventions recommend for the duration of an HTTP request.
var durationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10}
