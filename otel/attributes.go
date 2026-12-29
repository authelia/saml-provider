// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlotel

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"unicode/utf8"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	"go.opentelemetry.io/otel/trace"

	"authelia.com/provider/saml"
)

// truncate bounds a value that the sender of a message may have chosen, as the SDK does not by default. The result is valid
// UTF-8, which the OTLP exporters require.
//
// ASVS v5.0.0-1.3.3: input that is too long, or has characters that its destination does not accept, must be sanitized
// before it is passed on.
func truncate(value string, length int) string {
	if len(value) > length {
		for length > 0 && !utf8.RuneStart(value[length]) {
			length--
		}

		value = value[:length]
	}

	return strings.ToValidUTF8(value, "\uFFFD")
}

// metadataSource returns the source of metadata without the user information, query and fragment of a URL, which can have
// credentials. The path of a file is left as it is.
//
// ASVS v5.0.0-16.2.5: credentials must not be logged, and a URL can have them in its user information and query.
func metadataSource(source string) string {
	location, err := url.Parse(source)
	if err != nil || location.Host == "" {
		return source
	}

	return withoutCredentials(location)
}

// withoutCredentials returns location without its user information, query and fragment.
func withoutCredentials(location *url.URL) string {
	return (&url.URL{Scheme: location.Scheme, Host: location.Host, Path: location.Path, RawPath: location.RawPath}).String()
}

// eventAttributes returns the attributes of what event says, other than its Kind, Outcome and Err. The Subject and the
// SessionIndex are left out, as they identify the user.
//
// ASVS v5.0.0-14.2.3, v5.0.0-16.2.5: sensitive data must not be sent to those who do not need it, or be logged.
// Telemetry is often sent elsewhere, and is not given what identifies the user.
func eventAttributes(event *saml.Event) []attribute.KeyValue {
	var attrs []attribute.KeyValue

	for _, a := range []struct {
		key   attribute.Key
		value string
	}{
		{AttributeServiceProvider, event.ServiceProvider},
		{AttributeRequestID, event.RequestID},
		{AttributeSigningKeyID, event.SigningKeyID},
		{AttributeNameIDFormat, event.NameIDFormat},
		{AttributeMetadataSource, metadataSource(event.MetadataSource)},
	} {
		if a.value != "" {
			attrs = append(attrs, a.key.String(truncate(a.value, maxValueLength)))
		}
	}

	if event.ServiceProvider != "" {
		attrs = append(attrs, AttributeServiceProviderVerified.Bool(event.Verified))
	}

	return attrs
}

// outcomeAttributes returns the attributes of an outcome for a metric, whose values are all from a small set.
func outcomeAttributes(outcome saml.Outcome, err error) []attribute.KeyValue {
	var attrs []attribute.KeyValue

	if outcome != "" {
		attrs = append(attrs, AttributeOutcome.String(string(outcome)))
	}

	if err != nil {
		attrs = append(attrs, errorTypeAttribute(err))
	}

	return attrs
}

// errorTypeAttribute returns the name of a StatusError, which the package or the application chose, and otherwise one of a
// few constants, so that it can be the attribute of a metric.
func errorTypeAttribute(err error) attribute.KeyValue {
	if errors.Is(err, saml.ErrOperationPanicked) {
		return semconv.ErrorTypeKey.String(errorTypePanic)
	}

	if e, ok := errors.AsType[*saml.StatusError](err); ok && e.ErrorField != "" {
		return semconv.ErrorTypeKey.String(e.ErrorField)
	}

	switch {
	case errors.Is(err, context.Canceled):
		return semconv.ErrorTypeKey.String(errorTypeCanceled)
	case errors.Is(err, context.DeadlineExceeded):
		return semconv.ErrorTypeKey.String(errorTypeTimeout)
	default:
		return semconv.ErrorTypeKey.String(other)
	}
}

func (i *Instrumentation) errorAttributes(err error) []attribute.KeyValue {
	attrs := []attribute.KeyValue{errorTypeAttribute(err)}

	e, ok := errors.AsType[*saml.StatusError](err)
	if ok {
		attrs = append(attrs, AttributeErrorStatusCode.Int(e.HTTPStatus()))

		if e.StatusMessageField != "" {
			attrs = append(attrs, AttributeErrorDescription.String(truncate(e.StatusMessageField, maxDescriptionLength)))
		}
	}

	// ASVS v5.0.0-16.2.5: sensitive data may only be logged as its protection level allows. The debug message can hold
	// personal data, and is left out unless WithErrorDebug is used.
	if !i.errorDebug {
		return attrs
	}

	debug := err.Error()

	if ok {
		debug = e.Debug()

		// The debug message mostly has the text of the cause already.
		if cause := e.Cause(); cause != nil && !strings.Contains(debug, cause.Error()) {
			debug = strings.TrimPrefix(debug+": "+cause.Error(), ": ")
		}
	}

	if debug != "" {
		attrs = append(attrs, AttributeErrorDebug.String(truncate(debug, maxDescriptionLength)))
	}

	return attrs
}

func (i *Instrumentation) recordError(span trace.Span, outcome saml.Outcome, err error) {
	if err == nil {
		return
	}

	span.SetAttributes(i.errorAttributes(err)...)

	if outcome == saml.OutcomeFailure && isServerFailure(err) {
		// The type is a constant. The text of the error is left to WithErrorDebug.
		span.SetStatus(codes.Error, errorTypeAttribute(err).Value.AsString())
	}
}

// isServerFailure reports whether the identity provider failed, rather than refused the request. A request that the client
// gave up on is neither, and nor is one for something that doesn't exist, such as a logout that has expired.
func isServerFailure(err error) bool {
	if errors.Is(err, saml.ErrOperationPanicked) {
		return true
	}

	if errors.Is(err, context.Canceled) {
		return false
	}

	if e, ok := errors.AsType[*saml.StatusError](err); ok {
		return e.HTTPStatus() >= http.StatusInternalServerError
	}

	return !errors.Is(err, os.ErrNotExist)
}
