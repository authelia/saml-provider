// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlotel

import (
	"context"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"authelia.com/provider/saml"
)

type observer struct {
	*Instrumentation
}

// operationKey is the key of the kind of the operation in its context.
type operationKey struct{}

// StartOperation implements saml.Observer.
func (o observer) StartOperation(ctx context.Context, operation saml.Operation) (context.Context, func(saml.OperationResult)) {
	attrs := []attribute.KeyValue{AttributeOperation.String(string(operation.Kind))}
	begin := time.Now()

	ctx, span := o.tracer.Start(ctx, spanPrefix+string(operation.Kind), trace.WithTimestamp(begin), trace.WithAttributes(attrs...))

	if operation.MetadataSource != "" {
		span.SetAttributes(AttributeMetadataSource.String(truncate(metadataSource(operation.MetadataSource), maxValueLength)))
	}

	ctx = context.WithValue(ctx, operationKey{}, operation.Kind)

	return ctx, func(result saml.OperationResult) {
		elapsed := time.Since(begin)

		attrs = append(attrs, outcomeAttributes(result.Outcome, result.Err)...)

		// The context has the span, which an exemplar of the histogram refers to.
		o.operations.Record(ctx, elapsed.Seconds(), metric.WithAttributes(attrs...))

		if span.IsRecording() {
			if result.Event != nil {
				span.SetAttributes(eventAttributes(result.Event)...)
			}

			if result.Outcome != "" {
				span.SetAttributes(AttributeOutcome.String(string(result.Outcome)))
			}

			o.recordError(span, result.Outcome, result.Err)
		}

		span.End(trace.WithTimestamp(begin.Add(elapsed)))
	}
}

// Observe implements saml.Observer.
func (o observer) Observe(ctx context.Context, event saml.Event) {
	// A nil *saml.StatusError must not become an error that isn't nil.
	var err error
	if event.Err != nil {
		err = event.Err
	}

	outcome := outcomeAttributes(event.Outcome, err)

	o.events.Add(ctx, 1, metric.WithAttributes(append(outcome[:len(outcome):len(outcome)], AttributeEvent.String(string(event.Kind)))...))

	// The operation ends with the event that it completes with, whose attributes its span then has.
	if kind, ok := ctx.Value(operationKey{}).(saml.EventKind); ok && kind == event.Kind {
		return
	}

	span := trace.SpanFromContext(ctx)
	if !span.IsRecording() {
		return
	}

	attrs := append(eventAttributes(&event), AttributeOutcome.String(string(event.Outcome)))

	if err != nil {
		attrs = append(attrs, o.errorAttributes(err)...)
	}

	span.AddEvent(spanPrefix+string(event.Kind), trace.WithAttributes(attrs...))
}
