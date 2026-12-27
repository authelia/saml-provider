// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlotel

import (
	"errors"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	"go.opentelemetry.io/otel/trace"

	"authelia.com/provider/saml"
)

// Option configures New.
type Option func(o *options)

type options struct {
	tracerProvider trace.TracerProvider
	meterProvider  metric.MeterProvider
	propagator     propagation.TextMapPropagator
	errorDebug     bool
}

// WithTracerProvider sets the provider of the tracer. Defaults to the global one.
func WithTracerProvider(provider trace.TracerProvider) Option {
	return func(o *options) {
		if provider != nil {
			o.tracerProvider = provider
		}
	}
}

// WithMeterProvider sets the provider of the meter. Defaults to the global one.
func WithMeterProvider(provider metric.MeterProvider) Option {
	return func(o *options) {
		if provider != nil {
			o.meterProvider = provider
		}
	}
}

// WithPropagator sets the propagator which adds the trace context to the requests of an instrumented HTTP client. By
// default nothing is added, whatever the global propagator is, as those requests are for other parties.
//
// ASVS v5.0.0-14.2.3: data must not be sent to other parties that do not need it. The trace context and baggage are
// not, unless this is used.
func WithPropagator(propagator propagation.TextMapPropagator) Option {
	return func(o *options) {
		if propagator != nil {
			o.propagator = propagator
		}
	}
}

// WithErrorDebug records the debug message and the text of the cause of each error on its span. They are intended for the
// logs, and can hold untrusted text of a request, personal data, or what a storage or another server answered.
func WithErrorDebug() Option {
	return func(o *options) {
		o.errorDebug = true
	}
}

// Instrumentation instruments the parts of an identity provider. It is safe for concurrent use.
type Instrumentation struct {
	options

	tracer     trace.Tracer
	operations metric.Float64Histogram
	events     metric.Int64Counter
}

// New returns an Instrumentation, or an error when the meter refuses an instrument. The global providers can be set later
// than this is called.
func New(opts ...Option) (*Instrumentation, error) {
	i := &Instrumentation{
		tracerProvider: otel.GetTracerProvider(),
		meterProvider:  otel.GetMeterProvider(),
		propagator:     propagation.NewCompositeTextMapPropagator(),
	}

	for _, opt := range opts {
		if opt != nil {
			opt(&i.options)
		}
	}

	i.tracer = i.tracerProvider.Tracer(ScopeName, trace.WithSchemaURL(semconv.SchemaURL))

	meter := i.meterProvider.Meter(ScopeName, metric.WithSchemaURL(semconv.SchemaURL))

	var errs [2]error

	i.operations, errs[0] = meter.Float64Histogram(MetricOperationDuration, metric.WithUnit("s"),
		metric.WithDescription("Duration of SAML operations."), metric.WithExplicitBucketBoundaries(durationBuckets...))
	i.events, errs[1] = meter.Int64Counter(MetricEvents, metric.WithUnit("{event}"),
		metric.WithDescription("Number of events that SAML operations reported."))

	if err := errors.Join(errs[:]...); err != nil {
		return nil, err
	}

	return i, nil
}

// Observer returns the Observer for a samlidp.Config, and for the options of a resolver of metadata. It logs
// nothing: use saml.Observers to keep an observer that does.
func (i *Instrumentation) Observer() saml.Observer {
	return observer{i}
}
