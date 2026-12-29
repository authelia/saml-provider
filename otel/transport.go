// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlotel

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync/atomic"

	"github.com/go-resilient/resilient"
	resilientotel "github.com/go-resilient/resilient/otel"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	"go.opentelemetry.io/otel/trace"

	"authelia.com/provider/saml"
)

// HTTPClient returns a copy of client, whose transport is instrumented as Transport does. Neither client nor its transport
// is changed, and the copy uses the connections of client. If client is nil it returns one that only connects to public
// addresses, as [saml.PublicTransport] describes, and that has no timeout of its own. Package samlidp then uses its default
// timeout, but package samlsp has none for a client that is set, so a client for that, or for anything else, should be
// given with a timeout.
func (i *Instrumentation) HTTPClient(client *http.Client) *http.Client {
	instrumented := &http.Client{Transport: saml.PublicTransport()}

	if client != nil {
		*instrumented = *client
	}

	instrumented.Transport = i.Transport(instrumented.Transport)

	return instrumented
}

// Transport returns a transport which sends each request with base, or [http.DefaultTransport] when it is nil, within a
// span. A transport which is already instrumented is returned as it is.
func (i *Instrumentation) Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}

	if _, ok := base.(*transport); ok {
		return base
	}

	// The zero value of the other fields has no time limit, no limit on the size of a response and no retry, as those are up
	// to the client the transport is for.
	client := &resilient.Client{
		HTTPClient:   &http.Client{Transport: &attemptTransport{base: base}},
		CheckRetry:   func(context.Context, *http.Response, error) (bool, error) { return false, nil },
		ErrorHandler: resilient.PassthroughErrorHandler,
	}

	resilientotel.Instrument(
		resilientotel.WithTracerProvider(i.tracerProvider),
		resilientotel.WithMeterProvider(i.meterProvider),
		resilientotel.WithPropagator(i.propagator),
	)(client)

	return &transport{next: &resilient.RoundTripper{Client: client}}
}

type callerSpanKey struct{}

// transport sends a request with an instrumented resilient.Client.
type transport struct {
	next *resilient.RoundTripper
}

// RoundTrip implements [http.RoundTripper].
func (t *transport) RoundTrip(r *http.Request) (*http.Response, error) {
	sent := r.WithContext(context.WithValue(r.Context(), callerSpanKey{}, trace.SpanFromContext(r.Context())))

	// A body that can't be read again would be read into memory to be able to, which it doesn't have to be as there is no
	// retry.
	if r.Body != nil && r.Body != http.NoBody && r.GetBody == nil {
		body := &streamedBody{body: r.Body}
		defer body.closeUnused()

		sent.Body, sent.GetBody = io.NopCloser(nil), body.get
	}

	response, err := t.next.RoundTrip(sent)
	if response != nil {
		response.Request = r
	}

	return response, err
}

// CloseIdleConnections closes the idle connections of the transport, which [http.Client.CloseIdleConnections] calls.
func (t *transport) CloseIdleConnections() {
	t.next.CloseIdleConnections()
}

// streamedBody gives the body of a request to the one attempt that is made to send it.
type streamedBody struct {
	body io.ReadCloser
	used atomic.Bool
}

func (b *streamedBody) get() (io.ReadCloser, error) {
	if b.used.Swap(true) {
		return nil, errors.New("the body of the request can only be sent once")
	}

	return b.body, nil
}

// closeUnused closes the body if there was no attempt, as a transport must always close it.
func (b *streamedBody) closeUnused() {
	if !b.used.Swap(true) {
		_ = b.body.Close()
	}
}

// attemptTransport removes the query of the URL from the span of a request, as a URL can carry credentials there and the
// instrumentation of resilient only redacts the parameters it knows.
type attemptTransport struct {
	base http.RoundTripper
}

// RoundTrip implements [http.RoundTripper].
func (t *attemptTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	// A redirect to another origin has no span of its own, so the span is the one the client was called with.
	if span := trace.SpanFromContext(r.Context()); span != r.Context().Value(callerSpanKey{}) {
		span.SetAttributes(semconv.URLFull(withoutCredentials(r.URL)))
	}

	return t.base.RoundTrip(r)
}

// CloseIdleConnections closes the idle connections of the base transport.
func (t *attemptTransport) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}
