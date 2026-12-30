// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlotel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlidp"
)

func TestOperation(t *testing.T) {
	testCases := []struct {
		name           string
		expectedErr    error
		have           string
		expectedStatus sdktrace.Status
	}{
		{"Refused", os.ErrNotExist, saml.ErrUnknownServiceProvider.ErrorField, sdktrace.Status{}},
		{"Failed", errors.New(secret), saml.ErrServerError.ErrorField, sdktrace.Status{Code: codes.Error, Description: saml.ErrServerError.ErrorField}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)

			idp := h.identityProvider(func(ctx context.Context) error {
				_, span := h.tracer.Start(ctx, "store")
				span.End()

				return tc.expectedErr
			})

			ctx, caller := h.tracer.Start(t.Context(), "HTTP")
			request := httptest.NewRequest(http.MethodGet, "https://idp.example.com/sso", nil).WithContext(ctx)

			idp.ServeIDPInitiated(httptest.NewRecorder(), request, samlidp.IDPInitiatedRequest{ServiceProviderID: "https://sp.example.com"})
			caller.End()

			require.Equal(t, []string{"store", "saml.idp_initiated_sso", "HTTP"}, h.names())

			spans := h.spans.Ended()
			span := spans[1]
			assert.Equal(t, span.SpanContext().SpanID(), spans[0].Parent().SpanID(), "the storage is called within the span")
			assert.Equal(t, caller.SpanContext().SpanID(), span.Parent().SpanID())
			assert.Equal(t, ScopeName, span.InstrumentationScope().Name)
			assert.Equal(t, tc.expectedStatus, span.Status())
			assert.Empty(t, span.Events(), "the event of the operation is the span")

			attrs := values(span.Attributes())
			assert.Equal(t, "https://sp.example.com", attrs["saml.service_provider"])
			assert.Equal(t, false, attrs["saml.service_provider.verified"])
			assert.Equal(t, tc.have, attrs["error.type"])
			assert.Equal(t, "failure", attrs["saml.outcome"])
			assert.NotContains(t, attrs, "saml.error.debug")

			assert.NotContains(t, fmt.Sprint(attrs), secret)

			assert.Equal(t, map[string]uint64{"error.type=" + tc.have + ",saml.operation=idp_initiated_sso,saml.outcome=failure": 1}, h.points(MetricOperationDuration))
			assert.Equal(t, map[string]uint64{"error.type=" + tc.have + ",saml.event=idp_initiated_sso,saml.outcome=failure": 1}, h.points(MetricEvents))
		})
	}
}

func TestPanic(t *testing.T) {
	h := newHarness(t)

	idp := h.identityProvider(func(context.Context) error { panic(secret) })

	assert.PanicsWithValue(t, secret, func() {
		idp.ServeIDPInitiated(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://idp.example.com/sso", nil), samlidp.IDPInitiatedRequest{})
	})

	require.Equal(t, []string{"saml.idp_initiated_sso"}, h.names())
	assert.Equal(t, sdktrace.Status{Code: codes.Error, Description: "panic"}, h.spans.Ended()[0].Status())
	assert.Equal(t, map[string]uint64{"error.type=panic,saml.operation=idp_initiated_sso,saml.outcome=failure": 1}, h.points(MetricOperationDuration))
}

func TestObserverRecords(t *testing.T) {
	h := newHarness(t)
	o := h.Observer()

	ctx, end := o.StartOperation(t.Context(), saml.Operation{Kind: saml.EventSSO})

	o.Observe(ctx, saml.Event{
		Kind: saml.EventStore, Outcome: saml.OutcomeWarning, ServiceProvider: "https://sp.example.com", Verified: true,
		Err: saml.ErrServerError.WithDebug(secret).WithWrap(errors.New(secret)),
	})

	event := saml.Event{
		Kind: saml.EventSSO, Outcome: saml.OutcomeSuccess, ServiceProvider: strings.Repeat("é", 200) + "\xff", RequestID: "id-1", SigningKeyID: "key-1",
		Subject: secret, SessionIndex: secret, NameIDFormat: string(saml.PersistentNameIDFormat),
	}
	o.Observe(ctx, event)
	end(saml.OperationResult{Event: &event, Outcome: event.Outcome})

	span := h.spans.Ended()[0]
	assert.Equal(t, map[string]any{
		"saml.operation": "sso", "saml.outcome": "success", "saml.service_provider": strings.Repeat("é", 128), "saml.service_provider.verified": false,
		"saml.request.id": "id-1", "saml.signing_key.id": "key-1", "saml.name_id.format": string(saml.PersistentNameIDFormat),
	}, values(span.Attributes()), "neither the subject nor the session is recorded")

	require.Len(t, span.Events(), 1)
	assert.Equal(t, "saml.store", span.Events()[0].Name)

	attrs := values(span.Events()[0].Attributes)
	assert.Equal(t, "warning", attrs["saml.outcome"])
	assert.Equal(t, "https://sp.example.com", attrs["saml.service_provider"])
	assert.Equal(t, saml.ErrServerError.ErrorField, attrs["error.type"])
	assert.NotContains(t, attrs, "saml.error.debug")

	assert.Equal(t, map[string]uint64{"saml.operation=sso,saml.outcome=success": 1}, h.points(MetricOperationDuration))
	assert.Equal(t, map[string]uint64{
		"saml.event=sso,saml.outcome=success":                                                     1,
		"error.type=" + saml.ErrServerError.ErrorField + ",saml.event=store,saml.outcome=warning": 1,
	}, h.points(MetricEvents))
}

func TestObserverWithoutOperationOrOutcome(t *testing.T) {
	h := newHarness(t)

	ctx, span := h.tracer.Start(t.Context(), "caller")
	h.Observer().Observe(ctx, saml.Event{Kind: saml.EventSSO, Outcome: saml.OutcomeSuccess})
	span.End()

	h.Observer().Observe(context.Background(), saml.Event{Kind: saml.EventSSO, Outcome: saml.OutcomeSuccess})

	require.Len(t, h.spans.Ended(), 1)
	assert.Equal(t, "saml.sso", h.spans.Ended()[0].Events()[0].Name)
	assert.Equal(t, map[string]uint64{"saml.event=sso,saml.outcome=success": 2}, h.points(MetricEvents))

	_, end := h.Observer().StartOperation(t.Context(), saml.Operation{Kind: saml.EventMetadataRefresh, MetadataSource: "https://sp.example.com/metadata"})
	end(saml.OperationResult{})

	assert.Equal(t, map[string]any{"saml.operation": "metadata_refresh", "saml.metadata.source": "https://sp.example.com/metadata"}, values(h.spans.Ended()[1].Attributes()))
	assert.Equal(t, map[string]uint64{"saml.operation=metadata_refresh": 1}, h.points(MetricOperationDuration))
}

func TestErrors(t *testing.T) {
	cause := errors.New(secret)

	testCases := []struct {
		name              string
		expectedErr       error
		haveOutcome       saml.Outcome
		expectedErrorType string
		expectedFailed    bool
		expectedDebug     any
	}{
		{"Refused", saml.ErrRequestDenied.WithDebug("debug").WithWrap(cause), saml.OutcomeFailure, saml.ErrRequestDenied.ErrorField, false, "debug: " + secret},
		{"DebugHasCause", saml.ErrServerError.WithDebugError(cause), saml.OutcomeFailure, saml.ErrServerError.ErrorField, true, secret},
		{"OnlyACause", saml.ErrServerError.WithWrap(cause), saml.OutcomeFailure, saml.ErrServerError.ErrorField, true, secret},
		{"NoDebug", saml.ErrServerError, saml.OutcomeFailure, saml.ErrServerError.ErrorField, true, nil},
		{"Warning", saml.ErrServerError, saml.OutcomeWarning, saml.ErrServerError.ErrorField, false, nil},
		{"CanceledWrapped", saml.ErrServerError.WithWrap(context.Canceled), saml.OutcomeFailure, saml.ErrServerError.ErrorField, false, "context canceled"},
		{"Canceled", context.Canceled, saml.OutcomeFailure, "canceled", false, "context canceled"},
		{"Timeout", context.DeadlineExceeded, saml.OutcomeFailure, "timeout", true, "context deadline exceeded"},
		{"NotFound", os.ErrNotExist, saml.OutcomeFailure, "_OTHER", false, "file does not exist"},
		{"Other", cause, saml.OutcomeFailure, "_OTHER", true, secret},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, WithErrorDebug())

			_, end := h.Observer().StartOperation(t.Context(), saml.Operation{Kind: saml.EventLogout})
			end(saml.OperationResult{Outcome: tc.haveOutcome, Err: tc.expectedErr})

			span := h.spans.Ended()[0]
			attrs := values(span.Attributes())
			assert.Equal(t, tc.expectedErrorType, attrs["error.type"])
			assert.Equal(t, tc.expectedDebug, attrs["saml.error.debug"])

			want := sdktrace.Status{}
			if tc.expectedFailed {
				want = sdktrace.Status{Code: codes.Error, Description: tc.expectedErrorType}
			}

			assert.Equal(t, want, span.Status())

			for point := range h.points(MetricOperationDuration) {
				assert.NotContains(t, point, secret)
			}
		})
	}
}

func TestMetadataRefresh(t *testing.T) {
	var traceparent string

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		traceparent = r.Header.Get("Traceparent")

		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)

	h := newHarness(t)

	resolver, err := samlidp.NewServiceProviderMetadataResolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources:    []saml.MetadataSource{{URL: server.URL + "/metadata?token=" + secret, AllowUnsigned: true}},
		Observer:   h.Observer(),
		HTTPClient: h.HTTPClient(server.Client()),
	})
	require.NoError(t, err)
	require.Error(t, resolver.Refresh(t.Context()))

	require.Equal(t, []string{"GET", "saml.metadata_refresh"}, h.names())

	spans := h.spans.Ended()
	assert.Equal(t, spans[1].SpanContext().SpanID(), spans[0].Parent().SpanID())
	assert.Equal(t, server.URL+"/metadata", values(spans[0].Attributes())["url.full"])
	assert.Equal(t, server.URL+"/metadata", values(spans[1].Attributes())["saml.metadata.source"])
	assert.Equal(t, codes.Error, spans[1].Status().Code)

	source := "https://user:" + secret + "@example.com/metadata?token=" + secret + "#" + secret

	ctx, end := h.Observer().StartOperation(t.Context(), saml.Operation{Kind: saml.EventSSO})
	h.Observer().Observe(ctx, saml.Event{Kind: saml.EventMetadataRefresh, Outcome: saml.OutcomeFailure, MetadataSource: source})
	end(saml.OperationResult{Event: &saml.Event{MetadataSource: source}})

	span := h.spans.Ended()[2]
	require.Len(t, span.Events(), 1)
	assert.Equal(t, "https://example.com/metadata", values(span.Events()[0].Attributes)["saml.metadata.source"])
	assert.Equal(t, "https://example.com/metadata", values(span.Attributes())["saml.metadata.source"])

	for _, span := range h.spans.Ended() {
		assert.NotContains(t, fmt.Sprint(span.Attributes(), span.Events(), span.Status()), secret)
	}

	assert.Equal(t, "/etc/saml/a?b.xml", metadataSource("/etc/saml/a?b.xml"))
	assert.Empty(t, traceparent, "the trace is not sent to another party")
}

func TestHTTPClient(t *testing.T) {
	var traceparent string

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		traceparent = r.Header.Get("Traceparent")

		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/", http.StatusFound)

			return
		}

		body, _ := io.ReadAll(r.Body)

		_, _ = w.Write(append([]byte("echo "), body...))
	}))
	t.Cleanup(server.Close)

	h := newHarness(t, WithPropagator(propagation.TraceContext{}))

	base := server.Client()
	base.Timeout = time.Minute
	base.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	transport := base.Transport

	client := h.HTTPClient(base)
	assert.Same(t, transport, base.Transport, "the client it is given is not changed")
	assert.Equal(t, time.Minute, client.Timeout)
	assert.Same(t, client.Transport, h.HTTPClient(client).Transport, "it is instrumented once")

	response, err := client.Post(server.URL+"/soap", "text/xml", strings.NewReader("body"))
	require.NoError(t, err)

	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())

	assert.Equal(t, "echo body", string(body))
	assert.NotNil(t, response.TLS, "the identity provider accepts an unsigned response only over TLS")
	assert.NotEmpty(t, traceparent)
	assert.Equal(t, []string{"POST"}, h.names())
	assert.Len(t, h.points("http.client.request.duration"), 1)

	response, err = client.Get(server.URL + "/redirect")
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	assert.Equal(t, http.StatusFound, response.StatusCode, "the client still decides whether a redirect is followed")

	client.CloseIdleConnections()
	server.Close()

	_, err = client.Get(server.URL) //nolint:bodyclose // It fails.
	require.Error(t, err)
}

func TestHTTPClientDefaultOnlyConnectsToPublicAddresses(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(server.Close)

	_, err := newHarness(t).HTTPClient(nil).Get(server.URL) //nolint:bodyclose // There is no response.
	require.ErrorContains(t, err, "the address is not public")
}

func TestNewReturnsTheErrorOfTheMeter(t *testing.T) {
	_, err := New(WithMeterProvider(brokenMeterProvider{}))
	require.EqualError(t, err, secret+"\n"+secret)
}

func TestTransportStreamsBody(t *testing.T) {
	received := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := make([]byte, 5)

		_, _ = io.ReadFull(r.Body, chunk)

		close(received)

		rest, _ := io.ReadAll(r.Body)

		_, _ = w.Write(append(chunk, rest...))
	}))
	t.Cleanup(server.Close)

	h := newHarness(t)

	reader, writer := io.Pipe()

	go func() {
		_, _ = writer.Write([]byte("first"))

		select {
		case <-received:
			_, _ = writer.Write([]byte(" second"))
			_ = writer.Close()
		case <-time.After(10 * time.Second):
			_ = writer.CloseWithError(errors.New("the body was not streamed"))
		}
	}()

	response, err := h.HTTPClient(&http.Client{}).Post(server.URL, "text/plain", reader)
	require.NoError(t, err)

	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	assert.Equal(t, "first second", string(body))
	assert.Equal(t, []string{"POST"}, h.names())
}

func TestStreamedBody(t *testing.T) {
	body := &closeRecorder{Reader: strings.NewReader("body")}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://127.0.0.1:0", body)
	require.NoError(t, err)

	_, err = newHarness(t).Transport(nil).RoundTrip(request) //nolint:bodyclose // It fails.
	require.Error(t, err)
	assert.True(t, body.closed, "a transport closes the body also when it fails")

	streamed := &streamedBody{body: body}

	_, err = streamed.get()
	require.NoError(t, err)

	_, err = streamed.get()
	require.Error(t, err)
}

type harness struct {
	*Instrumentation

	t      *testing.T
	spans  *tracetest.SpanRecorder
	reader *sdkmetric.ManualReader
	tracer trace.Tracer
}

func newHarness(t *testing.T, opts ...Option) *harness {
	t.Helper()

	h := &harness{t: t, spans: tracetest.NewSpanRecorder(), reader: sdkmetric.NewManualReader()}
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(h.spans))
	h.tracer = provider.Tracer("test")

	var err error

	h.Instrumentation, err = New(append([]Option{
		nil, WithTracerProvider(provider), WithMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(h.reader))),
		WithTracerProvider(nil), WithMeterProvider(nil), WithPropagator(nil),
	}, opts...)...)
	require.NoError(t, err)

	return h
}

func (h *harness) names() []string {
	names := make([]string, 0, len(h.spans.Ended()))
	for _, span := range h.spans.Ended() {
		names = append(names, span.Name())
	}

	return names
}

func (h *harness) points(name string) map[string]uint64 {
	h.t.Helper()

	var metrics metricdata.ResourceMetrics

	require.NoError(h.t, h.reader.Collect(context.Background(), &metrics))

	points := map[string]uint64{}
	encoder := attribute.DefaultEncoder()

	for _, scope := range metrics.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != name {
				continue
			}

			switch data := m.Data.(type) {
			case metricdata.Histogram[float64]:
				for _, point := range data.DataPoints {
					points[point.Attributes.Encoded(encoder)] = point.Count

					if name == MetricOperationDuration {
						require.NotEmpty(h.t, point.Exemplars)
						assert.NotEmpty(h.t, point.Exemplars[0].SpanID, "an exemplar leads to the span")
					}
				}
			case metricdata.Sum[int64]:
				for _, point := range data.DataPoints {
					points[point.Attributes.Encoded(encoder)] = uint64(point.Value) //nolint:gosec // A count of events.
				}
			}
		}
	}

	return points
}

func values(attrs []attribute.KeyValue) map[string]any {
	values := map[string]any{}
	for _, attr := range attrs {
		values[string(attr.Key)] = attr.Value.AsInterface()
	}

	return values
}

func (h *harness) identityProvider(find func(ctx context.Context) error) *samlidp.Provider {
	return samlidp.New(
		&samlidp.Store{ServiceProviderProvider: provider(find)},
		&samlidp.Config{
			MetadataURL: url.URL{Scheme: "https", Host: "idp.example.com", Path: "/metadata"},
			SSOURL:      url.URL{Scheme: "https", Host: "idp.example.com", Path: "/sso"},
			Observer:    h.Observer(),
		},
	)
}

type provider func(ctx context.Context) error

func (p provider) GetServiceProvider(ctx context.Context, _ string) (saml.RegisteredServiceProvider, error) {
	return nil, p(ctx)
}

type closeRecorder struct {
	io.Reader

	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true

	return nil
}
