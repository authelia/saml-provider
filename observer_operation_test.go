// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type operationKeyType struct{}

type recordedOperation struct {
	Operation

	results []OperationResult
	events  []Event
}

// operationRecorder records the operations and, for each, the events that were observed with its context.
type operationRecorder struct {
	mu         sync.Mutex
	operations []*recordedOperation
	stray      []Event
}

func (o *operationRecorder) StartOperation(ctx context.Context, operation Operation) (context.Context, func(OperationResult)) {
	recorded := &recordedOperation{Operation: operation}

	o.mu.Lock()
	defer o.mu.Unlock()

	o.operations = append(o.operations, recorded)

	return context.WithValue(ctx, operationKeyType{}, recorded), func(result OperationResult) {
		o.mu.Lock()
		defer o.mu.Unlock()

		recorded.results = append(recorded.results, result)
	}
}

func (o *operationRecorder) Observe(ctx context.Context, event Event) {
	o.mu.Lock()
	defer o.mu.Unlock()

	if recorded, ok := ctx.Value(operationKeyType{}).(*recordedOperation); ok {
		recorded.events = append(recorded.events, event)

		return
	}

	o.stray = append(o.stray, event)
}

func (o *operationRecorder) only(t *testing.T) *recordedOperation {
	t.Helper()

	require.Len(t, o.operations, 1)
	require.Len(t, o.operations[0].results, 1, "the operation ends once")
	assert.Empty(t, o.stray)

	return o.operations[0]
}

func TestSSOOperation(t *testing.T) {
	test := issuanceTestIDP(t)
	recorder := &operationRecorder{}
	test.Config().Observer = recorder

	var provider, session bool

	next := test.Store().ServiceProviderProvider
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(ctx context.Context, id string) (RegisteredServiceProvider, error) {
			provider = ctx.Value(operationKeyType{}) != nil

			return next.GetServiceProvider(ctx, id)
		},
	}

	response := serveSSOWithSession(t, test, auditSession(), nil)
	require.Equal(t, StatusSuccess, response.Status.StatusCode.Value)

	operation := recorder.only(t)
	assert.Equal(t, Operation{Kind: EventSSO}, operation.Operation)
	require.NotNil(t, operation.results[0].Event)
	assert.Equal(t, auditTestUserName, operation.results[0].Event.Subject)
	assert.Equal(t, OutcomeSuccess, operation.results[0].Outcome)
	assert.NoError(t, operation.results[0].Err)
	assert.True(t, provider, "the storage is asked with the context of the operation")

	recorder = &operationRecorder{}
	test.Config().Observer = recorder
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(w http.ResponseWriter, r *http.Request, _ *IdpAuthnRequest) *Session {
			session = r.Context().Value(operationKeyType{}) != nil

			w.WriteHeader(http.StatusOK)

			return nil
		},
	}

	test.IDP.ServeIDPInitiated(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso", nil),
		IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String()})

	assert.Equal(t, []OperationResult{{}}, recorder.only(t).results, "a login form is no outcome")
	assert.True(t, session, "the session provider is given a request with the context of the operation")
}

// Every handler is an operation of its kind, and the event of a request that it refuses is what the operation ends with.
func TestHandlerOperations(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().ArtifactResolutionURL = mustParseURL("https://idp.example.com/saml/artifact")
	test.Store().ArtifactStore = NewMemoryArtifactStore(16)
	test.Store().AssertionStore = &testAssertionStore{}
	test.Config().URIRequesterAuthenticator = operationURIRequesterAuthenticator{}

	for name, tc := range map[string]struct {
		serve http.HandlerFunc
		kind  EventKind
	}{
		"ServeSSO":                {test.IDP.ServeSSO, EventSSO},
		"ServeECP":                {test.IDP.ServeECP, EventECP},
		"ServeSOAPLogout":         {test.IDP.ServeSOAPLogout, EventLogout},
		"ServeArtifactResolution": {test.IDP.ServeArtifactResolution, EventArtifactResolve},
		"ServeAttributeQuery":     {test.IDP.ServeAttributeQuery, EventAttributeQuery},
		"ServeAuthnQuery":         {test.IDP.ServeAuthnQuery, EventAuthnQuery},
		"ServeAssertionIDRequest": {test.IDP.ServeAssertionIDRequest, EventAssertionIDRequest},
		"ServeAssertionURI":       {test.IDP.ServeAssertionURI, EventAssertionURI},
		"ServeManageNameID":       {test.IDP.ServeManageNameID, EventNameIDManagement},
		"ServeSOAPManageNameID":   {test.IDP.ServeSOAPManageNameID, EventNameIDManagement},
		"ServeNameIDMapping":      {test.IDP.ServeNameIDMapping, EventNameIDMapping},
		"ServeSLO":                {test.IDP.ServeSLO, EventLogout},
		"ServeIDPInitiated": {func(w http.ResponseWriter, r *http.Request) {
			test.IDP.ServeIDPInitiated(w, r, IDPInitiatedRequest{ServiceProviderID: "https://unknown.example.com"})
		}, EventIDPInitiatedSSO},
		"MakeIDPInitiatedResponse": {func(_ http.ResponseWriter, r *http.Request) {
			_, err := test.IDP.MakeIDPInitiatedResponse(r.Context(), IDPInitiatedRequest{ServiceProviderID: "https://unknown.example.com"}, &Session{})
			assert.Error(t, err)
		}, EventIDPInitiatedSSO},
	} {
		t.Run(name, func(t *testing.T) {
			recorder := &operationRecorder{}
			test.Config().Observer = recorder

			tc.serve(httptest.NewRecorder(), httptest.NewRequest(http.MethodDelete, "https://idp.example.com/", strings.NewReader("")))

			operation := recorder.only(t)
			assert.Equal(t, tc.kind, operation.Kind)

			result := operation.results[0]
			assert.Equal(t, OutcomeFailure, result.Outcome)
			require.NotNil(t, result.Event)
			assert.Equal(t, tc.kind, result.Event.Kind)
			assert.Same(t, result.Event.Err, result.Err)
			require.Len(t, operation.events, 1)
			assert.Equal(t, operation.events[0], *result.Event)
		})
	}

	recorder := &operationRecorder{}
	test.Config().Observer = recorder

	test.IDP.ServeMetadata(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://idp.example.com/", nil))
	assert.Equal(t, EventMetadata, recorder.only(t).Kind)
	assert.Equal(t, []OperationResult{{}}, recorder.operations[0].results, "metadata is only reported when it fails")
}

type operationURIRequesterAuthenticator struct{}

func (operationURIRequesterAuthenticator) AuthenticateURIRequester(context.Context, *http.Request) (string, error) {
	return "", errors.New("nobody")
}

func TestOperationResult(t *testing.T) {
	cause := errors.New("cause")
	failed := &StatusError{ErrorField: "failed"}

	for name, tc := range map[string]struct {
		events []Event
		err    error
		panics bool
		want   OperationResult
	}{
		"nothing":            {},
		"returned error":     {err: cause, want: OperationResult{Outcome: OutcomeFailure, Err: cause}},
		"success":            {events: []Event{{Kind: EventLogout, Outcome: OutcomeSuccess}}, want: OperationResult{Outcome: OutcomeSuccess}},
		"another kind":       {events: []Event{{Kind: EventStore, Outcome: OutcomeWarning, Err: failed}}},
		"the event says why": {events: []Event{{Kind: EventLogout, Outcome: OutcomeFailure, Err: failed}}, err: cause, want: OperationResult{Outcome: OutcomeFailure, Err: failed}},
		"the last event": {events: []Event{{Kind: EventLogout, Outcome: OutcomeSuccess}, {Kind: EventLogout, Outcome: OutcomeWarning, Err: failed}},
			want: OperationResult{Outcome: OutcomeWarning, Err: failed}},
		"panic":                {panics: true, want: OperationResult{Outcome: OutcomeFailure, Err: ErrOperationPanicked}},
		"panic after an event": {events: []Event{{Kind: EventLogout, Outcome: OutcomeSuccess}}, panics: true, want: OperationResult{Outcome: OutcomeFailure, Err: ErrOperationPanicked}},
	} {
		t.Run(name, func(t *testing.T) {
			recorder := &operationRecorder{}

			do := func() error {
				return operate(t.Context(), recorder, Operation{Kind: EventLogout}, func(ctx context.Context) error {
					for _, event := range tc.events {
						observe(ctx, recorder, nil, event)
					}

					if tc.panics {
						panic(http.ErrAbortHandler)
					}

					return tc.err
				})
			}

			if tc.panics {
				assert.PanicsWithValue(t, http.ErrAbortHandler, func() { _ = do() }, "the panic goes on")
			} else {
				assert.Equal(t, tc.err, do())
			}

			result := recorder.only(t).results[0]
			assert.Equal(t, tc.want.Outcome, result.Outcome)
			assert.Equal(t, tc.want.Err, result.Err)

			var last *Event

			for i := range tc.events {
				if tc.events[i].Kind == EventLogout {
					last = &recorder.operations[0].events[i]
				}
			}

			assert.Equal(t, last, result.Event)
		})
	}
}

func TestStartLogoutOperationHasTheReturnedError(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	recorder := &operationRecorder{}
	test.Config().Observer = recorder

	err := test.IDP.StartLogout(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "https://idp.example.com/", nil), nil, "/")
	require.Error(t, err)
	assert.Equal(t, []OperationResult{{Outcome: OutcomeFailure, Err: err}}, recorder.only(t).results)

	recorder = &operationRecorder{}
	test.Config().Observer = recorder

	err = test.IDP.FinishParallelLogout(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "https://idp.example.com/", nil), "id")
	require.Error(t, err)
	assert.Equal(t, []OperationResult{{Outcome: OutcomeFailure, Err: err}}, recorder.only(t).results)
}

func TestMetadataRefreshOperation(t *testing.T) {
	recorder := &operationRecorder{}

	resolver, err := NewServiceProviderMetadataResolver(ServiceProviderMetadataResolverOptions{
		Sources:  []MetadataSource{{File: t.TempDir() + "/missing.xml"}},
		Observer: recorder,
	})
	require.NoError(t, err)

	err = resolver.Refresh(t.Context())
	require.ErrorIs(t, err, os.ErrNotExist)

	operation := recorder.only(t)
	assert.Equal(t, EventMetadataRefresh, operation.Kind)
	assert.Contains(t, operation.MetadataSource, "missing.xml")
	assert.Equal(t, OutcomeFailure, operation.results[0].Outcome)
	assert.ErrorIs(t, operation.results[0].Err, os.ErrNotExist)
	assert.Empty(t, operation.events, "the caller has the error")
}

func TestObservers(t *testing.T) {
	var order []string

	named := func(name string) Observer { return &orderObserver{name: name, order: &order} }

	observers := Observers{named("a"), nil, named("b")}

	require.NoError(t, operate(t.Context(), observers, Operation{Kind: EventSSO}, func(ctx context.Context) error {
		assert.Equal(t, "b", ctx.Value(operationKeyType{}))
		observe(ctx, observers, nil, Event{Kind: EventSSO, Outcome: OutcomeSuccess})

		return nil
	}))

	assert.Equal(t, []string{"start a", "start b after a", "observe a", "observe b", "end b success", "end a success"}, order)
}

type orderObserver struct {
	name  string
	order *[]string
}

func (o *orderObserver) StartOperation(ctx context.Context, _ Operation) (context.Context, func(OperationResult)) {
	line := "start " + o.name
	if before, ok := ctx.Value(operationKeyType{}).(string); ok {
		line += " after " + before
	}

	*o.order = append(*o.order, line)

	return context.WithValue(ctx, operationKeyType{}, o.name), func(result OperationResult) {
		*o.order = append(*o.order, "end "+o.name+" "+string(result.Outcome))
	}
}

func (o *orderObserver) Observe(context.Context, Event) {
	*o.order = append(*o.order, "observe "+o.name)
}

func TestSlogObserverLogger(t *testing.T) {
	var logged bytes.Buffer

	observer := SlogObserver{Logger: slog.New(slog.NewTextHandler(&logged, nil))}
	observer.Observe(t.Context(), Event{Kind: EventSSO, Outcome: OutcomeFailure, Err: ErrServerError})
	observer.Observe(t.Context(), Event{Kind: EventSSO, Outcome: OutcomeFailure, Err: ErrRequestDenied})

	lines := strings.Split(strings.TrimSpace(logged.String()), "\n")
	require.Len(t, lines, 2)
	assert.Contains(t, lines[0], "level=ERROR")
	assert.Contains(t, lines[1], "level=WARN")
}

// contextConfig records whether each URL is asked for with the context of an operation.
type contextConfig struct {
	*IdentityProviderConfig

	outside []string
}

func (c *contextConfig) check(ctx context.Context, name string) {
	if ctx.Value(operationKeyType{}) == nil {
		c.outside = append(c.outside, name)
	}
}

func (c *contextConfig) GetSSOURL(ctx context.Context) url.URL {
	c.check(ctx, "SSOURL")

	return c.IdentityProviderConfig.GetSSOURL(ctx)
}

func (c *contextConfig) GetArtifactResolutionURL(ctx context.Context) url.URL {
	c.check(ctx, "ArtifactResolutionURL")

	return c.IdentityProviderConfig.GetArtifactResolutionURL(ctx)
}

func (c *contextConfig) GetAttributeServiceURL(ctx context.Context) url.URL {
	c.check(ctx, "AttributeServiceURL")

	return c.IdentityProviderConfig.GetAttributeServiceURL(ctx)
}

func (c *contextConfig) GetURIRequesterAuthenticator(ctx context.Context) URIRequesterAuthenticator {
	c.check(ctx, "URIRequesterAuthenticator")

	return c.IdentityProviderConfig.GetURIRequesterAuthenticator(ctx)
}

func TestOperationHasEveryLookupOfTheConfiguration(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Store().AssertionStore = &testAssertionStore{}
	recorder := &operationRecorder{}
	test.Config().Observer = recorder
	config := &contextConfig{IdentityProviderConfig: test.Config()}
	idp := &IdentityProvider{Store: test.IDP.Store, Config: config}

	for name, serve := range map[string]http.HandlerFunc{
		"ServeArtifactResolution": idp.ServeArtifactResolution,
		"ServeAssertionURI":       idp.ServeAssertionURI,
	} {
		recorder.operations = nil
		w := httptest.NewRecorder()

		serve(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/", nil))
		assert.Equal(t, http.StatusNotFound, w.Code, name)
		assert.Equal(t, []OperationResult{{}}, recorder.only(t).results, "%s is not configured", name)
	}

	idp.ServeAttributeQuery(httptest.NewRecorder(), soapLogoutPost([]byte(
		`<Envelope xmlns="http://schemas.xmlsoap.org/soap/envelope/"><Body><AttributeQuery xmlns="urn:oasis:names:tc:SAML:2.0:protocol"/></Body></Envelope>`)))

	recorder.operations = nil

	_, err := idp.MakeIDPInitiatedResponse(t.Context(), IDPInitiatedRequest{}, nil)
	require.ErrorIs(t, err, ErrNoSession)
	assert.Equal(t, []OperationResult{{Outcome: OutcomeFailure, Err: ErrNoSession}}, recorder.only(t).results)

	_, err = idp.MakeIDPInitiatedResponse(t.Context(), IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String()}, auditSession())
	require.NoError(t, err)
	assert.Empty(t, config.outside)
}

func TestLogoutResponseOperation(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	recorder := &operationRecorder{}
	test.Config().Observer = recorder

	test.IDP.ServeSLO(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://idp.example.com/slo?SAMLResponse=a", nil))

	operation := recorder.only(t)
	assert.Equal(t, EventLogout, operation.Kind)
	assert.Equal(t, OutcomeFailure, operation.results[0].Outcome)
	require.NotNil(t, operation.results[0].Event)
	assert.Equal(t, EventLogoutPropagation, operation.results[0].Event.Kind)
	assert.ErrorIs(t, operation.results[0].Err, ErrNotImplemented)

	for name, tc := range map[string]struct {
		events []Event
		want   Event
	}{
		"the first is that of the response": {
			[]Event{{Kind: EventLogoutPropagation, RequestID: "1"}, {Kind: EventLogoutPropagation, RequestID: "2"}},
			Event{Kind: EventLogoutPropagation, RequestID: "1"},
		},
		"the logout is completed": {
			[]Event{{Kind: EventLogoutPropagation, RequestID: "1"}, {Kind: EventLogout, RequestID: "2"}, {Kind: EventLogoutPropagation, RequestID: "3"}},
			Event{Kind: EventLogout, RequestID: "2"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			state := &operationState{kind: EventLogout}
			completesOtherwise(context.WithValue(t.Context(), operationContextKey{}, state), EventLogoutPropagation)

			for _, event := range tc.events {
				state.observed(event)
			}

			assert.Equal(t, &tc.want, state.result(nil, false).Event)
		})
	}
}
