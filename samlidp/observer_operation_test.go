// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

type operationKeyType struct{}

type recordedOperation struct {
	saml.Operation

	results []saml.OperationResult
	events  []saml.Event
}

// operationRecorder records the operations and, for each, the events that were observed with its context.
type operationRecorder struct {
	mu         sync.Mutex
	operations []*recordedOperation
	stray      []saml.Event
}

func (o *operationRecorder) StartOperation(ctx context.Context, operation saml.Operation) (context.Context, func(saml.OperationResult)) {
	recorded := &recordedOperation{Operation: operation}

	o.mu.Lock()
	defer o.mu.Unlock()

	o.operations = append(o.operations, recorded)

	return context.WithValue(ctx, operationKeyType{}, recorded), func(result saml.OperationResult) {
		o.mu.Lock()
		defer o.mu.Unlock()

		recorded.results = append(recorded.results, result)
	}
}

func (o *operationRecorder) Observe(ctx context.Context, event saml.Event) {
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
		GetServiceProviderFunc: func(ctx context.Context, id string) (saml.RegisteredServiceProvider, error) {
			provider = ctx.Value(operationKeyType{}) != nil

			return next.GetServiceProvider(ctx, id)
		},
	}

	response := serveSSOWithSession(t, test, auditSession(), nil)
	require.Equal(t, saml.StatusSuccess, response.Status.StatusCode.Value)

	operation := recorder.only(t)
	assert.Equal(t, saml.Operation{Kind: saml.EventSSO}, operation.Operation)
	require.NotNil(t, operation.results[0].Event)
	assert.Equal(t, auditTestUserName, operation.results[0].Event.Subject)
	assert.Equal(t, saml.OutcomeSuccess, operation.results[0].Outcome)
	assert.NoError(t, operation.results[0].Err)
	assert.True(t, provider, "the storage is asked with the context of the operation")

	recorder = &operationRecorder{}
	test.Config().Observer = recorder
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(w http.ResponseWriter, r *http.Request, _ *AuthnRequest) *saml.Session {
			session = r.Context().Value(operationKeyType{}) != nil

			w.WriteHeader(http.StatusOK)

			return nil
		},
	}

	test.IDP.ServeIDPInitiated(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso", nil),
		IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String()})

	assert.Equal(t, []saml.OperationResult{{}}, recorder.only(t).results, "a login form is no outcome")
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
		kind  saml.EventKind
	}{
		"ServeSSO":                {test.IDP.ServeSSO, saml.EventSSO},
		"ServeECP":                {test.IDP.ServeECP, saml.EventECP},
		"ServeSOAPLogout":         {test.IDP.ServeSOAPLogout, saml.EventLogout},
		"ServeArtifactResolution": {test.IDP.ServeArtifactResolution, saml.EventArtifactResolve},
		"ServeAttributeQuery":     {test.IDP.ServeAttributeQuery, saml.EventAttributeQuery},
		"ServeAuthnQuery":         {test.IDP.ServeAuthnQuery, saml.EventAuthnQuery},
		"ServeAssertionIDRequest": {test.IDP.ServeAssertionIDRequest, saml.EventAssertionIDRequest},
		"ServeAssertionURI":       {test.IDP.ServeAssertionURI, saml.EventAssertionURI},
		"ServeManageNameID":       {test.IDP.ServeManageNameID, saml.EventNameIDManagement},
		"ServeSOAPManageNameID":   {test.IDP.ServeSOAPManageNameID, saml.EventNameIDManagement},
		"ServeNameIDMapping":      {test.IDP.ServeNameIDMapping, saml.EventNameIDMapping},
		"ServeSLO":                {test.IDP.ServeSLO, saml.EventLogout},
		"ServeIDPInitiated": {func(w http.ResponseWriter, r *http.Request) {
			test.IDP.ServeIDPInitiated(w, r, IDPInitiatedRequest{ServiceProviderID: "https://unknown.example.com"})
		}, saml.EventIDPInitiatedSSO},
		"MakeIDPInitiatedResponse": {func(_ http.ResponseWriter, r *http.Request) {
			_, err := test.IDP.MakeIDPInitiatedResponse(r.Context(), IDPInitiatedRequest{ServiceProviderID: "https://unknown.example.com"}, &saml.Session{})
			assert.Error(t, err)
		}, saml.EventIDPInitiatedSSO},
	} {
		t.Run(name, func(t *testing.T) {
			recorder := &operationRecorder{}
			test.Config().Observer = recorder

			tc.serve(httptest.NewRecorder(), httptest.NewRequest(http.MethodDelete, "https://idp.example.com/", strings.NewReader("")))

			operation := recorder.only(t)
			assert.Equal(t, tc.kind, operation.Kind)

			result := operation.results[0]
			assert.Equal(t, saml.OutcomeFailure, result.Outcome)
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
	assert.Equal(t, saml.EventMetadata, recorder.only(t).Kind)
	assert.Equal(t, []saml.OperationResult{{}}, recorder.operations[0].results, "metadata is only reported when it fails")
}

type operationURIRequesterAuthenticator struct{}

func (operationURIRequesterAuthenticator) AuthenticateURIRequester(context.Context, *http.Request) (string, error) {
	return "", errors.New("nobody")
}

func TestStartLogoutOperationHasTheReturnedError(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	recorder := &operationRecorder{}
	test.Config().Observer = recorder

	err := test.IDP.StartLogout(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "https://idp.example.com/", nil), nil, "/")
	require.Error(t, err)
	assert.Equal(t, []saml.OperationResult{{Outcome: saml.OutcomeFailure, Err: err}}, recorder.only(t).results)

	recorder = &operationRecorder{}
	test.Config().Observer = recorder

	err = test.IDP.FinishParallelLogout(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "https://idp.example.com/", nil), "id")
	require.Error(t, err)
	assert.Equal(t, []saml.OperationResult{{Outcome: saml.OutcomeFailure, Err: err}}, recorder.only(t).results)
}

func TestMetadataRefreshOperation(t *testing.T) {
	recorder := &operationRecorder{}

	resolver, err := NewServiceProviderMetadataResolver(ServiceProviderMetadataResolverOptions{
		Sources:  []saml.MetadataSource{{File: t.TempDir() + "/missing.xml"}},
		Observer: recorder,
	})
	require.NoError(t, err)

	err = resolver.Refresh(t.Context())
	require.ErrorIs(t, err, os.ErrNotExist)

	operation := recorder.only(t)
	assert.Equal(t, saml.EventMetadataRefresh, operation.Kind)
	assert.Contains(t, operation.MetadataSource, "missing.xml")
	assert.Equal(t, saml.OutcomeFailure, operation.results[0].Outcome)
	assert.ErrorIs(t, operation.results[0].Err, os.ErrNotExist)
	assert.Empty(t, operation.events, "the caller has the error")
}

// contextConfig records whether each URL is asked for with the context of an operation.
type contextConfig struct {
	*Config

	outside []string
}

func (c *contextConfig) check(ctx context.Context, name string) {
	if ctx.Value(operationKeyType{}) == nil {
		c.outside = append(c.outside, name)
	}
}

func (c *contextConfig) GetSSOURL(ctx context.Context) url.URL {
	c.check(ctx, "SSOURL")

	return c.Config.GetSSOURL(ctx)
}

func (c *contextConfig) GetArtifactResolutionURL(ctx context.Context) url.URL {
	c.check(ctx, "ArtifactResolutionURL")

	return c.Config.GetArtifactResolutionURL(ctx)
}

func (c *contextConfig) GetAttributeServiceURL(ctx context.Context) url.URL {
	c.check(ctx, "AttributeServiceURL")

	return c.Config.GetAttributeServiceURL(ctx)
}

func (c *contextConfig) GetURIRequesterAuthenticator(ctx context.Context) URIRequesterAuthenticator {
	c.check(ctx, "URIRequesterAuthenticator")

	return c.Config.GetURIRequesterAuthenticator(ctx)
}

func TestOperationHasEveryLookupOfTheConfiguration(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Store().AssertionStore = &testAssertionStore{}
	recorder := &operationRecorder{}
	test.Config().Observer = recorder
	config := &contextConfig{Config: test.Config()}
	idp := &Provider{Store: test.IDP.Store, Config: config}

	for name, serve := range map[string]http.HandlerFunc{
		"ServeArtifactResolution": idp.ServeArtifactResolution,
		"ServeAssertionURI":       idp.ServeAssertionURI,
	} {
		recorder.operations = nil
		w := httptest.NewRecorder()

		serve(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/", nil))
		assert.Equal(t, http.StatusNotFound, w.Code, name)
		assert.Equal(t, []saml.OperationResult{{}}, recorder.only(t).results, "%s is not configured", name)
	}

	idp.ServeAttributeQuery(httptest.NewRecorder(), soapLogoutPost([]byte(
		`<Envelope xmlns="http://schemas.xmlsoap.org/soap/envelope/"><Body><AttributeQuery xmlns="urn:oasis:names:tc:SAML:2.0:protocol"/></Body></Envelope>`)))

	recorder.operations = nil

	_, err := idp.MakeIDPInitiatedResponse(t.Context(), IDPInitiatedRequest{}, nil)
	require.ErrorIs(t, err, saml.ErrNoSession)
	assert.Equal(t, []saml.OperationResult{{Outcome: saml.OutcomeFailure, Err: saml.ErrNoSession}}, recorder.only(t).results)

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
	assert.Equal(t, saml.EventLogout, operation.Kind)
	assert.Equal(t, saml.OutcomeFailure, operation.results[0].Outcome)
	require.NotNil(t, operation.results[0].Event)
	assert.Equal(t, saml.EventLogoutPropagation, operation.results[0].Event.Kind)
	assert.ErrorIs(t, operation.results[0].Err, saml.ErrNotImplemented)

	for name, tc := range map[string]struct {
		events []saml.Event
		want   saml.Event
	}{
		"the first is that of the response": {
			[]saml.Event{{Kind: saml.EventLogoutPropagation, RequestID: "1"}, {Kind: saml.EventLogoutPropagation, RequestID: "2"}},
			saml.Event{Kind: saml.EventLogoutPropagation, RequestID: "1"},
		},
		"the logout is completed": {
			[]saml.Event{{Kind: saml.EventLogoutPropagation, RequestID: "1"}, {Kind: saml.EventLogout, RequestID: "2"}, {Kind: saml.EventLogoutPropagation, RequestID: "3"}},
			saml.Event{Kind: saml.EventLogout, RequestID: "2"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			state := &samlcore.OperationState{Kind: saml.EventLogout}
			samlcore.CompletesOtherwise(context.WithValue(t.Context(), samlcore.OperationContextKey{}, state), saml.EventLogoutPropagation)

			for _, event := range tc.events {
				state.Observed(event)
			}

			assert.Equal(t, &tc.want, state.Result(nil, false).Event)
		})
	}
}
