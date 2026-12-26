// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestServeSSOAcceptsSatisfiableAuthnContext(t *testing.T) {
	testCases := []struct {
		name string
		have *saml.RequestedAuthnContext
	}{
		{name: "None", have: nil},
		{name: "NoComparison", have: &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{transportClass}}},
		{name: "Exact", have: &saml.RequestedAuthnContext{Comparison: saml.AuthnContextComparisonExact, AuthnContextClassRefs: []string{transportClass}}},
		{name: "ExactSecondClass", have: &saml.RequestedAuthnContext{Comparison: saml.AuthnContextComparisonExact, AuthnContextClassRefs: []string{strongClass, transportClass}}},
		{name: "Minimum", have: &saml.RequestedAuthnContext{Comparison: saml.AuthnContextComparisonMinimum, AuthnContextClassRefs: []string{transportClass}}},
		{name: "Maximum", have: &saml.RequestedAuthnContext{Comparison: saml.AuthnContextComparisonMaximum, AuthnContextClassRefs: []string{transportClass}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			response := serveSSOWithAuthnContext(t, test, tc.have)
			assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
		})
	}
}

func TestServeSSORejectsUnsatisfiableAuthnContext(t *testing.T) {
	testCases := []struct {
		name string
		have *saml.RequestedAuthnContext
	}{
		{name: "ExactOtherClass", have: &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}}},
		{name: "ExactNoneOfSeveral", have: &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass, weakClass}}},
		{name: "MinimumUnranked", have: &saml.RequestedAuthnContext{Comparison: saml.AuthnContextComparisonMinimum, AuthnContextClassRefs: []string{weakClass}}},
		{name: "BetterThanItself", have: &saml.RequestedAuthnContext{Comparison: saml.AuthnContextComparisonBetter, AuthnContextClassRefs: []string{transportClass}}},
		{name: "Declaration", have: &saml.RequestedAuthnContext{AuthnContextDeclRefs: []string{testDeclRef}}},
		{name: "DeclarationAndClass", have: &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{transportClass}, AuthnContextDeclRefs: []string{testDeclRef}}},
		{name: "UnknownComparison", have: &saml.RequestedAuthnContext{Comparison: "most", AuthnContextClassRefs: []string{transportClass}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			assertNoAuthnContext(t, serveSSOWithAuthnContext(t, test, tc.have))
		})
	}
}

func TestDefaultAssertionMakerUsesSessionAuthnContext(t *testing.T) {
	testCases := []struct {
		name     string
		have     saml.Session
		expected saml.AuthnContext
	}{
		{
			name:     "ClassOnly",
			have:     saml.Session{AuthnContextClassRef: strongClass},
			expected: saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{Value: strongClass}},
		},
		{
			name:     "Nothing",
			have:     saml.Session{},
			expected: saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{Value: transportClass}},
		},
		{
			name:     "DeclarationOnly",
			have:     saml.Session{AuthnContextDeclRef: testDeclRef},
			expected: saml.AuthnContext{AuthnContextDeclRef: &saml.AuthnContextDeclRef{Value: testDeclRef}},
		},
		{
			name:     "BlankDeclarationOnly",
			have:     saml.Session{AuthnContextDeclRef: "  "},
			expected: saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{Value: transportClass}},
		},
		{
			name: "ClassAndDeclaration",
			have: saml.Session{AuthnContextClassRef: strongClass, AuthnContextDeclRef: testDeclRef},
			expected: saml.AuthnContext{
				AuthnContextClassRef: &saml.AuthnContextClassRef{Value: strongClass},
				AuthnContextDeclRef:  &saml.AuthnContextDeclRef{Value: testDeclRef},
			},
		},
		{
			name: "Authorities",
			have: saml.Session{AuthenticatingAuthorities: []string{upstreamAuthority, "", "  "}},
			expected: saml.AuthnContext{
				AuthnContextClassRef:      &saml.AuthnContextClassRef{Value: transportClass},
				AuthenticatingAuthorities: []string{upstreamAuthority},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
			require.NoError(t, err)

			session := tc.have
			session.ID, session.NameID = "f00d", "alice"
			require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &session))
			require.Len(t, req.Assertion.AuthnStatements, 1)
			assert.Equal(t, tc.expected, req.Assertion.AuthnStatements[0].AuthnContext)
		})
	}
}

func TestServeSSOMatchesRequestedDeclRef(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	session := &saml.Session{ID: "s", NameID: "alice", AuthnContextDeclRef: testDeclRef}

	response := serveSSOWithSession(t, test, session, &saml.RequestedAuthnContext{AuthnContextDeclRefs: []string{testDeclRef}})
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)

	response = serveSSOWithSession(t, test, session, &saml.RequestedAuthnContext{AuthnContextDeclRefs: []string{otherDeclRef}})
	assertNoAuthnContext(t, response)
}

func TestServeSSOAcceptsSessionAuthnContext(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	session := &saml.Session{ID: "s", NameID: "alice", AuthnContextClassRef: strongClass}
	response := serveSSOWithSession(t, test, session, &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}})
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)

	response = serveSSOWithSession(t, test, session, &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{transportClass}})
	assertNoAuthnContext(t, response)
}

func TestServeSSOUsesConfiguredAuthnContextEnforcer(t *testing.T) {
	t.Run("AcceptsWhatTheDefaultWouldNot", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().AuthnContextEnforcer = authnContextEnforcerFunc(func(*saml.RequestedAuthnContext, *saml.Session) error { return nil })
		response := serveSSOWithAuthnContext(t, test, &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}})
		assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	})

	t.Run("RefusesWithTheRequestAndSession", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)

		var (
			classes []string
			nameID  string
		)

		test.Config().AuthnContextEnforcer = authnContextEnforcerFunc(func(requested *saml.RequestedAuthnContext, session *saml.Session) error {
			classes = requested.AuthnContextClassRefs
			nameID = session.NameID

			return errors.New("alice has not used a second factor")
		})
		response := serveSSOWithAuthnContext(t, test, &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{transportClass, strongClass}})
		assertNoAuthnContext(t, response)
		assert.Equal(t, classes, []string{transportClass, strongClass})
		assert.Equal(t, nameID, "alice")
		assert.True(t, statusSaysNothingOfTheRequest(response.Status))
	})

	t.Run("NotCalledWithoutARequestedContext", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().AuthnContextEnforcer = authnContextEnforcerFunc(func(*saml.RequestedAuthnContext, *saml.Session) error {
			assert.Fail(t, "the enforcer must not run")
			return nil
		})
		response := serveSSOWithAuthnContext(t, test, nil)
		assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	})
}

func TestServeIDPInitiatedSkipsAuthnContextEnforcer(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().AuthnContextEnforcer = authnContextEnforcerFunc(func(*saml.RequestedAuthnContext, *saml.Session) error {
		assert.Fail(t, "the enforcer must not run")
		return nil
	})
	w := httptest.NewRecorder()
	test.IDP.ServeIDPInitiated(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso", nil), IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String()})
	assert.Equal(t, w.Code, http.StatusOK)
}

func TestDefaultAuthnContextEnforcerComparisons(t *testing.T) {
	ranked := saml.DefaultAuthnContextEnforcer{Strength: map[string]int{
		weakClass:      1,
		transportClass: 2,
		strongClass:    3,
	}}

	request := func(comparison string, classes ...string) *saml.RequestedAuthnContext {
		return &saml.RequestedAuthnContext{Comparison: comparison, AuthnContextClassRefs: classes}
	}

	testCases := []struct {
		name          string
		haveRequested *saml.RequestedAuthnContext
		haveAsserted  []string
		expected      bool
	}{
		{"ExactMatch", request("", weakClass), []string{weakClass}, true},
		{"ExactIgnoresStrength", request(saml.AuthnContextComparisonExact, weakClass), []string{strongClass}, false},
		{"MinimumEqual", request(saml.AuthnContextComparisonMinimum, transportClass), []string{transportClass}, true},
		{"MinimumStronger", request(saml.AuthnContextComparisonMinimum, transportClass), []string{strongClass}, true},
		{"MinimumWeaker", request(saml.AuthnContextComparisonMinimum, transportClass), []string{weakClass}, false},
		{"MinimumOfOneListed", request(saml.AuthnContextComparisonMinimum, strongClass, weakClass), []string{transportClass}, true},
		{"MinimumUnrankedRequestEqual", request(saml.AuthnContextComparisonMinimum, unrankedClass), []string{unrankedClass}, true},
		{"MinimumUnrankedRequest", request(saml.AuthnContextComparisonMinimum, unrankedClass), []string{strongClass}, false},
		{"MinimumUnrankedAssertion", request(saml.AuthnContextComparisonMinimum, weakClass), []string{unrankedClass}, false},
		{"MaximumEqual", request(saml.AuthnContextComparisonMaximum, transportClass), []string{transportClass}, true},
		{"MaximumWeaker", request(saml.AuthnContextComparisonMaximum, transportClass), []string{weakClass}, true},
		{"MaximumStronger", request(saml.AuthnContextComparisonMaximum, transportClass), []string{strongClass}, false},
		{"MaximumOfOneListed", request(saml.AuthnContextComparisonMaximum, weakClass, strongClass), []string{transportClass}, true},
		{"BetterStronger", request(saml.AuthnContextComparisonBetter, transportClass), []string{strongClass}, true},
		{"BetterEqual", request(saml.AuthnContextComparisonBetter, transportClass), []string{transportClass}, false},
		{"BetterWeaker", request(saml.AuthnContextComparisonBetter, transportClass), []string{weakClass}, false},
		{"BetterThanOneListed", request(saml.AuthnContextComparisonBetter, strongClass, weakClass), []string{transportClass}, true},
		{"BetterUnranked", request(saml.AuthnContextComparisonBetter, unrankedClass), []string{unrankedClass}, false},
		{"EveryStatementMustMatch", request("", weakClass), []string{weakClass, strongClass}, false},
		{"NoStatement", request("", weakClass), nil, false},
		{"NoClassInRequest", request(""), []string{weakClass}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := enforceAssertedClasses(ranked, tc.haveRequested, tc.haveAsserted...)
			if tc.expected {
				assert.NoError(t, err)
			} else {
				assert.NotNil(t, err)
			}
		})
	}

	idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, AuthnContextEnforcer: ranked}}

	t.Run("StatementWithoutAClass", func(t *testing.T) {
		assertion := &saml.Assertion{AuthnStatements: []saml.AuthnStatement{{}}}
		assert.True(t, idp.satisfiesAuthnContext(context.Background(), nil, request("", weakClass), assertion, &saml.Session{}) != nil)
	})

	t.Run("NoAssertion", func(t *testing.T) {
		assert.True(t, idp.satisfiesAuthnContext(context.Background(), nil, request("", weakClass), nil, &saml.Session{}) != nil)
	})

	t.Run("TheClassOfTheSession", func(t *testing.T) {
		assert.NoError(t, ranked.SatisfiesAuthnContext(context.Background(), nil, request("", strongClass), &saml.Session{AuthnContextClassRef: strongClass}))
		assert.True(t, ranked.SatisfiesAuthnContext(context.Background(), nil, request("", strongClass), &saml.Session{AuthnContextClassRef: weakClass}) != nil)
		assert.NoError(t, ranked.SatisfiesAuthnContext(context.Background(), nil, request(saml.AuthnContextComparisonMinimum, weakClass), &saml.Session{AuthnContextClassRef: strongClass}))
	})

	t.Run("ASessionWithoutAClassIsPasswordProtectedTransport", func(t *testing.T) {
		assert.NoError(t, ranked.SatisfiesAuthnContext(context.Background(), nil, request("", transportClass), &saml.Session{}))
		assert.True(t, ranked.SatisfiesAuthnContext(context.Background(), nil, request("", strongClass), &saml.Session{}) != nil)
	})
}

func TestSatisfiesAuthnContextJudgesTheStatement(t *testing.T) {
	idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}

	withStatement := func(context saml.AuthnContext) *saml.Assertion {
		return &saml.Assertion{AuthnStatements: []saml.AuthnStatement{{AuthnContext: context}}}
	}

	declOnly := withStatement(saml.AuthnContext{AuthnContextDeclRef: &saml.AuthnContextDeclRef{Value: testDeclRef}})

	t.Run("DeclarationAsserted", func(t *testing.T) {
		assert.NoError(t, idp.satisfiesAuthnContext(context.Background(), nil, &saml.RequestedAuthnContext{AuthnContextDeclRefs: []string{testDeclRef}}, declOnly, &saml.Session{}))
	})

	t.Run("ClassOfTheSessionButNotOfTheStatement", func(t *testing.T) {
		requested := &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}}
		assert.Error(t, idp.satisfiesAuthnContext(context.Background(), nil, requested, declOnly, &saml.Session{AuthnContextClassRef: strongClass}))
	})

	t.Run("DeclarationOfTheSessionButNotOfTheStatement", func(t *testing.T) {
		assertion := withStatement(saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{Value: weakClass}})
		requested := &saml.RequestedAuthnContext{AuthnContextDeclRefs: []string{testDeclRef}}
		assert.Error(t, idp.satisfiesAuthnContext(context.Background(), nil, requested, assertion, &saml.Session{AuthnContextDeclRef: testDeclRef}))
	})

	t.Run("StatementWithNeither", func(t *testing.T) {
		err := idp.satisfiesAuthnContext(context.Background(), nil, &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{weakClass}}, withStatement(saml.AuthnContext{}), &saml.Session{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "neither")
	})

	t.Run("EmptyReferencesAreAbsent", func(t *testing.T) {
		requested := &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{transportClass}}

		testCases := []struct {
			name string
			have saml.AuthnContext
		}{
			{name: "Declaration", have: saml.AuthnContext{AuthnContextDeclRef: &saml.AuthnContextDeclRef{Value: ""}}},
			{name: "Class", have: saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{Value: ""}}},
			{name: "BlankClass", have: saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{Value: "  "}}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				err := idp.satisfiesAuthnContext(context.Background(), nil, requested, withStatement(tc.have), &saml.Session{})
				require.Error(t, err)
				assert.Contains(t, err.Error(), "neither")
			})
		}
	})

	t.Run("TheEnforcerSeesTheStatement", func(t *testing.T) {
		var seen saml.Session

		recorder := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, AuthnContextEnforcer: authnContextEnforcerFunc(func(_ *saml.RequestedAuthnContext, session *saml.Session) error {
			seen = *session

			return nil
		})}}

		session := &saml.Session{
			NameID:                    "alice",
			AuthnContextClassRef:      weakClass,
			AuthnContextDeclRef:       otherDeclRef,
			AuthenticatingAuthorities: []string{"https://other.example.com/idp"},
		}
		original := *session
		original.AuthenticatingAuthorities = slices.Clone(session.AuthenticatingAuthorities)

		assertion := withStatement(saml.AuthnContext{
			AuthnContextClassRef:      &saml.AuthnContextClassRef{Value: strongClass},
			AuthnContextDeclRef:       &saml.AuthnContextDeclRef{Value: testDeclRef},
			AuthenticatingAuthorities: []string{upstreamAuthority},
		})
		require.NoError(t, recorder.satisfiesAuthnContext(context.Background(), nil, &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}}, assertion, session))
		assert.Equal(t, seen.NameID, "alice")
		assert.Equal(t, seen.AuthnContextClassRef, strongClass)
		assert.Equal(t, seen.AuthnContextDeclRef, testDeclRef)
		assert.Equal(t, seen.AuthenticatingAuthorities, []string{upstreamAuthority})
		assert.Equal(t, original, *session, "the session is not changed")

		require.NoError(t, recorder.satisfiesAuthnContext(context.Background(), nil, &saml.RequestedAuthnContext{AuthnContextDeclRefs: []string{testDeclRef}}, declOnly, session))
		assert.Equal(t, seen.AuthnContextClassRef, "")
		assert.Equal(t, seen.AuthnContextDeclRef, testDeclRef)
		assert.Nil(t, seen.AuthenticatingAuthorities)
	})
}

func TestAuthnContextEnforcerIsToldTheServiceProvider(t *testing.T) {
	t.Run("ServeSSO", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		recorder := &serviceProviderAuthnContextEnforcer{}
		test.Config().AuthnContextEnforcer = recorder

		response := serveSSOWithAuthnContext(t, test, &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{transportClass}})
		assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
		assert.Equal(t, recorder.entityIDs, []string{testServiceProviderEntityID})
	})

	t.Run("ServeAuthnQuery", func(t *testing.T) {
		f := newQueryFixture(t)
		recorder := &serviceProviderAuthnContextEnforcer{}
		f.test.Config().AuthnContextEnforcer = recorder

		query := f.authnQuery()
		query.RequestedAuthnContext = &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{transportClass}}

		assertQueryStatus(t, f.queryAuthn(t, query), saml.StatusSuccess, "")
		assert.Equal(t, recorder.entityIDs, []string{testServiceProviderEntityID, testServiceProviderEntityID})
	})
}

func TestServeSSOEnforcesTheAssertedAuthnContext(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().AssertionMaker = assertionMakerFunc(func(req *AuthnRequest, session *saml.Session) error {
		if err := (DefaultAssertionMaker{}).MakeAssertion(samlcore.RequestContext(req.HTTPRequest), req, session); err != nil {
			return err
		}

		req.Assertion.AuthnStatements[0].AuthnContext.AuthnContextClassRef.Value = weakClass

		return nil
	})

	session := &saml.Session{ID: "s", NameID: "alice", AuthnContextClassRef: strongClass}

	response := serveSSOWithSession(t, test, session, &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}})
	assertNoAuthnContext(t, response)

	response = serveSSOWithSession(t, test, session, &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{weakClass}})
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	assert.Equal(t, session.AuthnContextClassRef, strongClass, "the session is not changed")
}

type authnContextEnforcerFunc func(*saml.RequestedAuthnContext, *saml.Session) error

type serviceProviderAuthnContextEnforcer struct {
	entityIDs []string
}

func (e *serviceProviderAuthnContextEnforcer) SatisfiesAuthnContext(_ context.Context, serviceProvider *saml.EntityDescriptor, _ *saml.RequestedAuthnContext, _ *saml.Session) error {
	e.entityIDs = append(e.entityIDs, serviceProvider.EntityID)

	return nil
}

func (f authnContextEnforcerFunc) SatisfiesAuthnContext(_ context.Context, _ *saml.EntityDescriptor, requested *saml.RequestedAuthnContext, session *saml.Session) error {
	return f(requested, session)
}

func serveSSOWithAuthnContext(t *testing.T, test *IdentityProviderTest, requested *saml.RequestedAuthnContext) saml.Response {
	t.Helper()
	return serveSSOWithSession(t, test, &saml.Session{ID: "s", NameID: "alice"}, requested)
}

func serveSSOWithSession(t *testing.T, test *IdentityProviderTest, session *saml.Session, requested *saml.RequestedAuthnContext) saml.Response {
	t.Helper()

	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session {
			return session
		},
	}

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/saml/sso", saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	request.RequestedAuthnContext = requested
	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
	r := httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	test.IDP.ServeSSO(w, r)
	assert.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	_, response := postedResponse(t, w.Body.String())

	return response
}

func assertNoAuthnContext(t *testing.T, response saml.Response) {
	t.Helper()
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusResponder)
	require.NotNil(t, response.Status.StatusCode.StatusCode)
	assert.Equal(t, response.Status.StatusCode.StatusCode.Value, saml.StatusNoAuthnContext)
	assert.Nil(t, response.Assertion)
	assert.Nil(t, response.EncryptedAssertion)
}

func enforceAssertedClasses(enforcer saml.DefaultAuthnContextEnforcer, requested *saml.RequestedAuthnContext, asserted ...string) error {
	assertion := &saml.Assertion{}
	for _, class := range asserted {
		assertion.AuthnStatements = append(assertion.AuthnStatements, saml.AuthnStatement{
			AuthnContext: saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{Value: class}},
		})
	}

	idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, AuthnContextEnforcer: enforcer}}

	return idp.satisfiesAuthnContext(context.Background(), nil, requested, assertion, &saml.Session{})
}
