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
	for name, requested := range map[string]*saml.RequestedAuthnContext{
		"none":               nil,
		"no comparison":      {AuthnContextClassRefs: []string{transportClass}},
		"exact":              {Comparison: saml.AuthnContextComparisonExact, AuthnContextClassRefs: []string{transportClass}},
		"exact second class": {Comparison: saml.AuthnContextComparisonExact, AuthnContextClassRefs: []string{strongClass, transportClass}},
		"minimum":            {Comparison: saml.AuthnContextComparisonMinimum, AuthnContextClassRefs: []string{transportClass}},
		"maximum":            {Comparison: saml.AuthnContextComparisonMaximum, AuthnContextClassRefs: []string{transportClass}},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			response := serveSSOWithAuthnContext(t, test, requested)
			assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
		})
	}
}

func TestServeSSORejectsUnsatisfiableAuthnContext(t *testing.T) {
	for name, requested := range map[string]*saml.RequestedAuthnContext{
		"exact other class":     {AuthnContextClassRefs: []string{strongClass}},
		"exact none of several": {AuthnContextClassRefs: []string{strongClass, weakClass}},
		"minimum unranked":      {Comparison: saml.AuthnContextComparisonMinimum, AuthnContextClassRefs: []string{weakClass}},
		"better than itself":    {Comparison: saml.AuthnContextComparisonBetter, AuthnContextClassRefs: []string{transportClass}},
		"declaration":           {AuthnContextDeclRefs: []string{testDeclRef}},
		"declaration and class": {AuthnContextClassRefs: []string{transportClass}, AuthnContextDeclRefs: []string{testDeclRef}},
		"unknown comparison":    {Comparison: "most", AuthnContextClassRefs: []string{transportClass}},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			assertNoAuthnContext(t, serveSSOWithAuthnContext(t, test, requested))
		})
	}
}

func TestDefaultAssertionMakerUsesSessionAuthnContext(t *testing.T) {
	for name, tc := range map[string]struct {
		session  saml.Session
		asserted saml.AuthnContext
	}{
		"class only": {
			session:  saml.Session{AuthnContextClassRef: strongClass},
			asserted: saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{Value: strongClass}},
		},
		"nothing": {
			session:  saml.Session{},
			asserted: saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{Value: transportClass}},
		},
		"declaration only": {
			session:  saml.Session{AuthnContextDeclRef: testDeclRef},
			asserted: saml.AuthnContext{AuthnContextDeclRef: &saml.AuthnContextDeclRef{Value: testDeclRef}},
		},
		"blank declaration only": {
			session:  saml.Session{AuthnContextDeclRef: "  "},
			asserted: saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{Value: transportClass}},
		},
		"class and declaration": {
			session: saml.Session{AuthnContextClassRef: strongClass, AuthnContextDeclRef: testDeclRef},
			asserted: saml.AuthnContext{
				AuthnContextClassRef: &saml.AuthnContextClassRef{Value: strongClass},
				AuthnContextDeclRef:  &saml.AuthnContextDeclRef{Value: testDeclRef},
			},
		},
		"authorities": {
			session: saml.Session{AuthenticatingAuthorities: []string{upstreamAuthority, "", "  "}},
			asserted: saml.AuthnContext{
				AuthnContextClassRef:      &saml.AuthnContextClassRef{Value: transportClass},
				AuthenticatingAuthorities: []string{upstreamAuthority},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
			require.NoError(t, err)

			session := tc.session
			session.ID, session.NameID = "f00d", "alice"
			require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &session))
			require.Len(t, req.Assertion.AuthnStatements, 1)
			assert.Equal(t, tc.asserted, req.Assertion.AuthnStatements[0].AuthnContext)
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
	t.Run("accepts what the default would not", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().AuthnContextEnforcer = authnContextEnforcerFunc(func(*saml.RequestedAuthnContext, *saml.Session) error { return nil })
		response := serveSSOWithAuthnContext(t, test, &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}})
		assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	})

	t.Run("refuses with the request and session", func(t *testing.T) {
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

	t.Run("not called without a requested context", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().AuthnContextEnforcer = authnContextEnforcerFunc(func(*saml.RequestedAuthnContext, *saml.Session) error {
			t.Error("the enforcer must not run")
			return nil
		})
		response := serveSSOWithAuthnContext(t, test, nil)
		assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	})
}

func TestServeIDPInitiatedSkipsAuthnContextEnforcer(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().AuthnContextEnforcer = authnContextEnforcerFunc(func(*saml.RequestedAuthnContext, *saml.Session) error {
		t.Error("the enforcer must not run")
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

	for name, tc := range map[string]struct {
		requested *saml.RequestedAuthnContext
		asserted  []string
		ok        bool
	}{
		"exact match":                    {request("", weakClass), []string{weakClass}, true},
		"exact ignores strength":         {request(saml.AuthnContextComparisonExact, weakClass), []string{strongClass}, false},
		"minimum equal":                  {request(saml.AuthnContextComparisonMinimum, transportClass), []string{transportClass}, true},
		"minimum stronger":               {request(saml.AuthnContextComparisonMinimum, transportClass), []string{strongClass}, true},
		"minimum weaker":                 {request(saml.AuthnContextComparisonMinimum, transportClass), []string{weakClass}, false},
		"minimum of one listed":          {request(saml.AuthnContextComparisonMinimum, strongClass, weakClass), []string{transportClass}, true},
		"minimum unranked request equal": {request(saml.AuthnContextComparisonMinimum, unrankedClass), []string{unrankedClass}, true},
		"minimum unranked request":       {request(saml.AuthnContextComparisonMinimum, unrankedClass), []string{strongClass}, false},
		"minimum unranked assertion":     {request(saml.AuthnContextComparisonMinimum, weakClass), []string{unrankedClass}, false},
		"maximum equal":                  {request(saml.AuthnContextComparisonMaximum, transportClass), []string{transportClass}, true},
		"maximum weaker":                 {request(saml.AuthnContextComparisonMaximum, transportClass), []string{weakClass}, true},
		"maximum stronger":               {request(saml.AuthnContextComparisonMaximum, transportClass), []string{strongClass}, false},
		"maximum of one listed":          {request(saml.AuthnContextComparisonMaximum, weakClass, strongClass), []string{transportClass}, true},
		"better stronger":                {request(saml.AuthnContextComparisonBetter, transportClass), []string{strongClass}, true},
		"better equal":                   {request(saml.AuthnContextComparisonBetter, transportClass), []string{transportClass}, false},
		"better weaker":                  {request(saml.AuthnContextComparisonBetter, transportClass), []string{weakClass}, false},
		"better than one listed":         {request(saml.AuthnContextComparisonBetter, strongClass, weakClass), []string{transportClass}, true},
		"better unranked":                {request(saml.AuthnContextComparisonBetter, unrankedClass), []string{unrankedClass}, false},
		"every statement must match":     {request("", weakClass), []string{weakClass, strongClass}, false},
		"no statement":                   {request("", weakClass), nil, false},
		"no class in request":            {request(""), []string{weakClass}, false},
	} {
		t.Run(name, func(t *testing.T) {
			err := enforceAssertedClasses(ranked, tc.requested, tc.asserted...)
			if tc.ok {
				assert.NoError(t, err)
			} else {
				assert.NotNil(t, err)
			}
		})
	}

	idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, AuthnContextEnforcer: ranked}}

	t.Run("statement without a class", func(t *testing.T) {
		assertion := &saml.Assertion{AuthnStatements: []saml.AuthnStatement{{}}}
		assert.True(t, idp.satisfiesAuthnContext(context.Background(), nil, request("", weakClass), assertion, &saml.Session{}) != nil)
	})

	t.Run("no assertion", func(t *testing.T) {
		assert.True(t, idp.satisfiesAuthnContext(context.Background(), nil, request("", weakClass), nil, &saml.Session{}) != nil)
	})

	t.Run("the class of the session", func(t *testing.T) {
		assert.NoError(t, ranked.SatisfiesAuthnContext(context.Background(), nil, request("", strongClass), &saml.Session{AuthnContextClassRef: strongClass}))
		assert.True(t, ranked.SatisfiesAuthnContext(context.Background(), nil, request("", strongClass), &saml.Session{AuthnContextClassRef: weakClass}) != nil)
		assert.NoError(t, ranked.SatisfiesAuthnContext(context.Background(), nil, request(saml.AuthnContextComparisonMinimum, weakClass), &saml.Session{AuthnContextClassRef: strongClass}))
	})

	t.Run("a session without a class is PasswordProtectedTransport", func(t *testing.T) {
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

	t.Run("declaration asserted", func(t *testing.T) {
		assert.NoError(t, idp.satisfiesAuthnContext(context.Background(), nil, &saml.RequestedAuthnContext{AuthnContextDeclRefs: []string{testDeclRef}}, declOnly, &saml.Session{}))
	})

	t.Run("class of the session but not of the statement", func(t *testing.T) {
		requested := &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}}
		assert.Error(t, idp.satisfiesAuthnContext(context.Background(), nil, requested, declOnly, &saml.Session{AuthnContextClassRef: strongClass}))
	})

	t.Run("declaration of the session but not of the statement", func(t *testing.T) {
		assertion := withStatement(saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{Value: weakClass}})
		requested := &saml.RequestedAuthnContext{AuthnContextDeclRefs: []string{testDeclRef}}
		assert.Error(t, idp.satisfiesAuthnContext(context.Background(), nil, requested, assertion, &saml.Session{AuthnContextDeclRef: testDeclRef}))
	})

	t.Run("statement with neither", func(t *testing.T) {
		err := idp.satisfiesAuthnContext(context.Background(), nil, &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{weakClass}}, withStatement(saml.AuthnContext{}), &saml.Session{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "neither")
	})

	t.Run("empty references are absent", func(t *testing.T) {
		requested := &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{transportClass}}

		for name, authn := range map[string]saml.AuthnContext{
			"declaration": {AuthnContextDeclRef: &saml.AuthnContextDeclRef{Value: ""}},
			"class":       {AuthnContextClassRef: &saml.AuthnContextClassRef{Value: ""}},
			"blank class": {AuthnContextClassRef: &saml.AuthnContextClassRef{Value: "  "}},
		} {
			t.Run(name, func(t *testing.T) {
				err := idp.satisfiesAuthnContext(context.Background(), nil, requested, withStatement(authn), &saml.Session{})
				require.Error(t, err)
				assert.Contains(t, err.Error(), "neither")
			})
		}
	})

	t.Run("the enforcer sees the statement", func(t *testing.T) {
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
