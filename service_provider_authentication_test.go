// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	authnTestWeak   = AuthnContextClassPasswordProtectedTransport
	authnTestStrong = "https://refeds.org/profile/mfa"
	authnTestDecl   = "https://idp.example.com/contexts/mfa"
)

func authnTestStatement(class, decl string, age time.Duration) AuthnStatement {
	statement := AuthnStatement{AuthnInstant: RelaxedTime{Time: testNow().Add(-age)}, SessionIndex: "index"}

	if class != "" {
		statement.AuthnContext.AuthnContextClassRef = &AuthnContextClassRef{Value: class}
	}

	if decl != "" {
		statement.AuthnContext.AuthnContextDeclRef = &AuthnContextDeclRef{Value: decl}
	}

	return statement
}

type statementEnforcerFunc func(serviceProvider *EntityDescriptor, requested *RequestedAuthnContext, session *Session) error

func (f statementEnforcerFunc) SatisfiesAuthnContext(_ context.Context, serviceProvider *EntityDescriptor, requested *RequestedAuthnContext, session *Session) error {
	return f(serviceProvider, requested, session)
}

func TestSPHoldsAssertionToRequestedAuthentication(t *testing.T) {
	const skew = 3 * time.Minute

	// The statements are made before the fixture of each case, which sets the same time as this one.
	newSPReplayFixture(t)

	classes := func(comparison string, refs ...string) func(*ServiceProvider) {
		return func(sp *ServiceProvider) {
			spConfig(sp).RequestedAuthnContext = &RequestedAuthnContext{Comparison: comparison, AuthnContextClassRefs: refs}
		}
	}
	ranked := func(comparison string, refs ...string) func(*ServiceProvider) {
		return func(sp *ServiceProvider) {
			classes(comparison, refs...)(sp)
			spConfig(sp).AuthnContextEnforcer = DefaultAuthnContextEnforcer{Strength: map[string]int{authnTestWeak: 1, authnTestStrong: 2}}
		}
	}
	force := func(sp *ServiceProvider) { spConfig(sp).ForceAuthn = new(true) }
	maxAge := func(age time.Duration) func(*ServiceProvider) {
		return func(sp *ServiceProvider) { spConfig(sp).MaxAuthnAge = age }
	}
	all := func(configure ...func(*ServiceProvider)) func(*ServiceProvider) {
		return func(sp *ServiceProvider) {
			for _, c := range configure {
				c(sp)
			}
		}
	}

	weak, strong := authnTestStatement(authnTestWeak, "", 0), authnTestStatement(authnTestStrong, "", 0)
	oldWeak, oldStrong := authnTestStatement(authnTestWeak, "", 20*time.Hour), authnTestStatement(authnTestStrong, "", 20*time.Hour)

	for name, tc := range map[string]struct {
		configure  func(*ServiceProvider)
		statements []AuthnStatement
		expected   *StatusError
	}{
		"nothing requested":              {all(), []AuthnStatement{oldWeak}, nil},
		"nothing requested or stated":    {all(), nil, nil},
		"ForceAuthn false":               {func(sp *ServiceProvider) { spConfig(sp).ForceAuthn = new(false) }, []AuthnStatement{oldWeak}, nil},
		"context stated":                 {classes("exact", authnTestStrong), []AuthnStatement{oldStrong}, nil},
		"context is the default":         {classes("", authnTestStrong), []AuthnStatement{strong}, nil},
		"one of several contexts":        {classes("exact", authnTestStrong, authnTestWeak), []AuthnStatement{weak}, nil},
		"weaker context":                 {classes("exact", authnTestStrong), []AuthnStatement{weak}, ErrAuthnContextMismatch},
		"minimum unranked, listed":       {classes("minimum", authnTestStrong), []AuthnStatement{strong}, nil},
		"minimum unranked, other":        {classes("minimum", authnTestWeak), []AuthnStatement{strong}, ErrAuthnContextMismatch},
		"minimum ranked, stronger":       {ranked("minimum", authnTestWeak), []AuthnStatement{strong}, nil},
		"minimum ranked, weaker":         {ranked("minimum", authnTestStrong), []AuthnStatement{weak}, ErrAuthnContextMismatch},
		"better unranked":                {classes("better", authnTestWeak), []AuthnStatement{strong}, ErrAuthnContextMismatch},
		"better ranked":                  {ranked("better", authnTestWeak), []AuthnStatement{strong}, nil},
		"unknown comparison":             {classes("best", authnTestStrong), []AuthnStatement{strong}, ErrAuthnContextMismatch},
		"no context listed":              {classes("exact"), []AuthnStatement{strong}, ErrAuthnContextMismatch},
		"blank context is not a default": {classes("exact", authnTestWeak), []AuthnStatement{authnTestStatement(" ", "", 0)}, ErrAuthnContextMismatch},
		"declaration": {func(sp *ServiceProvider) {
			spConfig(sp).RequestedAuthnContext = &RequestedAuthnContext{AuthnContextDeclRefs: []string{authnTestDecl}}
		}, []AuthnStatement{authnTestStatement("", authnTestDecl, 0)}, nil},
		"declaration not stated": {func(sp *ServiceProvider) {
			spConfig(sp).RequestedAuthnContext = &RequestedAuthnContext{AuthnContextDeclRefs: []string{authnTestDecl}}
		}, []AuthnStatement{strong}, ErrAuthnContextMismatch},
		"context without a statement":     {classes("exact", authnTestStrong), nil, ErrInvalidResponse},
		"any statement will do":           {classes("exact", authnTestStrong), []AuthnStatement{weak, strong}, nil},
		"ForceAuthn, now":                 {force, []AuthnStatement{weak}, nil},
		"ForceAuthn, just in time":        {force, []AuthnStatement{authnTestStatement(authnTestWeak, "", DefaultMaxIssueDelay+skew-time.Second)}, nil},
		"ForceAuthn, just too late":       {force, []AuthnStatement{authnTestStatement(authnTestWeak, "", DefaultMaxIssueDelay+skew)}, ErrAuthnTooOld},
		"ForceAuthn, no AuthnInstant":     {force, []AuthnStatement{{AuthnContext: weak.AuthnContext}}, ErrAuthnTooOld},
		"ForceAuthn without a statement":  {force, nil, ErrInvalidResponse},
		"ForceAuthn with MaxAuthnAge":     {all(force, maxAge(24*time.Hour)), []AuthnStatement{oldWeak}, nil},
		"MaxAuthnAge alone":               {maxAge(time.Hour), []AuthnStatement{oldWeak}, ErrAuthnTooOld},
		"one statement must meet both":    {all(force, classes("exact", authnTestStrong)), []AuthnStatement{weak, oldStrong}, ErrAuthnContextMismatch},
		"one statement does meet both":    {all(force, classes("exact", authnTestStrong)), []AuthnStatement{oldWeak, strong}, nil},
		"strong but old, with ForceAuthn": {all(force, classes("exact", authnTestStrong)), []AuthnStatement{oldStrong}, ErrAuthnTooOld},
	} {
		for kind, requestID := range map[string]string{"solicited": "id-request", "unsolicited": ""} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				f := newSPReplayFixture(t)
				store := newTestReplayStore(0)
				spStore(f.sp).ReplayStore = store
				body := f.response(t, requestID, func(assertion *Assertion) { assertion.AuthnStatements = tc.statements })
				tc.configure(f.sp)

				assertion, err := f.parse(body, "id-request")
				if tc.expected == nil {
					require.NoError(t, err)
					assert.NotNil(t, assertion)

					return
				}

				assert.Nil(t, assertion)
				requireOnlyResponseError(t, err, tc.expected)
				assert.Equal(t, store.Len(), 0)
			})
		}
	}
}

func TestSPAsksItsAuthnContextEnforcer(t *testing.T) {
	refused := errors.New("refused")

	for name, expected := range map[string]error{"accepted": nil, "refused": refused} {
		t.Run(name, func(t *testing.T) {
			f := newSPReplayFixture(t)
			body := f.response(t, "id-request", func(assertion *Assertion) {
				assertion.AuthnStatements = []AuthnStatement{authnTestStatement(authnTestWeak, authnTestDecl, time.Hour)}
				assertion.AuthnStatements[0].AuthnContext.AuthenticatingAuthorities = []string{"https://other.example.com"}
			})

			spConfig(f.sp).RequestedAuthnContext = &RequestedAuthnContext{AuthnContextClassRefs: []string{authnTestStrong}}

			calls := 0
			spConfig(f.sp).AuthnContextEnforcer = statementEnforcerFunc(func(serviceProvider *EntityDescriptor, requested *RequestedAuthnContext, session *Session) error {
				calls++

				assert.Equal(t, serviceProvider.EntityID, spConfig(f.sp).MetadataURL.String())
				assert.True(t, requested == spConfig(f.sp).RequestedAuthnContext)
				assert.Equal(t, session, &Session{
					CreateTime:                testNow().Add(-time.Hour),
					Index:                     "index",
					AuthnContextClassRef:      authnTestWeak,
					AuthnContextDeclRef:       authnTestDecl,
					AuthenticatingAuthorities: []string{"https://other.example.com"},
				})

				return expected
			})

			_, err := f.parse(body, "id-request")

			assert.Equal(t, calls, 1)

			if expected == nil {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, ErrAuthnContextMismatch)
			require.ErrorIs(t, err, refused)
		})
	}
}

func TestSPRefusesAnswerToRequestThatTheUserWeakened(t *testing.T) {
	f := newSPReplayFixture(t)
	spConfig(f.sp).RequestedAuthnContext = &RequestedAuthnContext{AuthnContextClassRefs: []string{authnTestStrong}}

	test := &IdentityProviderTest{IDP: *f.idp, SP: *f.sp}
	useSession(test)

	w, id := serveSSOModified(t, test, func(request *AuthnRequest) { request.RequestedAuthnContext = nil })
	doc, response := postedResponse(t, w.Body.String())
	require.Equal(t, response.Status.StatusCode.Value, StatusSuccess)

	assertion, err := f.parse(elementDocument(t, doc.Root()), id)
	assert.Nil(t, assertion)
	requireOnlyResponseError(t, err, ErrAuthnContextMismatch)
}
