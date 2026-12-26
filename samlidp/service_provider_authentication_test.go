// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
)

const (
	authnTestWeak   = saml.AuthnContextClassPasswordProtectedTransport
	authnTestStrong = "https://refeds.org/profile/mfa"
	authnTestDecl   = "https://idp.example.com/contexts/mfa"
)

func authnTestStatement(class, decl string, age time.Duration) saml.AuthnStatement {
	statement := saml.AuthnStatement{AuthnInstant: saml.RelaxedTime{Time: testNow().Add(-age)}, SessionIndex: "index"}

	if class != "" {
		statement.AuthnContext.AuthnContextClassRef = &saml.AuthnContextClassRef{Value: class}
	}

	if decl != "" {
		statement.AuthnContext.AuthnContextDeclRef = &saml.AuthnContextDeclRef{Value: decl}
	}

	return statement
}

type statementEnforcerFunc func(serviceProvider *saml.EntityDescriptor, requested *saml.RequestedAuthnContext, session *saml.Session) error

func (f statementEnforcerFunc) SatisfiesAuthnContext(_ context.Context, serviceProvider *saml.EntityDescriptor, requested *saml.RequestedAuthnContext, session *saml.Session) error {
	return f(serviceProvider, requested, session)
}

func TestSPHoldsAssertionToRequestedAuthentication(t *testing.T) {
	const skew = 3 * time.Minute

	// The statements are made before the fixture of each case, which sets the same time as this one.
	newSPReplayFixture(t)

	classes := func(comparison string, refs ...string) func(*samlsp.Provider) {
		return func(sp *samlsp.Provider) {
			spConfig(sp).RequestedAuthnContext = &saml.RequestedAuthnContext{Comparison: comparison, AuthnContextClassRefs: refs}
		}
	}
	ranked := func(comparison string, refs ...string) func(*samlsp.Provider) {
		return func(sp *samlsp.Provider) {
			classes(comparison, refs...)(sp)
			spConfig(sp).AuthnContextEnforcer = saml.DefaultAuthnContextEnforcer{Strength: map[string]int{authnTestWeak: 1, authnTestStrong: 2}}
		}
	}
	force := func(sp *samlsp.Provider) { spConfig(sp).ForceAuthn = new(true) }
	maxAge := func(age time.Duration) func(*samlsp.Provider) {
		return func(sp *samlsp.Provider) { spConfig(sp).MaxAuthnAge = age }
	}
	all := func(configure ...func(*samlsp.Provider)) func(*samlsp.Provider) {
		return func(sp *samlsp.Provider) {
			for _, c := range configure {
				c(sp)
			}
		}
	}

	weak, strong := authnTestStatement(authnTestWeak, "", 0), authnTestStatement(authnTestStrong, "", 0)
	oldWeak, oldStrong := authnTestStatement(authnTestWeak, "", 20*time.Hour), authnTestStatement(authnTestStrong, "", 20*time.Hour)

	for name, tc := range map[string]struct {
		configure  func(*samlsp.Provider)
		statements []saml.AuthnStatement
		expected   *saml.StatusError
	}{
		"nothing requested":              {all(), []saml.AuthnStatement{oldWeak}, nil},
		"nothing requested or stated":    {all(), nil, nil},
		"ForceAuthn false":               {func(sp *samlsp.Provider) { spConfig(sp).ForceAuthn = new(false) }, []saml.AuthnStatement{oldWeak}, nil},
		"context stated":                 {classes("exact", authnTestStrong), []saml.AuthnStatement{oldStrong}, nil},
		"context is the default":         {classes("", authnTestStrong), []saml.AuthnStatement{strong}, nil},
		"one of several contexts":        {classes("exact", authnTestStrong, authnTestWeak), []saml.AuthnStatement{weak}, nil},
		"weaker context":                 {classes("exact", authnTestStrong), []saml.AuthnStatement{weak}, saml.ErrAuthnContextMismatch},
		"minimum unranked, listed":       {classes("minimum", authnTestStrong), []saml.AuthnStatement{strong}, nil},
		"minimum unranked, other":        {classes("minimum", authnTestWeak), []saml.AuthnStatement{strong}, saml.ErrAuthnContextMismatch},
		"minimum ranked, stronger":       {ranked("minimum", authnTestWeak), []saml.AuthnStatement{strong}, nil},
		"minimum ranked, weaker":         {ranked("minimum", authnTestStrong), []saml.AuthnStatement{weak}, saml.ErrAuthnContextMismatch},
		"better unranked":                {classes("better", authnTestWeak), []saml.AuthnStatement{strong}, saml.ErrAuthnContextMismatch},
		"better ranked":                  {ranked("better", authnTestWeak), []saml.AuthnStatement{strong}, nil},
		"unknown comparison":             {classes("best", authnTestStrong), []saml.AuthnStatement{strong}, saml.ErrAuthnContextMismatch},
		"no context listed":              {classes("exact"), []saml.AuthnStatement{strong}, saml.ErrAuthnContextMismatch},
		"blank context is not a default": {classes("exact", authnTestWeak), []saml.AuthnStatement{authnTestStatement(" ", "", 0)}, saml.ErrAuthnContextMismatch},
		"declaration": {func(sp *samlsp.Provider) {
			spConfig(sp).RequestedAuthnContext = &saml.RequestedAuthnContext{AuthnContextDeclRefs: []string{authnTestDecl}}
		}, []saml.AuthnStatement{authnTestStatement("", authnTestDecl, 0)}, nil},
		"declaration not stated": {func(sp *samlsp.Provider) {
			spConfig(sp).RequestedAuthnContext = &saml.RequestedAuthnContext{AuthnContextDeclRefs: []string{authnTestDecl}}
		}, []saml.AuthnStatement{strong}, saml.ErrAuthnContextMismatch},
		"context without a statement":     {classes("exact", authnTestStrong), nil, saml.ErrInvalidResponse},
		"any statement will do":           {classes("exact", authnTestStrong), []saml.AuthnStatement{weak, strong}, nil},
		"ForceAuthn, now":                 {force, []saml.AuthnStatement{weak}, nil},
		"ForceAuthn, just in time":        {force, []saml.AuthnStatement{authnTestStatement(authnTestWeak, "", saml.DefaultMaxIssueDelay+skew-time.Second)}, nil},
		"ForceAuthn, just too late":       {force, []saml.AuthnStatement{authnTestStatement(authnTestWeak, "", saml.DefaultMaxIssueDelay+skew)}, saml.ErrAuthnTooOld},
		"ForceAuthn, no AuthnInstant":     {force, []saml.AuthnStatement{{AuthnContext: weak.AuthnContext}}, saml.ErrAuthnTooOld},
		"ForceAuthn without a statement":  {force, nil, saml.ErrInvalidResponse},
		"ForceAuthn with MaxAuthnAge":     {all(force, maxAge(24*time.Hour)), []saml.AuthnStatement{oldWeak}, nil},
		"MaxAuthnAge alone":               {maxAge(time.Hour), []saml.AuthnStatement{oldWeak}, saml.ErrAuthnTooOld},
		"one statement must meet both":    {all(force, classes("exact", authnTestStrong)), []saml.AuthnStatement{weak, oldStrong}, saml.ErrAuthnContextMismatch},
		"one statement does meet both":    {all(force, classes("exact", authnTestStrong)), []saml.AuthnStatement{oldWeak, strong}, nil},
		"strong but old, with ForceAuthn": {all(force, classes("exact", authnTestStrong)), []saml.AuthnStatement{oldStrong}, saml.ErrAuthnTooOld},
	} {
		for kind, requestID := range map[string]string{"solicited": "id-request", "unsolicited": ""} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				f := newSPReplayFixture(t)
				store := newTestReplayStore(0)
				spStore(f.sp).ReplayStore = store
				body := f.response(t, requestID, func(assertion *saml.Assertion) { assertion.AuthnStatements = tc.statements })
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
			body := f.response(t, "id-request", func(assertion *saml.Assertion) {
				assertion.AuthnStatements = []saml.AuthnStatement{authnTestStatement(authnTestWeak, authnTestDecl, time.Hour)}
				assertion.AuthnStatements[0].AuthnContext.AuthenticatingAuthorities = []string{"https://other.example.com"}
			})

			spConfig(f.sp).RequestedAuthnContext = &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{authnTestStrong}}

			calls := 0
			spConfig(f.sp).AuthnContextEnforcer = statementEnforcerFunc(func(serviceProvider *saml.EntityDescriptor, requested *saml.RequestedAuthnContext, session *saml.Session) error {
				calls++

				assert.Equal(t, serviceProvider.EntityID, spConfig(f.sp).MetadataURL.String())
				assert.True(t, requested == spConfig(f.sp).RequestedAuthnContext)
				assert.Equal(t, session, &saml.Session{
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

			require.ErrorIs(t, err, saml.ErrAuthnContextMismatch)
			require.ErrorIs(t, err, refused)
		})
	}
}

func TestSPRefusesAnswerToRequestThatTheUserWeakened(t *testing.T) {
	f := newSPReplayFixture(t)
	spConfig(f.sp).RequestedAuthnContext = &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{authnTestStrong}}

	test := &IdentityProviderTest{IDP: *f.idp, SP: *f.sp}
	useSession(test)

	w, id := serveSSOModified(t, test, func(request *saml.AuthnRequest) { request.RequestedAuthnContext = nil })
	doc, response := postedResponse(t, w.Body.String())
	require.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)

	assertion, err := f.parse(elementDocument(t, doc.Root()), id)
	assert.Nil(t, assertion)
	requireOnlyResponseError(t, err, saml.ErrAuthnContextMismatch)
}
