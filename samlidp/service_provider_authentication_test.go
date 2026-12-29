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

func TestSPHoldsAssertionToRequestedAuthentication(t *testing.T) {
	const skew = 3 * time.Minute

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

	ending := func(in time.Duration) saml.AuthnStatement {
		statement := authnTestStatement(authnTestWeak, "", 0)
		statement.SessionNotOnOrAfter = &saml.RelaxedTime{Time: testNow().Add(in)}

		return statement
	}
	ignoreEnd := func(sp *samlsp.Provider) { spConfig(sp).IgnoreSessionNotOnOrAfter = true }

	weak, strong := authnTestStatement(authnTestWeak, "", 0), authnTestStatement(authnTestStrong, "", 0)
	oldWeak, oldStrong := authnTestStatement(authnTestWeak, "", 20*time.Hour), authnTestStatement(authnTestStrong, "", 20*time.Hour)

	testCases := []struct {
		name       string
		configure  func(*samlsp.Provider)
		statements []saml.AuthnStatement
		expected   *saml.StatusError
	}{
		{"NothingRequested", all(), []saml.AuthnStatement{oldWeak}, nil},
		{"NothingRequestedOrStated", all(), nil, saml.ErrInvalidResponse},
		{"ForceAuthnFalse", func(sp *samlsp.Provider) { spConfig(sp).ForceAuthn = new(false) }, []saml.AuthnStatement{oldWeak}, nil},
		{"ContextStated", classes("exact", authnTestStrong), []saml.AuthnStatement{oldStrong}, nil},
		{"ContextIsTheDefault", classes("", authnTestStrong), []saml.AuthnStatement{strong}, nil},
		{"OneOfSeveralContexts", classes("exact", authnTestStrong, authnTestWeak), []saml.AuthnStatement{weak}, nil},
		{"WeakerContext", classes("exact", authnTestStrong), []saml.AuthnStatement{weak}, saml.ErrAuthnContextMismatch},
		{"MinimumUnrankedListed", classes("minimum", authnTestStrong), []saml.AuthnStatement{strong}, nil},
		{"MinimumUnrankedOther", classes("minimum", authnTestWeak), []saml.AuthnStatement{strong}, saml.ErrAuthnContextMismatch},
		{"MinimumRankedStronger", ranked("minimum", authnTestWeak), []saml.AuthnStatement{strong}, nil},
		{"MinimumRankedWeaker", ranked("minimum", authnTestStrong), []saml.AuthnStatement{weak}, saml.ErrAuthnContextMismatch},
		{"BetterUnranked", classes("better", authnTestWeak), []saml.AuthnStatement{strong}, saml.ErrAuthnContextMismatch},
		{"BetterRanked", ranked("better", authnTestWeak), []saml.AuthnStatement{strong}, nil},
		{"UnknownComparison", classes("best", authnTestStrong), []saml.AuthnStatement{strong}, saml.ErrAuthnContextMismatch},
		{"NoContextListed", classes("exact"), []saml.AuthnStatement{strong}, saml.ErrAuthnContextMismatch},
		{"BlankContextIsNotADefault", classes("exact", authnTestWeak), []saml.AuthnStatement{authnTestStatement(" ", "", 0)}, saml.ErrAuthnContextMismatch},
		{"Declaration", func(sp *samlsp.Provider) {
			spConfig(sp).RequestedAuthnContext = &saml.RequestedAuthnContext{AuthnContextDeclRefs: []string{authnTestDecl}}
		}, []saml.AuthnStatement{authnTestStatement("", authnTestDecl, 0)}, nil},
		{"DeclarationNotStated", func(sp *samlsp.Provider) {
			spConfig(sp).RequestedAuthnContext = &saml.RequestedAuthnContext{AuthnContextDeclRefs: []string{authnTestDecl}}
		}, []saml.AuthnStatement{strong}, saml.ErrAuthnContextMismatch},
		{"ContextWithoutAStatement", classes("exact", authnTestStrong), nil, saml.ErrInvalidResponse},
		{"AnyStatementWillDo", classes("exact", authnTestStrong), []saml.AuthnStatement{weak, strong}, nil},
		{"ForceAuthnNow", force, []saml.AuthnStatement{weak}, nil},
		{"ForceAuthnJustInTime", force, []saml.AuthnStatement{authnTestStatement(authnTestWeak, "", saml.DefaultMaxIssueDelay+skew-time.Second)}, nil},
		{"ForceAuthnJustTooLate", force, []saml.AuthnStatement{authnTestStatement(authnTestWeak, "", saml.DefaultMaxIssueDelay+skew)}, saml.ErrAuthnTooOld},
		{"ForceAuthnNoAuthnInstant", force, []saml.AuthnStatement{{AuthnContext: weak.AuthnContext}}, saml.ErrAuthnTooOld},
		{"ForceAuthnWithoutAStatement", force, nil, saml.ErrInvalidResponse},
		{"ForceAuthnWithMaxAuthnAge", all(force, maxAge(24*time.Hour)), []saml.AuthnStatement{oldWeak}, nil},
		{"MaxAuthnAgeAlone", maxAge(time.Hour), []saml.AuthnStatement{oldWeak}, saml.ErrAuthnTooOld},
		{"OneStatementMustMeetBoth", all(force, classes("exact", authnTestStrong)), []saml.AuthnStatement{weak, oldStrong}, saml.ErrAuthnContextMismatch},
		{"OneStatementDoesMeetBoth", all(force, classes("exact", authnTestStrong)), []saml.AuthnStatement{oldWeak, strong}, nil},
		{"SessionThatLasts", all(), []saml.AuthnStatement{ending(time.Hour)}, nil},
		{"SessionThatEndedWithinTheSkew", all(), []saml.AuthnStatement{ending(time.Second - skew)}, nil},
		{"SessionThatEnded", all(), []saml.AuthnStatement{ending(-skew)}, saml.ErrAssertedSessionExpired},
		{"OneOfTheSessionsEnded", all(), []saml.AuthnStatement{ending(time.Hour), ending(-time.Hour)}, saml.ErrAssertedSessionExpired},
		{"SessionThatEndedIsIgnored", ignoreEnd, []saml.AuthnStatement{ending(-time.Hour)}, nil},
		{"StrongButOldWithForceAuthn", all(force, classes("exact", authnTestStrong)), []saml.AuthnStatement{oldStrong}, saml.ErrAuthnTooOld},
	}

	for _, group := range testCases {
		testCases := []struct {
			name string
			have string
		}{{name: "Solicited", have: "id-request"}, {name: "Unsolicited", have: ""}}

		for _, tc := range testCases {
			t.Run(group.name+"/"+tc.name, func(t *testing.T) {
				f := newSPReplayFixture(t)
				store := newTestReplayStore(0)
				spStore(f.sp).ReplayStore = store
				body := f.response(t, tc.have, func(assertion *saml.Assertion) { assertion.AuthnStatements = group.statements })
				group.configure(f.sp)

				assertion, err := f.parse(body, "id-request")
				if group.expected == nil {
					require.NoError(t, err)
					assert.NotNil(t, assertion)

					return
				}

				assert.Nil(t, assertion)
				requireOnlyResponseError(t, err, group.expected)
				assert.Equal(t, store.Len(), 0)
			})
		}
	}
}

func TestSPAsksItsAuthnContextEnforcer(t *testing.T) {
	refused := errors.New("refused")

	testCases := []struct {
		name     string
		expected error
	}{{name: "Accepted", expected: nil}, {name: "Refused", expected: refused}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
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

				return tc.expected
			})

			_, err := f.parse(body, "id-request")

			assert.Equal(t, calls, 1)

			if tc.expected == nil {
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
