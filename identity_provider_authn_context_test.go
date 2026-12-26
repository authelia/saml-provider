// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"encoding/xml"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultAuthnContextEnforcerDeclRefs(t *testing.T) {
	const equalDeclRef = "urn:example:declaration:equal"

	enforcer := DefaultAuthnContextEnforcer{Strength: map[string]int{testDeclRef: 1, equalDeclRef: 1, otherDeclRef: 2}}

	declRefs := func(comparison string, refs ...string) *RequestedAuthnContext {
		return &RequestedAuthnContext{Comparison: comparison, AuthnContextDeclRefs: refs}
	}

	testCases := []struct {
		name          string
		haveRequested *RequestedAuthnContext
		haveSession   Session
		expected      bool
	}{
		{"Exact", declRefs("", testDeclRef), Session{AuthnContextDeclRef: testDeclRef}, true},
		{"AnyOneListed", declRefs("", otherDeclRef, testDeclRef), Session{AuthnContextDeclRef: testDeclRef}, true},
		{"AnotherDeclaration", declRefs(AuthnContextComparisonExact, otherDeclRef), Session{AuthnContextDeclRef: testDeclRef}, false},
		{"SessionWithoutADeclaration", declRefs("", testDeclRef), Session{AuthnContextClassRef: strongClass}, false},
		{"KindsDoNotCross", declRefs("", strongClass), Session{AuthnContextClassRef: strongClass}, false},
		{"Minimum", declRefs(AuthnContextComparisonMinimum, testDeclRef), Session{AuthnContextDeclRef: otherDeclRef}, true},
		{"MinimumEqualStrength", declRefs(AuthnContextComparisonMinimum, testDeclRef), Session{AuthnContextDeclRef: equalDeclRef}, true},
		{"MinimumEqualStrengthReversed", declRefs(AuthnContextComparisonMinimum, equalDeclRef), Session{AuthnContextDeclRef: testDeclRef}, true},
		{"MinimumBothUnranked", declRefs(AuthnContextComparisonMinimum, "urn:example:unranked:a"), Session{AuthnContextDeclRef: "urn:example:unranked:b"}, false},
		{"MaximumEqualStrength", declRefs(AuthnContextComparisonMaximum, testDeclRef), Session{AuthnContextDeclRef: equalDeclRef}, true},
		{"MaximumEqualStrengthReversed", declRefs(AuthnContextComparisonMaximum, equalDeclRef), Session{AuthnContextDeclRef: testDeclRef}, true},
		{"MaximumBothUnranked", declRefs(AuthnContextComparisonMaximum, "urn:example:unranked:a"), Session{AuthnContextDeclRef: "urn:example:unranked:b"}, false},
		{"BetterEqualStrength", declRefs(AuthnContextComparisonBetter, testDeclRef), Session{AuthnContextDeclRef: equalDeclRef}, false},
		{"BetterEqualStrengthReversed", declRefs(AuthnContextComparisonBetter, equalDeclRef), Session{AuthnContextDeclRef: testDeclRef}, false},
		{"BetterBothUnranked", declRefs(AuthnContextComparisonBetter, "urn:example:unranked:a"), Session{AuthnContextDeclRef: "urn:example:unranked:b"}, false},
		{"BetterEqual", declRefs(AuthnContextComparisonBetter, testDeclRef), Session{AuthnContextDeclRef: testDeclRef}, false},
		{"EmptyDeclarationRequested", declRefs("", ""), Session{AuthnContextClassRef: strongClass}, false},
		{
			"ClassRequestedOfADeclarationOnlySession",
			&RequestedAuthnContext{AuthnContextClassRefs: []string{transportClass}},
			Session{AuthnContextDeclRef: testDeclRef},
			false,
		},
		{
			"ClassRequestedOfASessionWithBoth",
			&RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}},
			Session{AuthnContextClassRef: strongClass, AuthnContextDeclRef: testDeclRef},
			true,
		},
		{
			"BothKindsRequested",
			&RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}, AuthnContextDeclRefs: []string{testDeclRef}},
			Session{AuthnContextClassRef: strongClass, AuthnContextDeclRef: testDeclRef},
			false,
		},
		{
			"EmptyClassRequested",
			&RequestedAuthnContext{AuthnContextClassRefs: []string{""}},
			Session{AuthnContextDeclRef: testDeclRef},
			false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := enforcer.SatisfiesAuthnContext(context.Background(), nil, tc.haveRequested, &tc.haveSession)
			if tc.expected {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestDefaultAuthnContextEnforcerRanksForEachServiceProvider(t *testing.T) {
	enforcer := DefaultAuthnContextEnforcer{
		Strength: map[string]int{weakClass: 1, strongClass: 2},
		ServiceProviderStrength: map[string]map[string]int{
			testServiceProviderEntityID: {weakClass: 2, strongClass: 1},
			persistentTestOther:         {},
		},
	}

	minimum := &RequestedAuthnContext{Comparison: AuthnContextComparisonMinimum, AuthnContextClassRefs: []string{weakClass}}
	session := &Session{AuthnContextClassRef: strongClass}

	assert.NoError(t, enforcer.SatisfiesAuthnContext(context.Background(), nil, minimum, session))
	assert.NoError(t, enforcer.SatisfiesAuthnContext(context.Background(), &EntityDescriptor{EntityID: "https://unlisted.example.com"}, minimum, session))
	assert.Error(t, enforcer.SatisfiesAuthnContext(context.Background(), &EntityDescriptor{EntityID: testServiceProviderEntityID}, minimum, session))
	assert.Error(t, enforcer.SatisfiesAuthnContext(context.Background(), &EntityDescriptor{EntityID: persistentTestOther}, minimum, session))
	assert.NoError(t, enforcer.SatisfiesAuthnContext(context.Background(), &EntityDescriptor{EntityID: persistentTestOther}, &RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}}, session))
}

func TestRequestedAuthnContextKeepsEveryReference(t *testing.T) {
	const input = `<samlp:RequestedAuthnContext xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Comparison="minimum">` +
		`<saml:AuthnContextClassRef>a</saml:AuthnContextClassRef><saml:AuthnContextClassRef>b</saml:AuthnContextClassRef>` +
		`</samlp:RequestedAuthnContext>`

	var actual RequestedAuthnContext
	require.NoError(t, xml.Unmarshal([]byte(input), &actual))
	assert.Equal(t, actual.Comparison, AuthnContextComparisonMinimum)
	assert.Equal(t, actual.AuthnContextClassRefs, []string{"a", "b"})

	const declarations = `<samlp:RequestedAuthnContext xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">` +
		`<saml:AuthnContextDeclRef>c</saml:AuthnContextDeclRef><saml:AuthnContextDeclRef>d</saml:AuthnContextDeclRef>` +
		`</samlp:RequestedAuthnContext>`

	actual = RequestedAuthnContext{}
	require.NoError(t, xml.Unmarshal([]byte(declarations), &actual))
	assert.Equal(t, actual.AuthnContextDeclRefs, []string{"c", "d"})
	assert.Len(t, actual.AuthnContextClassRefs, 0)
}

func TestRequestedAuthnContextElement(t *testing.T) {
	testCases := []struct {
		name      string
		requested RequestedAuthnContext
		expected  string
	}{
		{
			"Classes",
			RequestedAuthnContext{Comparison: AuthnContextComparisonMinimum, AuthnContextClassRefs: []string{"a", "b"}},
			`<samlp:RequestedAuthnContext Comparison="minimum"><saml:AuthnContextClassRef>a</saml:AuthnContextClassRef><saml:AuthnContextClassRef>b</saml:AuthnContextClassRef></samlp:RequestedAuthnContext>`,
		},
		{
			"DeclarationsWithoutComparison",
			RequestedAuthnContext{AuthnContextDeclRefs: []string{"c"}},
			`<samlp:RequestedAuthnContext><saml:AuthnContextDeclRef>c</saml:AuthnContextDeclRef></samlp:RequestedAuthnContext>`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			doc := etree.NewDocument()
			doc.SetRoot(tc.requested.Element())
			x, err := doc.WriteToBytes()
			require.NoError(t, err)
			assert.Equal(t, tc.expected, string(x))
		})
	}
}
