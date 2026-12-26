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

	for name, tc := range map[string]struct {
		requested *RequestedAuthnContext
		session   Session
		ok        bool
	}{
		"exact":                            {declRefs("", testDeclRef), Session{AuthnContextDeclRef: testDeclRef}, true},
		"any one listed":                   {declRefs("", otherDeclRef, testDeclRef), Session{AuthnContextDeclRef: testDeclRef}, true},
		"another declaration":              {declRefs(AuthnContextComparisonExact, otherDeclRef), Session{AuthnContextDeclRef: testDeclRef}, false},
		"session without a declaration":    {declRefs("", testDeclRef), Session{AuthnContextClassRef: strongClass}, false},
		"kinds do not cross":               {declRefs("", strongClass), Session{AuthnContextClassRef: strongClass}, false},
		"minimum":                          {declRefs(AuthnContextComparisonMinimum, testDeclRef), Session{AuthnContextDeclRef: otherDeclRef}, true},
		"minimum, equal strength":          {declRefs(AuthnContextComparisonMinimum, testDeclRef), Session{AuthnContextDeclRef: equalDeclRef}, true},
		"minimum, equal strength reversed": {declRefs(AuthnContextComparisonMinimum, equalDeclRef), Session{AuthnContextDeclRef: testDeclRef}, true},
		"minimum, both unranked":           {declRefs(AuthnContextComparisonMinimum, "urn:example:unranked:a"), Session{AuthnContextDeclRef: "urn:example:unranked:b"}, false},
		"maximum, equal strength":          {declRefs(AuthnContextComparisonMaximum, testDeclRef), Session{AuthnContextDeclRef: equalDeclRef}, true},
		"maximum, equal strength reversed": {declRefs(AuthnContextComparisonMaximum, equalDeclRef), Session{AuthnContextDeclRef: testDeclRef}, true},
		"maximum, both unranked":           {declRefs(AuthnContextComparisonMaximum, "urn:example:unranked:a"), Session{AuthnContextDeclRef: "urn:example:unranked:b"}, false},
		"better, equal strength":           {declRefs(AuthnContextComparisonBetter, testDeclRef), Session{AuthnContextDeclRef: equalDeclRef}, false},
		"better, equal strength reversed":  {declRefs(AuthnContextComparisonBetter, equalDeclRef), Session{AuthnContextDeclRef: testDeclRef}, false},
		"better, both unranked":            {declRefs(AuthnContextComparisonBetter, "urn:example:unranked:a"), Session{AuthnContextDeclRef: "urn:example:unranked:b"}, false},
		"better, equal":                    {declRefs(AuthnContextComparisonBetter, testDeclRef), Session{AuthnContextDeclRef: testDeclRef}, false},
		"empty declaration requested":      {declRefs("", ""), Session{AuthnContextClassRef: strongClass}, false},
		"class requested of a declaration-only session": {
			&RequestedAuthnContext{AuthnContextClassRefs: []string{transportClass}},
			Session{AuthnContextDeclRef: testDeclRef},
			false,
		},
		"class requested of a session with both": {
			&RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}},
			Session{AuthnContextClassRef: strongClass, AuthnContextDeclRef: testDeclRef},
			true,
		},
		"both kinds requested": {
			&RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}, AuthnContextDeclRefs: []string{testDeclRef}},
			Session{AuthnContextClassRef: strongClass, AuthnContextDeclRef: testDeclRef},
			false,
		},
		"empty class requested": {
			&RequestedAuthnContext{AuthnContextClassRefs: []string{""}},
			Session{AuthnContextDeclRef: testDeclRef},
			false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := enforcer.SatisfiesAuthnContext(context.Background(), nil, tc.requested, &tc.session)
			if tc.ok {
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
	for name, tc := range map[string]struct {
		requested RequestedAuthnContext
		expected  string
	}{
		"classes": {
			RequestedAuthnContext{Comparison: AuthnContextComparisonMinimum, AuthnContextClassRefs: []string{"a", "b"}},
			`<samlp:RequestedAuthnContext Comparison="minimum"><saml:AuthnContextClassRef>a</saml:AuthnContextClassRef><saml:AuthnContextClassRef>b</saml:AuthnContextClassRef></samlp:RequestedAuthnContext>`,
		},
		"declarations without comparison": {
			RequestedAuthnContext{AuthnContextDeclRefs: []string{"c"}},
			`<samlp:RequestedAuthnContext><saml:AuthnContextDeclRef>c</saml:AuthnContextDeclRef></samlp:RequestedAuthnContext>`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			doc := etree.NewDocument()
			doc.SetRoot(tc.requested.Element())
			x, err := doc.WriteToBytes()
			require.NoError(t, err)
			assert.Equal(t, tc.expected, string(x))
		})
	}
}
