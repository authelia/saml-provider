// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDefaultAttributeReleasePolicyMatchFriendlyName(t *testing.T) {
	yes := true
	friendly := func(friendlyName string) RequestedAttribute {
		return RequestedAttribute{Attribute: Attribute{FriendlyName: friendlyName, NameFormat: AttributeNameFormatBasic}}
	}
	required := friendly("costCenter")
	required.IsRequired = &yes
	requiredValue := required
	requiredValue.Values = []AttributeValue{{Type: "xs:string", Value: "42"}}

	testCases := []struct {
		name                  string
		have                  []RequestedAttribute
		custom                []Attribute
		policy                DefaultAttributeReleasePolicy
		expected              []string
		expectedFriendlyNames []string
		err                   string
	}{
		{name: "ShouldIgnoreFriendlyNameByDefault", have: []RequestedAttribute{friendly("mail")}},
		{
			name: "ShouldMatchFriendlyName", have: []RequestedAttribute{friendly("mail"), friendly("givenName")},
			policy: DefaultAttributeReleasePolicy{MatchFriendlyName: true}, expected: []string{GivenNameAttributeName, MailAttributeName},
		},
		{
			name: "ShouldNotMatchFriendlyNameOfOtherCase", have: []RequestedAttribute{friendly("Mail")},
			policy: DefaultAttributeReleasePolicy{MatchFriendlyName: true},
		},
		{
			name: "ShouldPreferName", have: []RequestedAttribute{{Attribute: Attribute{FriendlyName: "mail", Name: SurnameAttributeName, NameFormat: AttributeNameFormatURI}}},
			policy: DefaultAttributeReleasePolicy{MatchFriendlyName: true}, expected: []string{SurnameAttributeName},
		},
		{
			name: "ShouldNotReleaseAnotherAttributeOfTheSameName", have: []RequestedAttribute{friendly("workMail")},
			custom: []Attribute{{FriendlyName: "workMail", Name: MailAttributeName, NameFormat: AttributeNameFormatURI, Values: []AttributeValue{{Type: "xs:string", Value: "alice@work.example.com"}}}},
			policy: DefaultAttributeReleasePolicy{MatchFriendlyName: true}, expected: []string{MailAttributeName},
			expectedFriendlyNames: []string{"workMail"},
		},
		{
			name: "ShouldReleaseRequiredFriendlyNameThatOneCandidateHasAValueOf", have: []RequestedAttribute{requiredValue},
			custom: []Attribute{
				{FriendlyName: "costCenter", Name: "urn:example:a", Values: []AttributeValue{{Type: "xs:string", Value: "42"}}},
				{FriendlyName: "costCenter", Name: "urn:example:b", Values: []AttributeValue{{Type: "xs:string", Value: "99"}}},
			},
			policy: DefaultAttributeReleasePolicy{MatchFriendlyName: true, EnforceIsRequired: true}, expected: []string{"urn:example:a"},
		},
		{
			name: "ShouldNotReleaseAnAttributeWithoutAName", have: []RequestedAttribute{friendly("mail")},
			custom: []Attribute{{FriendlyName: "secret", Values: []AttributeValue{{Type: "xs:string", Value: "hidden"}}}},
			policy: DefaultAttributeReleasePolicy{MatchFriendlyName: true}, expected: []string{MailAttributeName},
		},
		{
			name: "ShouldNotMatchWithoutEitherName", have: []RequestedAttribute{friendly("")},
			policy: DefaultAttributeReleasePolicy{MatchFriendlyName: true},
		},
		{
			name: "ShouldRefuseMissingRequiredFriendlyName", have: []RequestedAttribute{required},
			policy: DefaultAttributeReleasePolicy{MatchFriendlyName: true, EnforceIsRequired: true}, err: `"costCenter"`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.Config().AttributeReleasePolicy = tc.policy

			req := attributeReleaseRequest(t, test, "", service(0, nil, tc.have...))
			session := attributeReleaseSession()
			session.CustomAttributes = append(session.CustomAttributes, tc.custom...)

			if tc.err != "" {
				assert.Contains(t, errorText(releaseError(t, req, session)), tc.err)

				return
			}

			released := releasedAttributes(t, req, session)

			assert.Equal(t, sorted(tc.expected...), sortedAttributeNames(released))

			if tc.expectedFriendlyNames != nil {
				var friendlyNames []string
				for _, attribute := range released {
					friendlyNames = append(friendlyNames, attribute.FriendlyName)
				}

				assert.Equal(t, sorted(tc.expectedFriendlyNames...), sorted(friendlyNames...))
			}
		})
	}
}
