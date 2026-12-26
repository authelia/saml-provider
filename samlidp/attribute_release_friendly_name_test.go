// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml"
)

func TestDefaultAttributeReleasePolicyMatchFriendlyName(t *testing.T) {
	yes := true
	friendly := func(friendlyName string) saml.RequestedAttribute {
		return saml.RequestedAttribute{Attribute: saml.Attribute{FriendlyName: friendlyName, NameFormat: saml.AttributeNameFormatBasic}}
	}
	required := friendly("costCenter")
	required.IsRequired = &yes
	requiredValue := required
	requiredValue.Values = []saml.AttributeValue{{Type: "xs:string", Value: "42"}}

	testCases := []struct {
		name                  string
		have                  []saml.RequestedAttribute
		custom                []saml.Attribute
		policy                DefaultAttributeReleasePolicy
		expected              []string
		expectedFriendlyNames []string
		err                   string
	}{
		{name: "ShouldIgnoreFriendlyNameByDefault", have: []saml.RequestedAttribute{friendly("mail")}},
		{
			name: "ShouldMatchFriendlyName", have: []saml.RequestedAttribute{friendly("mail"), friendly("givenName")},
			policy: DefaultAttributeReleasePolicy{MatchFriendlyName: true}, expected: []string{saml.GivenNameAttributeName, saml.MailAttributeName},
		},
		{
			name: "ShouldNotMatchFriendlyNameOfOtherCase", have: []saml.RequestedAttribute{friendly("Mail")},
			policy: DefaultAttributeReleasePolicy{MatchFriendlyName: true},
		},
		{
			name: "ShouldPreferName", have: []saml.RequestedAttribute{{Attribute: saml.Attribute{FriendlyName: "mail", Name: saml.SurnameAttributeName, NameFormat: saml.AttributeNameFormatURI}}},
			policy: DefaultAttributeReleasePolicy{MatchFriendlyName: true}, expected: []string{saml.SurnameAttributeName},
		},
		{
			name: "ShouldNotReleaseAnotherAttributeOfTheSameName", have: []saml.RequestedAttribute{friendly("workMail")},
			custom: []saml.Attribute{{FriendlyName: "workMail", Name: saml.MailAttributeName, NameFormat: saml.AttributeNameFormatURI, Values: []saml.AttributeValue{{Type: "xs:string", Value: "alice@work.example.com"}}}},
			policy: DefaultAttributeReleasePolicy{MatchFriendlyName: true}, expected: []string{saml.MailAttributeName},
			expectedFriendlyNames: []string{"workMail"},
		},
		{
			name: "ShouldReleaseRequiredFriendlyNameThatOneCandidateHasAValueOf", have: []saml.RequestedAttribute{requiredValue},
			custom: []saml.Attribute{
				{FriendlyName: "costCenter", Name: "urn:example:a", Values: []saml.AttributeValue{{Type: "xs:string", Value: "42"}}},
				{FriendlyName: "costCenter", Name: "urn:example:b", Values: []saml.AttributeValue{{Type: "xs:string", Value: "99"}}},
			},
			policy: DefaultAttributeReleasePolicy{MatchFriendlyName: true, EnforceIsRequired: true}, expected: []string{"urn:example:a"},
		},
		{
			name: "ShouldNotReleaseAnAttributeWithoutAName", have: []saml.RequestedAttribute{friendly("mail")},
			custom: []saml.Attribute{{FriendlyName: "secret", Values: []saml.AttributeValue{{Type: "xs:string", Value: "hidden"}}}},
			policy: DefaultAttributeReleasePolicy{MatchFriendlyName: true}, expected: []string{saml.MailAttributeName},
		},
		{
			name: "ShouldNotMatchWithoutEitherName", have: []saml.RequestedAttribute{friendly("")},
			policy: DefaultAttributeReleasePolicy{MatchFriendlyName: true},
		},
		{
			name: "ShouldRefuseMissingRequiredFriendlyName", have: []saml.RequestedAttribute{required},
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
