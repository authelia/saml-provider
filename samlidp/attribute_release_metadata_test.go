// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"encoding/xml"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestDefaultAttributeReleasePolicySubjectIDRequirement(t *testing.T) {
	testCases := []struct {
		name             string
		haveRequirement  string
		haveSubjectID    bool
		havePairwiseID   bool
		haveRequested    []saml.RequestedAttribute
		expectedReleased []string
		expected         bool
	}{
		{name: "SubjectID", haveRequirement: "subject-id", haveSubjectID: true, havePairwiseID: true, expectedReleased: []string{saml.SubjectIDAttributeName}},
		{name: "SubjectIDWithoutOne", haveRequirement: "subject-id", havePairwiseID: true, expected: true},
		{name: "PairwiseID", haveRequirement: "pairwise-id", haveSubjectID: true, havePairwiseID: true, expectedReleased: []string{saml.PairwiseIDAttributeName}},
		{name: "PairwiseIDWithoutOne", haveRequirement: "pairwise-id", haveSubjectID: true, expected: true},
		{name: "AnyPrefersThePairwiseID", haveRequirement: "any", haveSubjectID: true, havePairwiseID: true, expectedReleased: []string{saml.PairwiseIDAttributeName}},
		{name: "AnyWithOnlyASubjectID", haveRequirement: "any", haveSubjectID: true, expectedReleased: []string{saml.SubjectIDAttributeName}},
		{name: "AnyWithOnlyAPairwiseID", haveRequirement: "any", havePairwiseID: true, expectedReleased: []string{saml.PairwiseIDAttributeName}},
		{name: "AnyWithNeither", haveRequirement: "any", expected: true},
		{name: "None", haveRequirement: "none", haveSubjectID: true, havePairwiseID: true},
		{name: "NoneWithNeither", haveRequirement: "none"},
		{
			name: "NoneWithholdsOneThatIsRequestedByName", haveRequirement: "none", haveSubjectID: true, havePairwiseID: true,
			haveRequested:    []saml.RequestedAttribute{requested(saml.SubjectIDAttributeName, uriAttrNameFormat), requested(mailAttributeName, uriAttrNameFormat)},
			expectedReleased: []string{mailAttributeName},
		},
		{
			name: "TheRequirementDecidesOverARequestedAttribute", haveRequirement: "pairwise-id", haveSubjectID: true, havePairwiseID: true,
			haveRequested:    []saml.RequestedAttribute{requested(saml.SubjectIDAttributeName, uriAttrNameFormat)},
			expectedReleased: []string{saml.PairwiseIDAttributeName},
		},
		{
			name: "TheOneThatIsRequiredAndRequestedIsStatedOnce", haveRequirement: "subject-id", haveSubjectID: true, havePairwiseID: true,
			haveRequested:    []saml.RequestedAttribute{requested(saml.SubjectIDAttributeName, uriAttrNameFormat)},
			expectedReleased: []string{saml.SubjectIDAttributeName},
		},
		{
			name: "WithOtherRequestedAttributes", haveRequirement: "any", haveSubjectID: true, havePairwiseID: true,
			haveRequested:    []saml.RequestedAttribute{requested(mailAttributeName, uriAttrNameFormat)},
			expectedReleased: []string{mailAttributeName, saml.PairwiseIDAttributeName},
		},
		{name: "NotSignalled", haveSubjectID: true, havePairwiseID: true},
		{
			name: "NotSignalledAndRequestedByName", haveSubjectID: true, havePairwiseID: true,
			haveRequested:    []saml.RequestedAttribute{requested(saml.SubjectIDAttributeName, uriAttrNameFormat), requested(saml.PairwiseIDAttributeName, uriAttrNameFormat)},
			expectedReleased: []string{saml.SubjectIDAttributeName, saml.PairwiseIDAttributeName},
		},
		{
			name: "AValueTheProfileDoesNotDefineIsNoSignal", haveRequirement: "both", haveSubjectID: true, havePairwiseID: true,
			haveRequested:    []saml.RequestedAttribute{requested(saml.SubjectIDAttributeName, uriAttrNameFormat)},
			expectedReleased: []string{saml.SubjectIDAttributeName},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			setup := func(policy DefaultAttributeReleasePolicy) (*AuthnRequest, *saml.Session) {
				test := NewIdentityProviderTest(t, applyKey)
				test.Config().AttributeReleasePolicy = policy

				if tc.havePairwiseID {
					test.Config().NameIDProvider = pairwiseTestProvider()
				}

				session := attributeReleaseSession()
				if !tc.haveSubjectID {
					session.SubjectID = ""
				}

				var services []saml.AttributeConsumingService
				if tc.haveRequested != nil {
					services = append(services, service(0, nil, tc.haveRequested...))
				}

				req := attributeReleaseRequest(t, test, "", services...)
				if tc.haveRequirement != "" {
					signal(req, entityAttribute(saml.SubjectIDRequirementAttributeName, tc.haveRequirement))
				}

				return req, session
			}

			req, session := setup(DefaultAttributeReleasePolicy{})
			assert.Equal(t, sortedAttributeNames(releasedAttributes(t, req, session)), sorted(tc.expectedReleased...))

			req, session = setup(DefaultAttributeReleasePolicy{EnforceSubjectIDRequirement: true})

			if tc.expected {
				err := releaseError(t, req, session)
				assertRequiredAttributeUnavailable(t, err)
				assert.Contains(t, errorText(err), tc.haveRequirement)

				return
			}

			assert.Equal(t, sortedAttributeNames(releasedAttributes(t, req, session)), sorted(tc.expectedReleased...))
		})
	}
}

func TestDefaultAttributeReleasePolicySubjectIDRequirementWithoutAService(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req := signal(attributeReleaseRequest(t, test, "7", service(0, nil, requested(mailAttributeName, uriAttrNameFormat))),
		entityAttribute(saml.SubjectIDRequirementAttributeName, "subject-id"))

	attributes := releasedAttributes(t, req, attributeReleaseSession())
	require.Len(t, attributes, 1)
	assert.Equal(t, attributes[0], subjectIdentifierAttribute(saml.SubjectIDAttributeName, "alice@example.com"))
}

func TestDefaultAttributeReleasePolicySubjectIDRequirementIgnoresOtherFormats(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	session := &saml.Session{ID: "s", UserName: "alice", CustomAttributes: []saml.Attribute{{
		Name: saml.SubjectIDAttributeName, NameFormat: basicAttrNameFormat, Values: []saml.AttributeValue{{Type: "xs:string", Value: "local"}},
	}}}

	req := signal(attributeReleaseRequest(t, test, ""), entityAttribute(saml.SubjectIDRequirementAttributeName, "subject-id"))
	assert.Len(t, releasedAttributes(t, req, session), 0)
}

func TestDefaultAttributeReleasePolicyLogsUnmetSubjectIDRequirement(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	var logged bytes.Buffer

	test.Config().Observer = logObserver(&logged)

	req := signal(attributeReleaseRequest(t, test, ""), entityAttribute(saml.SubjectIDRequirementAttributeName, "pairwise-id"))
	assert.Len(t, releasedAttributes(t, req, attributeReleaseSession()), 0)
	assert.Contains(t, logged.String(), "pairwise-id")
	assert.False(t, strings.Contains(logged.String(), "alice"))
}

func TestDefaultAttributeReleasePolicyEntityCategoryBundles(t *testing.T) {
	const (
		displayName = "urn:oid:2.16.840.1.113730.3.1.241"
		givenName   = "urn:oid:2.5.4.42"
		sn          = "urn:oid:2.5.4.4"
		eppn        = "urn:oid:1.3.6.1.4.1.5923.1.1.1.6"
		scoped      = "urn:oid:1.3.6.1.4.1.5923.1.1.1.9"
		assurance   = "urn:oid:1.3.6.1.4.1.5923.1.1.1.11"
		homeOrg     = "urn:oid:1.3.6.1.4.1.25178.1.2.9"
	)

	testCases := []struct {
		name             string
		haveCategories   []string
		haveEnabled      map[string][]saml.Attribute
		haveRequested    []saml.RequestedAttribute
		expectedReleased []string
	}{
		{
			name:             "ResearchAndScholarship",
			haveCategories:   []string{saml.EntityCategoryResearchAndScholarship},
			haveEnabled:      everyBuiltInBundle(),
			expectedReleased: []string{eppn, mailAttributeName, displayName, givenName, sn, scoped},
		},
		{
			name:             "Personalized",
			haveCategories:   []string{saml.EntityCategoryPersonalized},
			haveEnabled:      everyBuiltInBundle(),
			expectedReleased: []string{saml.SubjectIDAttributeName, displayName, givenName, sn, mailAttributeName, scoped, assurance, homeOrg},
		},
		{
			name:             "Pseudonymous",
			haveCategories:   []string{saml.EntityCategoryPseudonymous},
			haveEnabled:      everyBuiltInBundle(),
			expectedReleased: []string{saml.PairwiseIDAttributeName, scoped, assurance, homeOrg},
		},
		{
			name:             "Anonymous",
			haveCategories:   []string{saml.EntityCategoryAnonymous},
			haveEnabled:      everyBuiltInBundle(),
			expectedReleased: []string{scoped, homeOrg},
		},
		{
			name:           "ACategoryThatIsNotEnabledReleasesNothing",
			haveCategories: []string{saml.EntityCategoryResearchAndScholarship, saml.EntityCategoryPersonalized},
			haveEnabled:    map[string][]saml.Attribute{saml.EntityCategoryAnonymous: AnonymousAccessAttributes()},
		},
		{
			name:           "NoCategoryIsEnabledByDefault",
			haveCategories: []string{saml.EntityCategoryResearchAndScholarship, saml.EntityCategoryPersonalized, saml.EntityCategoryPseudonymous, saml.EntityCategoryAnonymous},
		},
		{
			name:             "OnlyTheEnabledCategoryOfSeveral",
			haveCategories:   []string{saml.EntityCategoryPersonalized, saml.EntityCategoryAnonymous},
			haveEnabled:      map[string][]saml.Attribute{saml.EntityCategoryAnonymous: AnonymousAccessAttributes()},
			expectedReleased: []string{scoped, homeOrg},
		},
		{
			name:             "AServiceProviderInNoCategory",
			haveEnabled:      everyBuiltInBundle(),
			expectedReleased: nil,
		},
		{
			name:             "CodeOfConductHasNoBundle",
			haveCategories:   []string{saml.EntityCategoryCodeOfConductV1, saml.EntityCategoryCodeOfConductV2},
			haveEnabled:      everyBuiltInBundle(),
			haveRequested:    []saml.RequestedAttribute{requested(mailAttributeName, uriAttrNameFormat)},
			expectedReleased: []string{mailAttributeName},
		},
		{
			name:             "TheUnionOfTheBundleAndWhatIsRequested",
			haveCategories:   []string{saml.EntityCategoryAnonymous},
			haveEnabled:      everyBuiltInBundle(),
			haveRequested:    []saml.RequestedAttribute{requested(uidAttributeName, uriAttrNameFormat), requested(scoped, uriAttrNameFormat), requested("employeeNumber", "")},
			expectedReleased: []string{uidAttributeName, scoped, homeOrg, "employeeNumber"},
		},
		{
			name:             "TheUnionOfTwoBundles",
			haveCategories:   []string{saml.EntityCategoryResearchAndScholarship, saml.EntityCategoryPseudonymous},
			haveEnabled:      everyBuiltInBundle(),
			expectedReleased: []string{eppn, mailAttributeName, displayName, givenName, sn, scoped, saml.PairwiseIDAttributeName, assurance, homeOrg},
		},
		{
			name:             "ABundleOfTheOperator",
			haveCategories:   []string{"https://federation.example.org/category/library"},
			haveEnabled:      map[string][]saml.Attribute{"https://federation.example.org/category/library": {{Name: "employeeNumber"}}},
			expectedReleased: []string{"employeeNumber"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.Config().NameIDProvider = pairwiseTestProvider()
			test.Config().AttributeReleasePolicy = DefaultAttributeReleasePolicy{EntityCategoryAttributes: tc.haveEnabled}

			var services []saml.AttributeConsumingService
			if tc.haveRequested != nil {
				services = append(services, service(0, nil, tc.haveRequested...))
			}

			req := attributeReleaseRequest(t, test, "", services...)
			if tc.haveCategories != nil {
				signal(req, entityAttribute(saml.EntityCategoryAttributeName, tc.haveCategories...))
			}

			assert.Equal(t, sortedAttributeNames(releasedAttributes(t, req, bundleSession())), sorted(tc.expectedReleased...))
		})
	}
}

func TestBuiltInBundlesNameAttributesByURI(t *testing.T) {
	for category, bundle := range everyBuiltInBundle() {
		assert.True(t, len(bundle) != 0, category)

		for _, attribute := range bundle {
			assert.Equal(t, attribute.NameFormat, uriAttrNameFormat, attribute.Name)
			assert.True(t, attribute.FriendlyName != "", attribute.Name)
			assert.Len(t, attribute.Values, 0, attribute.Name)
		}
	}

	first := ResearchAndScholarshipAttributes()
	first[0].Name = "changed"

	assert.True(t, ResearchAndScholarshipAttributes()[0].Name != "changed")
}

func TestDefaultAttributeReleasePolicyEntityCategoryBundleOmitsWhatTheSessionLacks(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().AttributeReleasePolicy = DefaultAttributeReleasePolicy{EntityCategoryAttributes: everyBuiltInBundle()}

	req := signal(attributeReleaseRequest(t, test, ""), entityAttribute(saml.EntityCategoryAttributeName, saml.EntityCategoryPersonalized))
	session := &saml.Session{ID: "s", UserName: "alice", UserEmail: "alice@example.com", UserCommonName: "Alice Smith"}

	assert.Equal(t, attributeNames(releasedAttributes(t, req, session)), []string{mailAttributeName})
}

func TestDefaultAttributeReleasePolicyEntityCategoryBundleValues(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().AttributeReleasePolicy = DefaultAttributeReleasePolicy{EntityCategoryAttributes: map[string][]saml.Attribute{
		saml.EntityCategoryAnonymous: {{
			Name: saml.EduPersonAssuranceAttributeName, NameFormat: uriAttrNameFormat,
			Values: []saml.AttributeValue{{Type: "xs:string", Value: "https://refeds.org/assurance"}},
		}},
	}}

	req := signal(attributeReleaseRequest(t, test, ""), entityAttribute(saml.EntityCategoryAttributeName, saml.EntityCategoryAnonymous))
	attributes := releasedAttributes(t, req, bundleSession())
	require.Len(t, attributes, 1)
	assert.Equal(t, queryAttributeValues(attributes[0]), []string{"https://refeds.org/assurance"})
}

func TestDefaultAttributeReleasePolicyEntityCategoryTrust(t *testing.T) {
	for _, trusted := range []bool{true, false} {
		test := NewIdentityProviderTest(t, applyKey)

		var asked *saml.EntityDescriptor

		test.Config().AttributeReleasePolicy = DefaultAttributeReleasePolicy{
			EntityCategoryAttributes: everyBuiltInBundle(),
			EntityCategoryTrust: func(serviceProvider *saml.EntityDescriptor) bool {
				asked = serviceProvider

				return trusted
			},
		}

		req := signal(attributeReleaseRequest(t, test, "", service(0, nil, requested(uidAttributeName, uriAttrNameFormat))),
			entityAttribute(saml.EntityCategoryAttributeName, saml.EntityCategoryAnonymous),
			entityAttribute(saml.SubjectIDRequirementAttributeName, "subject-id"))

		expected := []string{uidAttributeName, saml.SubjectIDAttributeName}
		if trusted {
			expected = append(expected, "urn:oid:1.3.6.1.4.1.5923.1.1.1.9")
		}

		assert.Equal(t, sortedAttributeNames(releasedAttributes(t, req, attributeReleaseSession())), sorted(expected...))
		assert.True(t, asked == req.serviceProviderMetadata)
	}
}

func TestDefaultAttributeReleasePolicySubjectIDRequirementDecidesOverBundles(t *testing.T) {
	testCases := []struct {
		name      string
		haveInput string
		have      []string
	}{
		{name: "Empty", haveInput: "", have: []string{saml.SubjectIDAttributeName, saml.PairwiseIDAttributeName}},
		{name: "SubjectID", haveInput: "subject-id", have: []string{saml.SubjectIDAttributeName}},
		{name: "PairwiseID", haveInput: "pairwise-id", have: []string{saml.PairwiseIDAttributeName}},
		{name: "Any", haveInput: "any", have: []string{saml.PairwiseIDAttributeName}},
		{name: "None", haveInput: "none", have: nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.Config().NameIDProvider = pairwiseTestProvider()
			test.Config().AttributeReleasePolicy = DefaultAttributeReleasePolicy{EntityCategoryAttributes: map[string][]saml.Attribute{
				saml.EntityCategoryPersonalized: {{Name: saml.SubjectIDAttributeName, NameFormat: uriAttrNameFormat}},
				saml.EntityCategoryPseudonymous: {{Name: saml.PairwiseIDAttributeName, NameFormat: uriAttrNameFormat}},
			}}

			attributes := []saml.Attribute{entityAttribute(saml.EntityCategoryAttributeName, saml.EntityCategoryPersonalized, saml.EntityCategoryPseudonymous)}
			if tc.haveInput != "" {
				attributes = append(attributes, entityAttribute(saml.SubjectIDRequirementAttributeName, tc.haveInput))
			}

			req := signal(attributeReleaseRequest(t, test, ""), attributes...)
			assert.Equal(t, sortedAttributeNames(releasedAttributes(t, req, attributeReleaseSession())), sorted(tc.have...))
		})
	}
}

func TestDefaultAttributeReleasePolicyIsRequired(t *testing.T) {
	isRequired := func(attribute saml.RequestedAttribute, required bool) saml.RequestedAttribute {
		attribute.IsRequired = &required

		return attribute
	}

	const displayName = "urn:oid:2.16.840.1.113730.3.1.241"

	testCases := []struct {
		name             string
		haveRequested    []saml.RequestedAttribute
		haveRequirement  string
		expectedReleased []string
		expected         []string
	}{
		{
			name:             "Available",
			haveRequested:    []saml.RequestedAttribute{isRequired(requested(mailAttributeName, uriAttrNameFormat), true), requested(displayName, uriAttrNameFormat)},
			expectedReleased: []string{mailAttributeName},
		},
		{
			name:             "NotAvailable",
			haveRequested:    []saml.RequestedAttribute{isRequired(requested(mailAttributeName, uriAttrNameFormat), true), isRequired(requested(displayName, uriAttrNameFormat), true)},
			expectedReleased: []string{mailAttributeName},
			expected:         []string{displayName},
		},
		{
			name:             "NotRequired",
			haveRequested:    []saml.RequestedAttribute{isRequired(requested(displayName, uriAttrNameFormat), false), requested(mailAttributeName, uriAttrNameFormat)},
			expectedReleased: []string{mailAttributeName},
		},
		{
			name:          "NoneOfTheValuesThatAreRequired",
			haveRequested: []saml.RequestedAttribute{isRequired(requested(affiliationAttributeName, uriAttrNameFormat, "Auditors"), true)},
			expected:      []string{affiliationAttributeName},
		},
		{
			name:             "OneOfTheValuesThatAreRequired",
			haveRequested:    []saml.RequestedAttribute{isRequired(requested(affiliationAttributeName, uriAttrNameFormat, "Auditors", "Users"), true)},
			expectedReleased: []string{affiliationAttributeName},
		},
		{
			name:             "UnderANameOfTheServiceProvider",
			haveRequested:    []saml.RequestedAttribute{isRequired(requested("email", basicAttrNameFormat), true), isRequired(requested("department", basicAttrNameFormat), true)},
			expectedReleased: []string{"email"},
			expected:         []string{"department"},
		},
		{
			name:            "FilteredByTheSubjectIdentifierRequirement",
			haveRequested:   []saml.RequestedAttribute{isRequired(requested(saml.SubjectIDAttributeName, uriAttrNameFormat), true)},
			haveRequirement: "none",
			expected:        []string{saml.SubjectIDAttributeName},
		},
		{
			name:             "MetByTheSubjectIdentifierRequirement",
			haveRequested:    []saml.RequestedAttribute{isRequired(requested(saml.SubjectIDAttributeName, uriAttrNameFormat), true)},
			haveRequirement:  "subject-id",
			expectedReleased: []string{saml.SubjectIDAttributeName},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			setup := func(policy AttributeReleasePolicy) *AuthnRequest {
				test := NewIdentityProviderTest(t, applyKey)
				test.Config().AttributeReleasePolicy = policy

				req := attributeReleaseRequest(t, test, "", service(0, nil, tc.haveRequested...))
				if tc.haveRequirement != "" {
					signal(req, entityAttribute(saml.SubjectIDRequirementAttributeName, tc.haveRequirement))
				}

				return req
			}

			assert.Equal(t, sortedAttributeNames(releasedAttributes(t, setup(nil), attributeReleaseSession())), sorted(tc.expectedReleased...))

			req := setup(DefaultAttributeReleasePolicy{EnforceIsRequired: true})

			if tc.expected == nil {
				assert.Equal(t, sortedAttributeNames(releasedAttributes(t, req, attributeReleaseSession())), sorted(tc.expectedReleased...))

				return
			}

			err := releaseError(t, req, attributeReleaseSession())
			assertRequiredAttributeUnavailable(t, err)

			for _, name := range tc.expected {
				assert.Contains(t, errorText(err), name)
			}

			for _, value := range []string{"alice", "Smith", "Users"} {
				assert.False(t, strings.Contains(err.Error(), value))
			}
		})
	}
}

func TestDefaultAttributeReleasePolicyIsRequiredOfTheSelectedService(t *testing.T) {
	required := true
	wanted := requested("urn:oid:2.16.840.1.113730.3.1.241", uriAttrNameFormat)
	wanted.IsRequired = &required

	test := NewIdentityProviderTest(t, applyKey)
	test.Config().AttributeReleasePolicy = DefaultAttributeReleasePolicy{EnforceIsRequired: true}

	req := attributeReleaseRequest(t, test, "1", service(0, nil, wanted), service(1, nil, requested(mailAttributeName, uriAttrNameFormat)))
	assert.Equal(t, attributeNames(releasedAttributes(t, req, attributeReleaseSession())), []string{mailAttributeName})
}

func TestServeSSOAnswersUnavailableRequiredAttributeWithResponder(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().AttributeReleasePolicy = DefaultAttributeReleasePolicy{EnforceIsRequired: true, EnforceSubjectIDRequirement: true}

	testCases := []struct {
		name string
		have func(metadata *saml.EntityDescriptor)
	}{
		{name: "IsRequired", have: func(metadata *saml.EntityDescriptor) {
			required := true
			wanted := requested("urn:oid:2.16.840.1.113730.3.1.241", uriAttrNameFormat)
			wanted.IsRequired = &required
			metadata.SPSSODescriptors[0].AttributeConsumingServices = []saml.AttributeConsumingService{service(0, nil, wanted)}
		}},
		{name: "SubjectIDReq", have: func(metadata *saml.EntityDescriptor) {
			metadata.Extensions = &saml.Extensions{EntityAttributes: &saml.EntityAttributes{Attributes: []saml.Attribute{
				entityAttribute(saml.SubjectIDRequirementAttributeName, "pairwise-id"),
			}}}
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req := attributeReleaseRequest(t, test, "")
			tc.have(req.serviceProviderMetadata)

			err := releaseError(t, req, attributeReleaseSession())
			assertRequiredAttributeUnavailable(t, err)
			assert.Nil(t, req.Assertion)
		})
	}
}

func TestDefaultAttributeReleasePolicyFederationFixture(t *testing.T) {
	const (
		eppn        = "urn:oid:1.3.6.1.4.1.5923.1.1.1.6"
		displayName = "urn:oid:2.16.840.1.113730.3.1.241"
		givenName   = "urn:oid:2.5.4.42"
		sn          = "urn:oid:2.5.4.4"
		scoped      = "urn:oid:1.3.6.1.4.1.5923.1.1.1.9"
	)

	setup := func(policy AttributeReleasePolicy, pairwise bool) *AuthnRequest {
		metadata, err := ParseServiceProviderMetadata(golden.Get(t, "metadata/sp_extensions.xml"))
		require.NoError(t, err)

		test := NewIdentityProviderTest(t, applyKey)
		test.Config().AttributeReleasePolicy = policy

		if pairwise {
			test.Config().NameIDProvider = pairwiseTestProvider()
		}

		req := attributeReleaseRequest(t, test, "")
		req.serviceProviderMetadata = metadata
		req.spSSODescriptor = &metadata.SPSSODescriptors[0]
		req.acsEndpoint = &metadata.SPSSODescriptors[0].AssertionConsumerServices[0]

		return req
	}

	t.Run("DefaultPolicy", func(t *testing.T) {
		attributes := releasedAttributes(t, setup(nil, true), bundleSession())
		assert.Equal(t, sortedAttributeNames(attributes), sorted(eppn, saml.PairwiseIDAttributeName))
	})

	t.Run("DefaultPolicyWithoutAPairwiseID", func(t *testing.T) {
		attributes := releasedAttributes(t, setup(nil, false), bundleSession())
		assert.Equal(t, attributeNames(attributes), []string{eppn})
	})

	t.Run("ResearchAndScholarshipEnabled", func(t *testing.T) {
		policy := DefaultAttributeReleasePolicy{
			EntityCategoryAttributes:    map[string][]saml.Attribute{saml.EntityCategoryResearchAndScholarship: ResearchAndScholarshipAttributes()},
			EnforceIsRequired:           true,
			EnforceSubjectIDRequirement: true,
		}

		attributes := releasedAttributes(t, setup(policy, true), bundleSession())
		assert.Equal(t, sortedAttributeNames(attributes),
			sorted(eppn, mailAttributeName, displayName, givenName, sn, scoped, saml.PairwiseIDAttributeName))
	})

	t.Run("EnforcedWithoutAPairwiseID", func(t *testing.T) {
		policy := DefaultAttributeReleasePolicy{EnforceSubjectIDRequirement: true}
		assertRequiredAttributeUnavailable(t, releaseError(t, setup(policy, false), bundleSession()))
	})

	t.Run("EnforcedWithoutTheRequiredAttribute", func(t *testing.T) {
		policy := DefaultAttributeReleasePolicy{EnforceIsRequired: true}
		session := &saml.Session{ID: "s", UserName: "alice"}

		err := releaseError(t, setup(policy, true), session)
		assertRequiredAttributeUnavailable(t, err)
		assert.Contains(t, errorText(err), eppn)
	})
}

func TestServeAttributeQueryReleasesByMetadata(t *testing.T) {
	queryNames := func(response *queryResponse) []string {
		if len(response.Assertions) == 0 {
			return []string{}
		}

		return sortedAttributeNames(response.Assertions[0].AttributeStatements[0].Attributes)
	}

	named := func(names ...string) []saml.Attribute {
		attributes := make([]saml.Attribute, 0, len(names))
		for _, name := range names {
			attributes = append(attributes, saml.Attribute{Name: name, NameFormat: uriAttrNameFormat})
		}

		return attributes
	}

	fixture := func(policy AttributeReleasePolicy, entityAttributes []saml.Attribute, wanted ...saml.RequestedAttribute) *queryFixture {
		f := newQueryFixture(t)
		f.test.Config().AttributeReleasePolicy = policy
		f.test.Config().NameIDProvider = pairwiseIDProviderFunc{value: "pseudonym@example.com"}
		f.metadata = func(metadata *saml.EntityDescriptor) {
			metadata.Extensions = &saml.Extensions{EntityAttributes: &saml.EntityAttributes{Attributes: entityAttributes}}

			if wanted != nil {
				metadata.SPSSODescriptors[0].AttributeConsumingServices = []saml.AttributeConsumingService{service(1, nil, wanted...)}
			}
		}

		return f
	}

	anyIdentifier := []saml.Attribute{entityAttribute(saml.SubjectIDRequirementAttributeName, "any")}

	t.Run("SubjectIdentifierRequirement", func(t *testing.T) {
		f := fixture(nil, anyIdentifier)

		response := f.queryAttributes(t, f.attributeQuery())
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		assert.Equal(t, queryNames(response), []string{saml.PairwiseIDAttributeName})
	})

	t.Run("AQueryDoesNotChooseTheOtherIdentifier", func(t *testing.T) {
		f := fixture(nil, anyIdentifier)

		response := f.queryAttributes(t, f.attributeQuery(named(saml.SubjectIDAttributeName)...))
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		assert.Len(t, response.Assertions, 0)

		response = f.queryAttributes(t, f.attributeQuery(named(saml.PairwiseIDAttributeName)...))
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		assert.Equal(t, queryNames(response), []string{saml.PairwiseIDAttributeName})
	})

	t.Run("EntityCategory", func(t *testing.T) {
		policy := DefaultAttributeReleasePolicy{EntityCategoryAttributes: everyBuiltInBundle()}
		category := []saml.Attribute{entityAttribute(saml.EntityCategoryAttributeName, saml.EntityCategoryAnonymous)}
		f := fixture(policy, category, requested(mailAttributeName, uriAttrNameFormat))

		response := f.queryAttributes(t, f.attributeQuery())
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		assert.Equal(t, queryNames(response), sorted(mailAttributeName, "urn:oid:1.3.6.1.4.1.5923.1.1.1.9"))

		response = f.queryAttributes(t, f.attributeQuery(named("urn:oid:1.3.6.1.4.1.5923.1.1.1.9", uidAttributeName)...))
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		assert.Equal(t, queryNames(response), []string{"urn:oid:1.3.6.1.4.1.5923.1.1.1.9"})

		f = fixture(nil, category, requested(mailAttributeName, uriAttrNameFormat))
		response = f.queryAttributes(t, f.attributeQuery())
		assert.Equal(t, queryNames(response), []string{mailAttributeName})
	})

	t.Run("IsRequired", func(t *testing.T) {
		required := true
		wanted := requested("urn:oid:2.16.840.1.113730.3.1.241", uriAttrNameFormat)
		wanted.IsRequired = &required

		f := fixture(DefaultAttributeReleasePolicy{EnforceIsRequired: true}, nil, wanted, requested(mailAttributeName, uriAttrNameFormat))
		assertQueryStatus(t, f.queryAttributes(t, f.attributeQuery(named(mailAttributeName)...)), saml.StatusResponder, "")

		f = fixture(nil, nil, wanted, requested(mailAttributeName, uriAttrNameFormat))
		response := f.queryAttributes(t, f.attributeQuery(named(mailAttributeName)...))
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		assert.Equal(t, queryNames(response), []string{mailAttributeName})

		wanted = requested(uidAttributeName, uriAttrNameFormat)
		wanted.IsRequired = &required

		f = fixture(DefaultAttributeReleasePolicy{EnforceIsRequired: true}, nil, wanted, requested(mailAttributeName, uriAttrNameFormat))
		response = f.queryAttributes(t, f.attributeQuery(named(mailAttributeName)...))
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		assert.Equal(t, queryNames(response), []string{mailAttributeName})
	})

	t.Run("EnforcedSubjectIdentifierRequirement", func(t *testing.T) {
		f := fixture(DefaultAttributeReleasePolicy{EnforceSubjectIDRequirement: true}, anyIdentifier)
		f.test.Config().NameIDProvider = nil
		f.provider.subject.SubjectID = ""

		assertQueryStatus(t, f.queryAttributes(t, f.attributeQuery()), saml.StatusResponder, "")
	})
}

func TestSessionDisplayNameIsACandidate(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req := attributeReleaseRequest(t, test, "", service(0, nil, requested(saml.DisplayNameAttributeName, uriAttrNameFormat)))

	session := attributeReleaseSession()
	assert.Len(t, releasedAttributes(t, req, session), 0)

	session.UserDisplayName = "Alice S."
	attributes := releasedAttributes(t, req, session)
	require.Len(t, attributes, 1)
	assert.Equal(t, attributes[0], saml.Attribute{
		FriendlyName: "displayName",
		Name:         "urn:oid:2.16.840.1.113730.3.1.241",
		NameFormat:   uriAttrNameFormat,
		Attrs:        []xml.Attr{x500EncodingAttr()},
		Values:       []saml.AttributeValue{{Type: "xs:string", Value: "Alice S."}},
	})
}

func TestParseServiceProvidersMetadataInheritsEntityAttributes(t *testing.T) {
	entities, err := saml.ParseServiceProvidersMetadata([]byte(inheritedEntityAttributesMetadata))
	require.NoError(t, err)
	require.Len(t, entities, 3)

	byID := map[string]*saml.EntityDescriptor{}
	for _, entity := range entities {
		byID[entity.EntityID] = entity
	}

	plain := byID["https://plain.example.org/sp"]
	assert.Equal(t, plain.EntityCategories(), []string{saml.EntityCategoryAnonymous})
	assert.Equal(t, plain.SubjectIDRequirement(), saml.SubjectIDRequirementUnspecified)

	nested := byID["https://nested.example.org/sp"]
	assert.Equal(t, nested.EntityCategories(), []string{saml.EntityCategoryResearchAndScholarship, saml.EntityCategoryAnonymous})
	assert.Equal(t, nested.SubjectIDRequirement(), saml.SubjectIDRequirementPairwiseID)

	conflict := byID["https://conflict.example.org/sp"]
	assert.Equal(t, conflict.SubjectIDRequirement(), saml.SubjectIDRequirementSubjectID)
	assert.Equal(t, conflict.EntityCategories(), []string{saml.EntityCategoryAnonymous})

	single, err := ParseServiceProviderMetadata(golden.Get(t, "metadata/sp_extensions.xml"))
	require.NoError(t, err)
	assert.Len(t, single.Extensions.EntityAttributes.Attributes, 3)
}

func entityAttribute(name string, values ...string) saml.Attribute {
	attribute := saml.Attribute{Name: name, NameFormat: uriAttrNameFormat}
	for _, value := range values {
		attribute.Values = append(attribute.Values, saml.AttributeValue{Value: value})
	}

	return attribute
}

func signal(req *AuthnRequest, attributes ...saml.Attribute) *AuthnRequest {
	req.serviceProviderMetadata.Extensions = &saml.Extensions{EntityAttributes: &saml.EntityAttributes{Attributes: attributes}}

	return req
}

func sortedAttributeNames(attributes []saml.Attribute) []string {
	names := attributeNames(attributes)
	slices.Sort(names)

	return names
}

func sorted(names ...string) []string {
	names = append([]string{}, names...)
	slices.Sort(names)

	return names
}

func releaseError(t *testing.T, req *AuthnRequest, session *saml.Session) error {
	t.Helper()

	err := DefaultAssertionMaker{}.MakeAssertion(samlcore.RequestContext(req.HTTPRequest), req, session)
	require.NotNil(t, err)

	return err
}

func assertRequiredAttributeUnavailable(t *testing.T, err error) {
	t.Helper()

	assert.True(t, errors.Is(err, saml.ErrRequiredAttributeUnavailable), "%v", err)

	status := (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}).ErrorStatus(nil, err)
	assert.Equal(t, status.StatusCode.Value, saml.StatusResponder)
	assert.Nil(t, status.StatusCode.StatusCode)
}

func bundleSession() *saml.Session {
	session := attributeReleaseSession()
	session.UserDisplayName = "Alice S."
	session.CustomAttributes = append(session.CustomAttributes,
		saml.Attribute{Name: saml.EduPersonAssuranceAttributeName, NameFormat: uriAttrNameFormat, Values: []saml.AttributeValue{
			{Type: "xs:string", Value: "https://refeds.org/assurance"},
			{Type: "xs:string", Value: "https://refeds.org/assurance/IAP/medium"},
		}},
		saml.Attribute{Name: saml.SchacHomeOrganizationAttributeName, NameFormat: uriAttrNameFormat, Values: []saml.AttributeValue{{Type: "xs:string", Value: "example.com"}}},
	)

	return session
}

func everyBuiltInBundle() map[string][]saml.Attribute {
	return map[string][]saml.Attribute{
		saml.EntityCategoryResearchAndScholarship: ResearchAndScholarshipAttributes(),
		saml.EntityCategoryPersonalized:           PersonalizedAccessAttributes(),
		saml.EntityCategoryPseudonymous:           PseudonymousAccessAttributes(),
		saml.EntityCategoryAnonymous:              AnonymousAccessAttributes(),
	}
}
