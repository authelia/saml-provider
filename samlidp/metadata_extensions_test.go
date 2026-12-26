// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/x509"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
)

func TestParseMetadataExtensionsOfAFederationServiceProvider(t *testing.T) {
	metadata := parseExtensionsFixture(t)

	require.NotNil(t, metadata.Extensions)

	assert.Equal(t, &saml.RegistrationInfo{
		RegistrationAuthority: "https://incommon.org",
		RegistrationInstant:   time.Date(2019, 3, 14, 18, 22, 5, 0, time.UTC),
		RegistrationPolicies:  []saml.LocalizedURI{{Lang: "en", Value: "http://incommon.org/participation-agreement"}},
	}, metadata.Extensions.RegistrationInfo)

	assert.Equal(t, &saml.PublicationInfo{
		Publisher:       "https://incommon.org",
		CreationInstant: time.Date(2026, 11, 16, 20, 0, 0, 0, time.UTC),
		PublicationID:   "20261116T200000",
		UsagePolicies:   []saml.LocalizedURI{{Lang: "en", Value: "https://incommon.org/terms"}},
	}, metadata.Extensions.PublicationInfo)

	require.NotNil(t, metadata.Extensions.EntityAttributes)
	assert.Equal(t, []saml.Attribute{
		{
			Name:       "http://macedir.org/entity-category",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []saml.AttributeValue{
				{Value: "http://refeds.org/category/research-and-scholarship"},
				{Type: "xs:string", Value: "http://www.geant.net/uri/dataprotection-code-of-conduct/v1"},
			},
		},
		{
			Name:       "urn:oasis:names:tc:SAML:attribute:assurance-certification",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values:     []saml.AttributeValue{{Value: "https://refeds.org/sirtfi"}},
		},
		{
			Name:       "urn:oasis:names:tc:SAML:profiles:subject-id:req",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values:     []saml.AttributeValue{{Value: "pairwise-id"}},
		},
	}, metadata.Extensions.EntityAttributes.Attributes)

	assert.Len(t, metadata.Extensions.DigestMethods, 1)
	assert.Len(t, metadata.Extensions.Other, 1)

	role := metadata.SPSSODescriptors[0]
	require.NotNil(t, role.Extensions)

	assert.Equal(t, &saml.UIInfo{
		DisplayNames: []saml.LocalizedName{
			{Lang: "en", Value: "Example University Research Wiki"},
			{Lang: "de", Value: "Forschungswiki der Beispieluniversität"},
		},
		Descriptions:         []saml.LocalizedName{{Lang: "en", Value: "Collaboration wiki for research projects."}},
		Keywords:             []saml.Keywords{{Lang: "en", Values: []string{"wiki", "research", "collaboration tools"}}},
		InformationURLs:      []saml.LocalizedURI{{Lang: "en", Value: "https://wiki.example.edu/about"}},
		PrivacyStatementURLs: []saml.LocalizedURI{{Lang: "en", Value: "https://wiki.example.edu/privacy"}},
		Logos: []saml.Logo{
			{URL: "https://wiki.example.edu/logo-80x60.png", Height: 60, Width: 80},
			{URL: "https://wiki.example.edu/logo-de-160x120.png", Height: 120, Width: 160, Lang: "de"},
		},
	}, role.Extensions.UIInfo)

	assert.Equal(t, &saml.DiscoHints{
		IPHints:          []string{"192.0.2.0/24"},
		DomainHints:      []string{"example.edu"},
		GeolocationHints: []string{"geo:47.37328,8.531126"},
	}, role.Extensions.DiscoHints)

	assert.Len(t, role.Extensions.Other, 1)

	assert.Equal(t, []saml.ContactPerson{
		{ContactType: "technical", GivenName: "Wiki", SurName: "Admins", EmailAddresses: []string{"mailto:wiki-admins@example.edu"}},
		{
			ContactType:       "other",
			REFEDSContactType: saml.REFEDSSecurityContactType,
			GivenName:         "Security Response Team",
			EmailAddresses:    []string{"mailto:security@example.edu"},
		},
	}, metadata.ContactPeople)

	assert.Equal(t, "Example University", metadata.Organization.OrganizationDisplayNames[0].Value)
}

func TestServiceProviderEntityAttributeAccessors(t *testing.T) {
	metadata := parseExtensionsFixture(t)

	assert.Equal(t, []string{
		"http://refeds.org/category/research-and-scholarship",
		"http://www.geant.net/uri/dataprotection-code-of-conduct/v1",
	}, metadata.EntityCategories())
	assert.True(t, metadata.HasEntityCategory(saml.EntityCategoryResearchAndScholarship))
	assert.True(t, metadata.HasEntityCategory(saml.EntityCategoryCodeOfConductV1))
	assert.False(t, metadata.HasEntityCategory(saml.EntityCategoryPersonalized))
	assert.Equal(t, []string{saml.AssuranceCertificationSIRTFI}, metadata.EntityAttributeValues(saml.AssuranceCertificationAttributeName))
	assert.Len(t, metadata.EntityAttributeValues("urn:example:absent"), 0)
	assert.Equal(t, saml.SubjectIDRequirementPairwiseID, metadata.SubjectIDRequirement())

	empty := &saml.EntityDescriptor{}
	assert.Len(t, empty.EntityCategories(), 0)
	assert.Equal(t, saml.SubjectIDRequirementUnspecified, empty.SubjectIDRequirement())
	assert.Nil(t, empty.UIInfo())
	assert.Equal(t, saml.SubjectIDRequirementUnspecified, (*saml.EntityDescriptor)(nil).SubjectIDRequirement())
}

func TestServiceProviderUIInfoAccessors(t *testing.T) {
	metadata := parseExtensionsFixture(t)

	ui := metadata.UIInfo()
	require.NotNil(t, ui)

	assert.Equal(t, "Example University Research Wiki", metadata.DisplayName())
	assert.Equal(t, "Forschungswiki der Beispieluniversität", metadata.DisplayName("de-AT", "en"))
	assert.Equal(t, "Example University Research Wiki", metadata.DisplayName("fr"))
	assert.Equal(t, "https://wiki.example.edu/privacy", ui.PrivacyStatementURL("de"))
	assert.Equal(t, "Collaboration wiki for research projects.", ui.Description())
	assert.Equal(t, "https://wiki.example.edu/about", ui.InformationURL("en"))

	assert.Equal(t, []saml.Logo{{URL: "https://wiki.example.edu/logo-de-160x120.png", Height: 120, Width: 160, Lang: "de"}}, ui.LocalizedLogos("de"))
	assert.Equal(t, []saml.Logo{{URL: "https://wiki.example.edu/logo-80x60.png", Height: 60, Width: 80}}, ui.LocalizedLogos("fr"))

	metadata.SPSSODescriptors[0].Extensions = nil
	assert.Equal(t, "Research Wiki", metadata.DisplayName("en"))

	metadata.SPSSODescriptors[0].AttributeConsumingServices = nil
	assert.Equal(t, "Example University", metadata.DisplayName("en"))

	metadata.Organization = nil
	assert.Equal(t, "", metadata.DisplayName("en"))
}

func TestMetadataExtensionsRoundTrip(t *testing.T) {
	metadata := parseExtensionsFixture(t)

	buf, err := xml.MarshalIndent(metadata, "", "  ")
	require.NoError(t, err)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(buf))

	extensions := doc.Root().ChildElements()[0]
	assert.Equal(t, "Extensions", extensions.Tag)
	assert.Equal(t, testNSMD, extensions.NamespaceURI())
	assert.Equal(t, []xml.Name{
		{Space: testNSMDRPI, Local: "RegistrationInfo"},
		{Space: testNSMDRPI, Local: "PublicationInfo"},
		{Space: testNSMDAttr, Local: "EntityAttributes"},
		{Space: "urn:oasis:names:tc:SAML:metadata:algsupport", Local: "DigestMethod"},
		{Space: "http://eduid.cz/schema/metadata/1.0", Local: "RepublishRequest"},
	}, childrenOf(extensions))

	digestMethod := extensions.ChildElements()[3]
	assert.Equal(t, "http://www.w3.org/2001/04/xmlenc#sha256", digestMethod.SelectAttrValue("Algorithm", ""))

	target := extensions.ChildElements()[4].ChildElements()[0]
	assert.Equal(t, "RepublishTarget", target.Tag)
	assert.Equal(t, "http://eduid.cz/schema/metadata/1.0", target.NamespaceURI())
	assert.Equal(t, "http://edugain.org/", target.Text())

	roleExtensions := doc.Root().FindElement("./SPSSODescriptor/Extensions")
	require.NotNil(t, roleExtensions)
	assert.Equal(t, []xml.Name{
		{Space: testNSMDUI, Local: "UIInfo"},
		{Space: testNSMDUI, Local: "DiscoHints"},
		{Space: "urn:oasis:names:tc:SAML:profiles:SSO:request-init", Local: "RequestInitiator"},
	}, childrenOf(roleExtensions))
	assert.Equal(t, "https://wiki.example.edu/Shibboleth.sso/Login", roleExtensions.ChildElements()[2].SelectAttrValue("Location", ""))

	assert.Equal(t, "Extensions", doc.Root().FindElement("./SPSSODescriptor").ChildElements()[0].Tag)

	security := doc.Root().FindElements("./ContactPerson")[1]
	assert.Equal(t, "other", security.SelectAttrValue("contactType", ""))

	var refeds string

	for _, attr := range security.Attr {
		if attr.Key == "contactType" && attr.NamespaceURI() == "http://refeds.org/metadata" {
			refeds = attr.Value
		}
	}

	assert.Equal(t, saml.REFEDSSecurityContactType, refeds)
	assert.Nil(t, security.FindElement("./Company"))

	var again saml.EntityDescriptor
	require.NoError(t, xml.Unmarshal(buf, &again))
	assert.Equal(t, metadata, &again)
}

func TestSignedMetadataWithExtensionsFromAFederationIsVerified(t *testing.T) {
	setTestNow(t, time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC))

	_, cert := negotiationKey()
	verifier := &saml.MetadataVerifier{Clock: testClock{}, Certificates: []*x509.Certificate{cert}}

	fixture := strings.Replace(string(golden.Get(t, "TestMetadataExtensions_sp.xml")),
		`entityID="https://wiki.example.edu/shibboleth"`, `entityID="https://wiki.example.edu/shibboleth" ID="sp1"`, 1)

	verified, err := verifier.Verify([]byte(signMetadataXML(t, fixture)))
	require.NoError(t, err)

	metadata, err := ParseServiceProviderMetadata(verified)
	require.NoError(t, err)

	expected := parseExtensionsFixture(t)
	assert.Equal(t, expected.Extensions, metadata.Extensions)
	assert.Equal(t, expected.SPSSODescriptors[0].Extensions, metadata.SPSSODescriptors[0].Extensions)
	assert.Equal(t, expected.ContactPeople, metadata.ContactPeople)
	assert.Equal(t, saml.SubjectIDRequirementPairwiseID, metadata.SubjectIDRequirement())

	tampered := strings.Replace(signMetadataXML(t, fixture), "pairwise-id", "subject-id", 1)
	_, err = verifier.Verify([]byte(tampered))
	assert.NotNil(t, err)
}

func TestIDPMetadataPublishesOnlyAlgorithmSupportByDefault(t *testing.T) {
	test := NewIdentityProviderTest(t)

	metadata := test.IDP.Metadata(context.Background())

	require.NotNil(t, metadata.Extensions)
	assert.Equal(t, &saml.Extensions{
		DigestMethods:  metadata.Extensions.DigestMethods,
		SigningMethods: metadata.Extensions.SigningMethods,
	}, metadata.Extensions)
	assert.Nil(t, metadata.Organization)
	assert.Len(t, metadata.ContactPeople, 0)
	assert.Nil(t, metadata.IDPSSODescriptors[0].Extensions)
	assert.Equal(t, "", metadata.IDPSSODescriptors[0].ErrorURL)

	buf, err := xml.Marshal(metadata)
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(string(buf), "<Extensions>"))
}

func TestIDPMetadataPublishesMetadataInfo(t *testing.T) {
	test := NewIdentityProviderTest(t)
	test.Config().MetadataInfo = federationMetadataInfo()

	metadata := test.IDP.Metadata(context.Background())

	role := metadata.IDPSSODescriptors[0]
	require.NotNil(t, role.Extensions)
	assert.Equal(t, test.Config().MetadataInfo.UIInfo, role.Extensions.UIInfo)
	assert.Equal(t, test.Config().MetadataInfo.DiscoHints, role.Extensions.DiscoHints)
	assert.Equal(t, "https://idp.example.com/error", role.ErrorURL)

	assert.Equal(t, []saml.Scope{{Value: "example.com"}, {Value: "example.org"}}, role.Extensions.Scopes)

	assert.Equal(t, test.Config().MetadataInfo.ContactPeople, metadata.ContactPeople)
	assert.Equal(t, test.Config().MetadataInfo.Organization, metadata.Organization)

	require.NotNil(t, metadata.Extensions)
	assert.Equal(t, test.Config().MetadataInfo.EntityAttributes, metadata.Extensions.EntityAttributes.Attributes)
	assert.Equal(t, []string{saml.AssuranceCertificationSIRTFI}, metadata.EntityAttributeValues(saml.AssuranceCertificationAttributeName))

	role.Extensions.UIInfo.DisplayNames[0].Value = "changed"
	metadata.ContactPeople[0].ContactType = "changed"
	metadata.Extensions.EntityAttributes.Attributes[0].Name = "changed"

	assert.Equal(t, "Example Identity Provider", test.Config().MetadataInfo.UIInfo.DisplayNames[0].Value)
	assert.Equal(t, "technical", test.Config().MetadataInfo.ContactPeople[0].ContactType)
	assert.Equal(t, saml.AssuranceCertificationAttributeName, test.Config().MetadataInfo.EntityAttributes[0].Name)
}

func TestIDPMetadataPublishesScopesOnTheAttributeAuthority(t *testing.T) {
	test := NewIdentityProviderTest(t)
	test.Config().MetadataInfo = federationMetadataInfo()

	ed := &saml.EntityDescriptor{
		IDPSSODescriptors:             []saml.IDPSSODescriptor{{}},
		AttributeAuthorityDescriptors: []saml.AttributeAuthorityDescriptor{{}},
	}
	test.IDP.describeMetadata(context.Background(), ed)

	scopes := []saml.Scope{{Value: "example.com"}, {Value: "example.org"}}
	assert.Equal(t, scopes, ed.IDPSSODescriptors[0].Extensions.Scopes)
	assert.Equal(t, scopes, ed.AttributeAuthorityDescriptors[0].Extensions.Scopes)
	assert.Nil(t, ed.AttributeAuthorityDescriptors[0].Extensions.UIInfo)
	assert.Equal(t, "", ed.AttributeAuthorityDescriptors[0].ErrorURL)
}

func TestIDPMetadataPublishesTheScopeOfTheNameIDProvider(t *testing.T) {
	test, _ := metadataSigningTest(t)

	test.Config().NameIDProvider = PersistentNameIDProvider{Secret: persistentTestSecret, Scope: "example.net"}
	assert.Equal(t, []saml.Scope{{Value: "example.net"}}, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].Extensions.Scopes)

	test.Config().MetadataInfo.Scopes = []string{"example.com", "Example.NET"}
	assert.Equal(t, []saml.Scope{{Value: "example.com"}, {Value: "Example.NET"}}, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].Extensions.Scopes)

	test.Config().MetadataInfo.Scopes = []string{"example.com"}
	test.Config().NameIDProvider = ManagedPersistentNameIDProvider{PersistentNameIDProvider: PersistentNameIDProvider{Secret: persistentTestSecret, Scope: "example.net"}}
	assert.Equal(t, []saml.Scope{{Value: "example.com"}, {Value: "example.net"}}, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].Extensions.Scopes)

	test.Config().NameIDProvider = PersistentNameIDProvider{Secret: persistentTestSecret}
	assert.Equal(t, []saml.Scope{{Value: "example.com"}}, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].Extensions.Scopes)

	test.Config().NameIDProvider = PersistentNameIDProvider{Secret: persistentTestSecret, Scope: "not a scope"}
	_, err := test.IDP.SignedMetadata(context.Background())
	assert.EqualError(t, err, `the scope "not a scope" of the NameIDProvider is not a scope`)
}

func TestIDPMetadataHook(t *testing.T) {
	test, verifier := metadataSigningTest(t)
	test.Config().MetadataInfo = federationMetadataInfo()
	test.Config().MetadataHook = func(metadata *saml.EntityDescriptor) {
		assert.True(t, metadata.Extensions != nil && metadata.Extensions.EntityAttributes != nil)

		metadata.Extensions.RegistrationInfo = &saml.RegistrationInfo{RegistrationAuthority: "https://federation.example.org"}
	}

	assert.Equal(t, "https://federation.example.org", test.IDP.Metadata(context.Background()).Extensions.RegistrationInfo.RegistrationAuthority)

	signed, err := test.IDP.SignedMetadata(context.Background())
	require.NoError(t, err)

	verified, err := verifier.Verify(signed)
	require.NoError(t, err)

	var metadata saml.EntityDescriptor
	require.NoError(t, xml.Unmarshal(verified, &metadata))
	assert.Equal(t, "https://federation.example.org", metadata.Extensions.RegistrationInfo.RegistrationAuthority)
}

func TestSignedIDPMetadataWithExtensionsIsVerified(t *testing.T) {
	test, verifier := metadataSigningTest(t)
	test.Config().MetadataInfo = federationMetadataInfo()

	signed, err := test.IDP.SignedMetadata(context.Background())
	require.NoError(t, err)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(signed))

	children := doc.Root().ChildElements()

	tags := make([]string, 0, len(children))
	for _, child := range children {
		tags = append(tags, child.Tag)
	}

	assert.Equal(t, []string{"Signature", "Extensions", "IDPSSODescriptor", "Organization", "ContactPerson", "ContactPerson"}, tags)

	role := doc.Root().FindElement("./IDPSSODescriptor")
	assert.Equal(t, "https://idp.example.com/error", role.SelectAttrValue("errorURL", ""))
	assert.Equal(t, "Extensions", role.ChildElements()[0].Tag)
	assert.Equal(t, []xml.Name{
		{Space: testNSMDUI, Local: "UIInfo"},
		{Space: testNSMDUI, Local: "DiscoHints"},
		{Space: testNSShibMD, Local: "Scope"},
		{Space: testNSShibMD, Local: "Scope"},
	}, childrenOf(role.ChildElements()[0]))

	for _, scope := range role.ChildElements()[0].ChildElements()[2:] {
		assert.Equal(t, "false", scope.SelectAttrValue("regexp", ""))
	}

	verified, err := verifier.Verify(signed)
	require.NoError(t, err)

	var metadata saml.EntityDescriptor
	require.NoError(t, xml.Unmarshal(verified, &metadata))

	expected := test.IDP.Metadata(context.Background())
	assert.Equal(t, expected.Extensions, metadata.Extensions)
	assert.Equal(t, expected.IDPSSODescriptors[0].Extensions, metadata.IDPSSODescriptors[0].Extensions)
	assert.Equal(t, expected.Organization, metadata.Organization)
	assert.Equal(t, expected.ContactPeople, metadata.ContactPeople)
	assert.Equal(t, expected.IDPSSODescriptors[0].ErrorURL, metadata.IDPSSODescriptors[0].ErrorURL)

	_, err = verifier.Verify([]byte(strings.Replace(string(signed), ">example.org<", ">example.net<", 1)))
	assert.NotNil(t, err)
}

func TestMetadataInfoValidate(t *testing.T) {
	assert.NoError(t, MetadataInfo{}.Validate())
	assert.NoError(t, federationMetadataInfo().Validate())

	dataLogo := federationMetadataInfo()
	dataLogo.UIInfo.Logos = []saml.Logo{{URL: "data:image/png;base64,iVBORw0KGgo=", Height: 16, Width: 16, Lang: "en"}}
	assert.NoError(t, dataLogo.Validate())

	testCases := []struct {
		name     string
		change   func(info *MetadataInfo)
		expected string
	}{
		{
			name:     "errorURL over http",
			change:   func(info *MetadataInfo) { info.ErrorURL = "http://idp.example.com/error" },
			expected: `MetadataInfo.ErrorURL: "http://idp.example.com/error" is not an https URL`,
		},
		{
			name:     "errorURL that is relative",
			change:   func(info *MetadataInfo) { info.ErrorURL = "/error" },
			expected: `MetadataInfo.ErrorURL: "/error" is not an https URL`,
		},
		{
			name:     "logo over http",
			change:   func(info *MetadataInfo) { info.UIInfo.Logos[0].URL = "http://idp.example.com/logo.png" },
			expected: `MetadataInfo.UIInfo.Logos[0]: "http://idp.example.com/logo.png" is neither an https URL nor a data URI`,
		},
		{
			name:     "logo without a size",
			change:   func(info *MetadataInfo) { info.UIInfo.Logos[0].Height = 0 },
			expected: "MetadataInfo.UIInfo.Logos[0]: the height and width must be positive",
		},
		{
			name:     "display name without a language",
			change:   func(info *MetadataInfo) { info.UIInfo.DisplayNames[0].Lang = "" },
			expected: "MetadataInfo.UIInfo.DisplayNames[0]: no language",
		},
		{
			name:     "display name without a value",
			change:   func(info *MetadataInfo) { info.UIInfo.DisplayNames[0].Value = " " },
			expected: "MetadataInfo.UIInfo.DisplayNames[0]: no value",
		},
		{
			name: "two display names in a language",
			change: func(info *MetadataInfo) {
				info.UIInfo.DisplayNames = append(info.UIInfo.DisplayNames, saml.LocalizedName{Lang: "en", Value: "Another"})
			},
			expected: `MetadataInfo.UIInfo.DisplayNames[1]: more than one for the language "en"`,
		},
		{
			name:     "privacy statement that is not a URL",
			change:   func(info *MetadataInfo) { info.UIInfo.PrivacyStatementURLs[0].Value = "privacy.html" },
			expected: `MetadataInfo.UIInfo.PrivacyStatementURLs[0]: "privacy.html" is not an absolute URL`,
		},
		{
			// MetaUI §2.3.
			name:     "ShouldRefuseInsecurePrivacyStatement",
			change:   func(info *MetadataInfo) { info.UIInfo.PrivacyStatementURLs[0].Value = "http://example.com/privacy" },
			expected: `MetadataInfo.UIInfo.PrivacyStatementURLs[0]: "http://example.com/privacy" is not an https URL`,
		},
		{
			// SAMLMeta §2.3.2.2 (errata E82).
			name:     "ShouldRefuseEmptyContact",
			change:   func(info *MetadataInfo) { info.ContactPeople[0] = saml.ContactPerson{ContactType: "technical"} },
			expected: "MetadataInfo.ContactPeople[0]: no name, company, email address or telephone number",
		},
		{
			name: "keyword with a plus",
			change: func(info *MetadataInfo) {
				info.UIInfo.Keywords = []saml.Keywords{{Lang: "en", Values: []string{"c++"}}}
			},
			expected: `MetadataInfo.UIInfo.Keywords[0]: the keyword "c++" contains a plus`,
		},
		{
			name:     "organization URL without a language",
			change:   func(info *MetadataInfo) { info.Organization.OrganizationURLs[0].Lang = "" },
			expected: "MetadataInfo.Organization.OrganizationURLs[0]: no language",
		},
		{
			name:     "organization without a name",
			change:   func(info *MetadataInfo) { info.Organization.OrganizationNames = nil },
			expected: "MetadataInfo.Organization: a name, a display name and a URL are required",
		},
		{
			name:     "unknown contact type",
			change:   func(info *MetadataInfo) { info.ContactPeople[0].ContactType = "security" },
			expected: `MetadataInfo.ContactPeople[0]: unknown contact type "security"`,
		},
		{
			name:     "scope that is empty",
			change:   func(info *MetadataInfo) { info.Scopes = append(info.Scopes, "") },
			expected: `MetadataInfo.Scopes[2]: "" is not a scope`,
		},
		{
			name:     "scope with whitespace",
			change:   func(info *MetadataInfo) { info.Scopes[0] = "example com" },
			expected: `MetadataInfo.Scopes[0]: "example com" is not a scope`,
		},
		{
			name:     "entity attribute without a name",
			change:   func(info *MetadataInfo) { info.EntityAttributes[0].Name = "" },
			expected: "MetadataInfo.EntityAttributes[0]: no name",
		},
		{
			name:     "entity attribute without a value",
			change:   func(info *MetadataInfo) { info.EntityAttributes[1].Values = nil },
			expected: `MetadataInfo.EntityAttributes[1]: no values for "http://macedir.org/entity-category-support"`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			info := federationMetadataInfo()
			tc.change(&info)

			assert.EqualError(t, info.Validate(), tc.expected)
		})
	}
}

func TestMetadataInfoAllowInsecureURLs(t *testing.T) {
	testCases := []struct {
		name string
		have func(info *MetadataInfo)
		err  string
	}{
		{name: "ShouldAllowPrivacyStatement", have: func(info *MetadataInfo) { info.UIInfo.PrivacyStatementURLs[0].Value = "http://example.com/privacy" }},
		{name: "ShouldStillRefuseOtherScheme", have: func(info *MetadataInfo) { info.UIInfo.PrivacyStatementURLs[0].Value = "ftp://example.com/privacy" }, err: `MetadataInfo.UIInfo.PrivacyStatementURLs[0]: "ftp://example.com/privacy" is not an absolute URL`},
		{name: "ShouldStillRefuseErrorURL", have: func(info *MetadataInfo) { info.ErrorURL = "http://example.com/error" }, err: `MetadataInfo.ErrorURL: "http://example.com/error" is not an https URL`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			info := federationMetadataInfo()
			info.AllowInsecureURLs = true
			tc.have(&info)

			if tc.err != "" {
				assert.EqualError(t, info.Validate(), tc.err)

				return
			}

			assert.NoError(t, info.Validate())
		})
	}
}

func TestInvalidMetadataInfoIsNotServed(t *testing.T) {
	test, _ := metadataSigningTest(t)
	test.Config().MetadataInfo = federationMetadataInfo()
	test.Config().MetadataInfo.ErrorURL = "http://idp.example.com/error"

	_, err := test.IDP.SignedMetadata(context.Background())
	assert.EqualError(t, err, `MetadataInfo.ErrorURL: "http://idp.example.com/error" is not an https URL`)

	w := httptest.NewRecorder()
	test.IDP.ServeMetadata(w, httptest.NewRequest(http.MethodGet, test.Config().MetadataURL.String(), nil))

	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.False(t, strings.Contains(w.Body.String(), "EntityDescriptor"))
}

func parseExtensionsFixture(t *testing.T) *saml.EntityDescriptor {
	t.Helper()

	metadata, err := ParseServiceProviderMetadata(golden.Get(t, "TestMetadataExtensions_sp.xml"))
	require.NoError(t, err)

	return metadata
}

func childrenOf(el *etree.Element) []xml.Name {
	children := el.ChildElements()

	names := make([]xml.Name, 0, len(children))
	for _, child := range children {
		names = append(names, xml.Name{Space: child.NamespaceURI(), Local: child.Tag})
	}

	return names
}

func federationMetadataInfo() MetadataInfo {
	return MetadataInfo{
		UIInfo: &saml.UIInfo{
			DisplayNames:         []saml.LocalizedName{{Lang: "en", Value: "Example Identity Provider"}},
			Descriptions:         []saml.LocalizedName{{Lang: "en", Value: "Single sign-on for Example."}},
			Logos:                []saml.Logo{{URL: "https://idp.example.com/logo.png", Height: 60, Width: 80}},
			InformationURLs:      []saml.LocalizedURI{{Lang: "en", Value: "https://idp.example.com/about"}},
			PrivacyStatementURLs: []saml.LocalizedURI{{Lang: "en", Value: "https://idp.example.com/privacy"}},
		},
		DiscoHints: &saml.DiscoHints{DomainHints: []string{"example.com"}},
		Organization: &saml.Organization{
			OrganizationNames:        []saml.LocalizedName{{Lang: "en", Value: "Example"}},
			OrganizationDisplayNames: []saml.LocalizedName{{Lang: "en", Value: "Example Inc."}},
			OrganizationURLs:         []saml.LocalizedURI{{Lang: "en", Value: "https://www.example.com/"}},
		},
		ContactPeople: []saml.ContactPerson{
			{ContactType: "technical", GivenName: "Identity Team", EmailAddresses: []string{"mailto:idp@example.com"}},
			{ContactType: "other", REFEDSContactType: saml.REFEDSSecurityContactType, EmailAddresses: []string{"mailto:security@example.com"}},
		},
		ErrorURL: "https://idp.example.com/error",
		Scopes:   []string{"example.com", "example.org"},
		EntityAttributes: []saml.Attribute{
			{
				Name:       saml.AssuranceCertificationAttributeName,
				NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
				Values:     []saml.AttributeValue{{Value: saml.AssuranceCertificationSIRTFI}},
			},
			{
				Name:       saml.EntityCategorySupportAttributeName,
				NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
				Values:     []saml.AttributeValue{{Value: saml.EntityCategoryResearchAndScholarship}},
			},
		},
	}
}
