// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"encoding/xml"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSubjectIDRequirement(t *testing.T) {
	testCases := []struct {
		name     string
		values   []string
		expected SubjectIDRequirement
	}{
		{name: "subject-id", values: []string{"subject-id"}, expected: SubjectIDRequirementSubjectID},
		{name: "pairwise-id", values: []string{"pairwise-id"}, expected: SubjectIDRequirementPairwiseID},
		{name: "none", values: []string{"none"}, expected: SubjectIDRequirementNone},
		{name: "any", values: []string{"any"}, expected: SubjectIDRequirementAny},
		{name: "surrounding whitespace", values: []string{"\n  any\n"}, expected: SubjectIDRequirementAny},
		{name: "no value", values: nil, expected: SubjectIDRequirementUnspecified},
		{name: "unknown value", values: []string{"eduPersonTargetedID"}, expected: SubjectIDRequirementUnspecified},
		{name: "wrong case", values: []string{"Any"}, expected: SubjectIDRequirementUnspecified},
		{name: "conflicting values", values: []string{"subject-id", "pairwise-id"}, expected: SubjectIDRequirementUnspecified},
		{name: "repeated value", values: []string{"pairwise-id", "pairwise-id"}, expected: SubjectIDRequirementPairwiseID},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			attribute := Attribute{Name: SubjectIDRequirementAttributeName, NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"}
			for _, value := range tc.values {
				attribute.Values = append(attribute.Values, AttributeValue{Value: value})
			}

			metadata := &EntityDescriptor{Extensions: &Extensions{EntityAttributes: &EntityAttributes{Attributes: []Attribute{attribute}}}}

			assert.Equal(t, tc.expected, metadata.SubjectIDRequirement())
		})
	}
}

func TestMetadataExtensionsMarshalWithConventionalPrefixes(t *testing.T) {
	metadata := &EntityDescriptor{
		EntityID: "https://idp.example.org/metadata",
		Extensions: &Extensions{
			RegistrationInfo: &RegistrationInfo{
				RegistrationAuthority: "https://federation.example.org",
				RegistrationInstant:   time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC),
				RegistrationPolicies:  []LocalizedURI{{Lang: "en", Value: "https://federation.example.org/policy"}},
			},
			EntityAttributes: &EntityAttributes{Attributes: []Attribute{{
				Name:       EntityCategorySupportAttributeName,
				NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
				Values: []AttributeValue{
					{Value: EntityCategoryResearchAndScholarship},
					{Type: "xs:string", Value: EntityCategoryCodeOfConductV1},
				},
			}}},
		},
		IDPSSODescriptors: []IDPSSODescriptor{{
			SSODescriptor: SSODescriptor{RoleDescriptor: RoleDescriptor{
				ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
				Extensions: &Extensions{
					Scopes: []Scope{{Value: "example.org"}},
					UIInfo: &UIInfo{
						DisplayNames: []LocalizedName{{Lang: "en", Value: "Example & Co"}},
						Keywords:     []Keywords{{Lang: "en", Values: []string{"sso", "single sign-on"}}},
						Logos:        []Logo{{URL: "https://idp.example.org/logo.png", Height: 60, Width: 80, Lang: "en"}},
					},
					DiscoHints: &DiscoHints{DomainHints: []string{"example.org"}},
				},
			}},
		}},
	}

	buf, err := xml.Marshal(metadata)
	require.NoError(t, err)

	out := string(buf)

	for _, expected := range []string{
		`<mdrpi:RegistrationInfo xmlns:mdrpi="urn:oasis:names:tc:SAML:metadata:rpi" registrationAuthority="https://federation.example.org" registrationInstant="2026-11-17T00:00:00Z">` +
			`<mdrpi:RegistrationPolicy xml:lang="en">https://federation.example.org/policy</mdrpi:RegistrationPolicy></mdrpi:RegistrationInfo>`,
		`<mdattr:EntityAttributes xmlns:mdattr="urn:oasis:names:tc:SAML:metadata:attribute" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">` +
			`<saml:Attribute Name="http://macedir.org/entity-category-support" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">` +
			`<saml:AttributeValue>http://refeds.org/category/research-and-scholarship</saml:AttributeValue>` +
			`<saml:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">http://www.geant.net/uri/dataprotection-code-of-conduct/v1</saml:AttributeValue>` +
			`</saml:Attribute></mdattr:EntityAttributes>`,
		`<mdui:UIInfo xmlns:mdui="urn:oasis:names:tc:SAML:metadata:ui">` +
			`<mdui:DisplayName xml:lang="en">Example &amp; Co</mdui:DisplayName>` +
			`<mdui:Keywords xml:lang="en">sso single+sign-on</mdui:Keywords>` +
			`<mdui:Logo height="60" width="80" xml:lang="en">https://idp.example.org/logo.png</mdui:Logo></mdui:UIInfo>`,
		`<mdui:DiscoHints xmlns:mdui="urn:oasis:names:tc:SAML:metadata:ui"><mdui:DomainHint>example.org</mdui:DomainHint></mdui:DiscoHints>`,
		`<shibmd:Scope xmlns:shibmd="urn:mace:shibboleth:metadata:1.0" regexp="false">example.org</shibmd:Scope>`,
	} {
		assert.True(t, strings.Contains(out, expected), "missing %s in %s", expected, out)
	}

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(buf))

	assert.Equal(t, []xml.Name{
		{Space: testNSMDRPI, Local: "RegistrationInfo"},
		{Space: testNSMDAttr, Local: "EntityAttributes"},
	}, childrenOf(doc.Root().FindElement("./Extensions")))
	assert.Equal(t, testNSSAML, doc.Root().FindElement("./Extensions/EntityAttributes/Attribute/AttributeValue").NamespaceURI())
	assert.Equal(t, []xml.Name{
		{Space: testNSMDUI, Local: "UIInfo"},
		{Space: testNSMDUI, Local: "DiscoHints"},
		{Space: testNSShibMD, Local: "Scope"},
	}, childrenOf(doc.Root().FindElement("./IDPSSODescriptor/Extensions")))

	var again EntityDescriptor
	require.NoError(t, xml.Unmarshal(buf, &again))
	assert.Equal(t, metadata.Extensions, again.Extensions)
	assert.Equal(t, metadata.IDPSSODescriptors[0].Extensions, again.IDPSSODescriptors[0].Extensions)
}

func TestEmptyMetadataExtensionsAreNotMarshalled(t *testing.T) {
	buf, err := xml.Marshal(&EntityDescriptor{
		EntityID:   "https://idp.example.org/metadata",
		Extensions: &Extensions{UIInfo: &UIInfo{}, DiscoHints: &DiscoHints{}, EntityAttributes: &EntityAttributes{}},
	})
	require.NoError(t, err)
	assert.False(t, strings.Contains(string(buf), "Extensions"), string(buf))
}

func TestMetadataExtensionsOfAnAggregate(t *testing.T) {
	const aggregate = `<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:mdrpi="urn:oasis:names:tc:SAML:metadata:rpi" Name="urn:example:federation">` +
		`<md:Extensions><mdrpi:PublicationInfo publisher="https://federation.example.org" creationInstant="2026-11-17T01:02:03Z"/></md:Extensions>` +
		`<md:EntityDescriptor entityID="https://sp.example.org/"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.org/acs" index="0"/></md:SPSSODescriptor></md:EntityDescriptor>` +
		`</md:EntitiesDescriptor>`

	var group EntitiesDescriptor
	require.NoError(t, xml.Unmarshal([]byte(aggregate), &group))
	require.NotNil(t, group.Extensions)
	assert.Equal(t, &PublicationInfo{
		Publisher:       "https://federation.example.org",
		CreationInstant: time.Date(2026, 11, 17, 1, 2, 3, 0, time.UTC),
	}, group.Extensions.PublicationInfo)

	buf, err := xml.Marshal(group)
	require.NoError(t, err)
	assert.True(t, strings.Contains(string(buf),
		`<Extensions><mdrpi:PublicationInfo xmlns:mdrpi="urn:oasis:names:tc:SAML:metadata:rpi" publisher="https://federation.example.org" creationInstant="2026-11-17T01:02:03Z"></mdrpi:PublicationInfo></Extensions>`), string(buf))
}

func TestSubjectIDRequirementRequests(t *testing.T) {
	assert.True(t, SubjectIDRequirementSubjectID.Requests(SubjectIDAttributeName))
	assert.False(t, SubjectIDRequirementSubjectID.Requests(PairwiseIDAttributeName))
	assert.True(t, SubjectIDRequirementPairwiseID.Requests(PairwiseIDAttributeName))
	assert.False(t, SubjectIDRequirementPairwiseID.Requests(SubjectIDAttributeName))
	assert.True(t, SubjectIDRequirementAny.Requests(SubjectIDAttributeName))
	assert.True(t, SubjectIDRequirementAny.Requests(PairwiseIDAttributeName))
	assert.False(t, SubjectIDRequirementAny.Requests("urn:oid:0.9.2342.19200300.100.1.3"))
	assert.False(t, SubjectIDRequirementNone.Requests(SubjectIDAttributeName))
	assert.False(t, SubjectIDRequirementNone.Requests(PairwiseIDAttributeName))
	assert.False(t, SubjectIDRequirementUnspecified.Requests(PairwiseIDAttributeName))
}

func TestUnknownExtensionElementKeepsNamespacedAttributes(t *testing.T) {
	const data = `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.org/">` +
		`<md:Extensions><ex:Thing xmlns:ex="urn:example:ext" xmlns:other="urn:example:other" other:flag="yes" plain="1" xml:lang="en">` +
		`<ex:Child>one</ex:Child><other:Child/></ex:Thing></md:Extensions></md:EntityDescriptor>`

	var metadata EntityDescriptor
	require.NoError(t, xml.Unmarshal([]byte(data), &metadata))
	require.NotNil(t, metadata.Extensions)
	assert.Equal(t, []ExtensionElement{{
		XMLName: xml.Name{Space: "urn:example:ext", Local: "Thing"},
		Attrs: []xml.Attr{
			{Name: xml.Name{Space: "urn:example:other", Local: "flag"}, Value: "yes"},
			{Name: xml.Name{Local: "plain"}, Value: "1"},
			{Name: xml.Name{Space: "http://www.w3.org/XML/1998/namespace", Local: "lang"}, Value: "en"},
		},
		Children: []ExtensionElement{
			{XMLName: xml.Name{Space: "urn:example:ext", Local: "Child"}, Content: "one"},
			{XMLName: xml.Name{Space: "urn:example:other", Local: "Child"}},
		},
	}}, metadata.Extensions.Other)

	buf, err := xml.Marshal(&metadata)
	require.NoError(t, err)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(buf))

	thing := doc.Root().FindElement("./Extensions").ChildElements()[0]
	assert.Equal(t, "urn:example:ext", thing.NamespaceURI())
	assert.Equal(t, "1", thing.SelectAttrValue("plain", ""))
	assert.Equal(t, "en", thing.SelectAttrValue("xml:lang", ""))

	var flag string

	for _, attr := range thing.Attr {
		if attr.Key == "flag" && attr.NamespaceURI() == "urn:example:other" {
			flag = attr.Value
		}
	}

	assert.Equal(t, "yes", flag)
	assert.Equal(t, []xml.Name{
		{Space: "urn:example:ext", Local: "Child"},
		{Space: "urn:example:other", Local: "Child"},
	}, childrenOf(thing))

	var again EntityDescriptor
	require.NoError(t, xml.Unmarshal(buf, &again))
	assert.Equal(t, metadata.Extensions, again.Extensions)
}

func childrenOf(el *etree.Element) []xml.Name {
	children := el.ChildElements()

	names := make([]xml.Name, 0, len(children))
	for _, child := range children {
		names = append(names, xml.Name{Space: child.NamespaceURI(), Local: child.Tag})
	}

	return names
}
