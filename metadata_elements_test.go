package saml

import (
	"encoding/xml"
	"reflect"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMetadataElementsOfAnotherNamespaceAreNotRead(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(everyMetadataElement))
	require.Greater(t, addForeignTwins(doc.Root()), 100)

	raw, err := doc.WriteToBytes()
	require.NoError(t, err)

	var want, have EntitiesDescriptor

	require.NoError(t, xml.Unmarshal([]byte(everyMetadataElement), &want))
	require.NoError(t, xml.Unmarshal(raw, &have))
	assert.Equal(t, want, have)

	entity := have.EntityDescriptors[0]
	for _, v := range []any{
		entity, *entity.Organization, *entity.AffiliationDescriptor, entity.ContactPeople[0],
		entity.IDPSSODescriptors[0], entity.IDPSSODescriptors[0].SSODescriptor, entity.SPSSODescriptors[0],
		entity.AuthnAuthorityDescriptors[0], entity.PDPDescriptors[0], entity.AttributeAuthorityDescriptors[0],
		entity.SPSSODescriptors[0].AttributeConsumingServices[0], entity.IDPSSODescriptors[0].KeyDescriptors[0],
		entity.IDPSSODescriptors[0].KeyDescriptors[0].KeyInfo,
	} {
		value := reflect.ValueOf(v)
		for i := range value.NumField() {
			field := value.Type().Field(i)
			if kind := field.Type.Kind(); field.IsExported() && kind == reflect.Slice || field.Type == reflect.TypeFor[*Extensions]() {
				assert.False(t, value.Field(i).IsZero(), "%T.%s", v, field.Name)
			}
		}
	}

	for _, v := range []string{entity.EntityID, entity.ContactPeople[0].Company, entity.ContactPeople[0].GivenName, entity.ContactPeople[0].SurName} {
		assert.NotEmpty(t, v)
		assert.NotContains(t, v, "evil")
	}
}

func TestRequestedAttributeRefusesUnknownElement(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{"ShouldAcceptAttributeValue", `<saml:AttributeValue>admin</saml:AttributeValue>`, ""},
		{"ShouldRefuseAttributeValueOfMetadata", `<AttributeValue>admin</AttributeValue>`,
			`the RequestedAttribute "role" has an element AttributeValue of the namespace "urn:oasis:names:tc:SAML:2.0:metadata", and may only have an AttributeValue of the namespace "urn:oasis:names:tc:SAML:2.0:assertion"`},
		{"ShouldRefuseAttributeValueOfNoNamespace", `<AttributeValue xmlns="">admin</AttributeValue>`, `has an element AttributeValue of the namespace ""`},
		{"ShouldRefuseAnotherElement", `<saml:AttributeValue>admin</saml:AttributeValue><saml:Value>user</saml:Value>`, `has an element Value of the namespace`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(everyMetadataElement, `<saml:AttributeValue>admin</saml:AttributeValue>`, tc.have, 1)

			entities, err := ParseServiceProvidersMetadata([]byte(raw))
			if tc.expected != "" {
				require.ErrorContains(t, err, tc.expected)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, []AttributeValue{{Value: "admin"}}, entities[0].SPSSODescriptors[0].AttributeConsumingServices[0].RequestedAttributes[0].Values)
		})
	}
}

func addForeignTwins(el *etree.Element) (twins int) {
	for _, child := range el.ChildElements() {
		if el.Tag == "Extensions" || el.Tag == "RequestedAttribute" {
			return twins
		}

		for _, after := range []int{0, 1} {
			twin := child.Copy()
			twin.Space = "x"
			twin.CreateAttr("xmlns:x", "urn:example:x")

			twin.CreateAttr("entityID", "https://evil.example.com")
			twin.CreateAttr("Location", "https://evil.example.com")

			if len(twin.ChildElements()) == 0 {
				twin.SetText("https://evil.example.com")
			}

			el.InsertChildAt(child.Index()+after, twin)

			twins++
		}

		twins += addForeignTwins(child)
	}

	return twins
}
