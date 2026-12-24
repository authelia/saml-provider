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

const everyMetadataElement = `<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:q="urn:q">
<Extensions><q:a/></Extensions>
<EntitiesDescriptor Name="urn:group"/>
<EntityDescriptor entityID="https://entity.example.com">
  <Extensions><q:b/></Extensions>
  <RoleDescriptor xsi:type="q:T" protocolSupportEnumeration="p"/>
  <IDPSSODescriptor protocolSupportEnumeration="p">
    <Extensions><q:c/></Extensions>
    <KeyDescriptor use="signing">
      <ds:KeyInfo><ds:KeyName>name</ds:KeyName><dsig11:DEREncodedKeyValue xmlns:dsig11="http://www.w3.org/2009/xmldsig11#">AAAA</dsig11:DEREncodedKeyValue><ds:KeyValue><ds:RSAKeyValue><ds:Modulus>AQAB</ds:Modulus><ds:Exponent>AQAB</ds:Exponent></ds:RSAKeyValue></ds:KeyValue><ds:X509Data><ds:X509Certificate>AAAA</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
      <EncryptionMethod Algorithm="urn:algorithm"/>
    </KeyDescriptor>
    <Organization><OrganizationName xml:lang="en">role</OrganizationName></Organization>
    <ContactPerson contactType="support"/>
    <ArtifactResolutionService Binding="urn:b" Location="https://l" index="1"/>
    <SingleLogoutService Binding="urn:b" Location="https://l"/>
    <ManageNameIDService Binding="urn:b" Location="https://l"/>
    <NameIDFormat>urn:format</NameIDFormat>
    <SingleSignOnService Binding="urn:b" Location="https://l"/>
    <NameIDMappingService Binding="urn:b" Location="https://l"/>
    <AssertionIDRequestService Binding="urn:b" Location="https://l"/>
    <AttributeProfile>urn:profile</AttributeProfile>
    <saml:Attribute Name="a"/>
  </IDPSSODescriptor>
  <SPSSODescriptor protocolSupportEnumeration="p">
    <KeyDescriptor/>
    <AssertionConsumerService Binding="urn:b" Location="https://l" index="1"/>
    <AttributeConsumingService index="1">
      <ServiceName xml:lang="en">name</ServiceName>
      <ServiceDescription xml:lang="en">description</ServiceDescription>
      <RequestedAttribute Name="role"><saml:AttributeValue>admin</saml:AttributeValue></RequestedAttribute>
    </AttributeConsumingService>
  </SPSSODescriptor>
  <AuthnAuthorityDescriptor protocolSupportEnumeration="p">
    <KeyDescriptor/>
    <AuthnQueryService Binding="urn:b" Location="https://l"/>
    <AssertionIDRequestService Binding="urn:b" Location="https://l"/>
    <NameIDFormat>urn:format</NameIDFormat>
  </AuthnAuthorityDescriptor>
  <AttributeAuthorityDescriptor protocolSupportEnumeration="p">
    <KeyDescriptor/>
    <AttributeService Binding="urn:b" Location="https://l"/>
    <AssertionIDRequestService Binding="urn:b" Location="https://l"/>
    <NameIDFormat>urn:format</NameIDFormat>
    <AttributeProfile>urn:profile</AttributeProfile>
    <saml:Attribute Name="a"/>
  </AttributeAuthorityDescriptor>
  <PDPDescriptor protocolSupportEnumeration="p">
    <KeyDescriptor/>
    <AuthzService Binding="urn:b" Location="https://l"/>
    <AssertionIDRequestService Binding="urn:b" Location="https://l"/>
    <NameIDFormat>urn:format</NameIDFormat>
  </PDPDescriptor>
  <AffiliationDescriptor affiliationOwnerID="https://owner">
    <Extensions><q:d/></Extensions>
    <AffiliateMember>https://member</AffiliateMember>
    <KeyDescriptor/>
  </AffiliationDescriptor>
  <Organization>
    <Extensions><q:e/></Extensions>
    <OrganizationName xml:lang="en">name</OrganizationName>
    <OrganizationDisplayName xml:lang="en">display</OrganizationDisplayName>
    <OrganizationURL xml:lang="en">https://organization</OrganizationURL>
  </Organization>
  <ContactPerson contactType="technical">
    <Extensions><q:f/></Extensions>
    <Company>company</Company>
    <GivenName>given</GivenName>
    <SurName>sur</SurName>
    <EmailAddress>mailto:a@example.com</EmailAddress>
    <TelephoneNumber>1</TelephoneNumber>
  </ContactPerson>
  <AdditionalMetadataLocation namespace="urn:n">https://more</AdditionalMetadataLocation>
</EntityDescriptor>
</EntitiesDescriptor>`

// addForeignTwins adds, on both sides of each element within el, an element of the same name and content but in another
// namespace. It doesn't within a RequestedAttribute, which refuses it, or within Extensions, which keeps it.
func addForeignTwins(el *etree.Element) (twins int) {
	for _, child := range el.ChildElements() {
		if el.Tag == "Extensions" || el.Tag == "RequestedAttribute" {
			return twins
		}

		for _, after := range []int{0, 1} {
			twin := child.Copy()
			twin.Space = "x"
			twin.CreateAttr("xmlns:x", "urn:example:x")

			// What is only in the twin would show if it was read.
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

	// Every field was read, so none was compared only as empty.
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

// The value limits what is requested, so one that isn't read must not leave a request for every value.
func TestRequestedAttributeRefusesUnknownElement(t *testing.T) {
	testCases := []struct {
		name  string
		value string
		err   string
	}{
		{"ShouldAcceptAttributeValue", `<saml:AttributeValue>admin</saml:AttributeValue>`, ""},
		{"ShouldRefuseAttributeValueOfMetadata", `<AttributeValue>admin</AttributeValue>`,
			`the RequestedAttribute "role" has an element AttributeValue of the namespace "urn:oasis:names:tc:SAML:2.0:metadata", and may only have an AttributeValue of the namespace "urn:oasis:names:tc:SAML:2.0:assertion"`},
		{"ShouldRefuseAttributeValueOfNoNamespace", `<AttributeValue xmlns="">admin</AttributeValue>`, `has an element AttributeValue of the namespace ""`},
		{"ShouldRefuseAnotherElement", `<saml:AttributeValue>admin</saml:AttributeValue><saml:Value>user</saml:Value>`, `has an element Value of the namespace`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(everyMetadataElement, `<saml:AttributeValue>admin</saml:AttributeValue>`, tc.value, 1)

			entities, err := ParseServiceProvidersMetadata([]byte(raw))
			if tc.err != "" {
				require.ErrorContains(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, []AttributeValue{{Value: "admin"}}, entities[0].SPSSODescriptors[0].AttributeConsumingServices[0].RequestedAttributes[0].Values)
		})
	}
}
