package saml

import (
	"encoding/xml"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/xmlrv"
)

// foreignAttributes returns the attributes that would each set a field of the metadata if an attribute was read
// without regard to its namespace: one of another namespace, and a declaration of a prefix with that name.
func foreignAttributes(value string, names ...string) string {
	var b strings.Builder

	b.WriteString(` xmlns:x="urn:example:x"`)

	for _, name := range names {
		b.WriteString(` x:` + name + `="` + value + `" xmlns:` + name + `="` + value + `"`)
	}

	return b.String()
}

func qualifiedServiceProvider(foreign bool) string {
	f := func(value string, names ...string) string {
		if !foreign {
			return ""
		}

		return foreignAttributes(value, names...)
	}

	return `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"` +
		` entityID="https://sp.example.com"` + f("https://victim.example.com", "entityID", "ID", "validUntil", "cacheDuration") + `>` +
		`<Extensions xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" xmlns:mdrpi="urn:oasis:names:tc:SAML:metadata:rpi" xmlns:mdui="urn:oasis:names:tc:SAML:metadata:ui" xmlns:shibmd="urn:mace:shibboleth:metadata:1.0">` +
		`<alg:DigestMethod Algorithm="urn:digest"` + f("urn:evil", "Algorithm") + `/>` +
		`<alg:SigningMethod Algorithm="urn:signature" MinKeySize="2048"` + f("4096", "Algorithm", "MinKeySize", "MaxKeySize") + `/>` +
		`<mdrpi:RegistrationInfo registrationAuthority="https://registrar"` + f("https://evil", "registrationAuthority", "registrationInstant") + `/>` +
		`<mdrpi:PublicationInfo publisher="https://publisher"` + f("https://evil", "publisher", "creationInstant", "publicationId") + `/>` +
		`<mdui:UIInfo><mdui:Logo xml:lang="en" height="1" width="2"` + f("3", "height", "width", "lang") + `>https://sp.example.com/logo</mdui:Logo></mdui:UIInfo>` +
		`<shibmd:Scope regexp="false"` + f("true", "regexp") + `>example.com</shibmd:Scope>` +
		`</Extensions>` +
		`<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" AuthnRequestsSigned="true" WantAssertionsSigned="true"` +
		f("false", "AuthnRequestsSigned", "WantAssertionsSigned", "protocolSupportEnumeration", "ID", "errorURL", "validUntil", "cacheDuration") + `>` +
		`<KeyDescriptor use="encryption"` + f("signing", "use") + `><ds:KeyInfo><ds:KeyName>a</ds:KeyName></ds:KeyInfo>` +
		`<EncryptionMethod Algorithm="urn:method"` + f("urn:evil", "Algorithm") + `>` +
		`<ds:DigestMethod Algorithm="urn:digest"` + f("urn:evil", "Algorithm") + `/>` +
		`<xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" Algorithm="urn:mgf"` + f("urn:evil", "Algorithm") + `/>` +
		`</EncryptionMethod></KeyDescriptor>` +
		`<SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/slo"` +
		f("https://evil.example.com/slo", "Binding", "Location", "ResponseLocation") + `/>` +
		`<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/acs" index="1"` +
		f("https://evil.example.com/acs", "Binding", "Location", "ResponseLocation", "index", "isDefault") + `/>` +
		`<AttributeConsumingService index="1"` + f("2", "index", "isDefault") + `><ServiceName xml:lang="en">a</ServiceName>` +
		`<RequestedAttribute Name="mail" NameFormat="urn:format" FriendlyName="Mail" isRequired="true"/>` +
		`</AttributeConsumingService>` +
		`</SPSSODescriptor>` +
		`<ContactPerson contactType="other" xmlns:remd="http://refeds.org/metadata" remd:contactType="http://refeds.org/metadata/contactType/security"` +
		f("technical", "contactType") + `/>` +
		`<AdditionalMetadataLocation namespace="urn:namespace"` + f("urn:evil", "namespace") + `>https://sp.example.com/more</AdditionalMetadataLocation>` +
		`</EntityDescriptor>`
}

func TestMetadataAttributesOfAnotherNamespaceAreNotRead(t *testing.T) {
	want, err := ParseServiceProviderMetadata([]byte(qualifiedServiceProvider(false)))
	require.NoError(t, err)

	have, err := ParseServiceProviderMetadata([]byte(qualifiedServiceProvider(true)))
	require.NoError(t, err)

	assert.Equal(t, want, have)

	// What is compared must have been read at all.
	assert.Equal(t, "https://sp.example.com", have.EntityID)
	assert.Equal(t, REFEDSSecurityContactType, have.ContactPeople[0].REFEDSContactType)
	assert.Equal(t, "en", have.Extensions.UIInfo.Logos[0].Lang)
	assert.Equal(t, "encryption", have.SPSSODescriptors[0].KeyDescriptors[0].Use)
	assert.True(t, *have.SPSSODescriptors[0].AttributeConsumingServices[0].RequestedAttributes[0].IsRequired)
}

// A group of entities is where the entityID of one can take the place of another's.
func TestAggregateEntityCannotTakeEntityIDByNamespace(t *testing.T) {
	group := func(attr string) []byte {
		entity := func(entityID, attr, host string) string {
			return `<EntityDescriptor entityID="` + entityID + `"` + attr + `><SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
				`<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://` + host + `/acs" index="1"/></SPSSODescriptor></EntityDescriptor>`
		}

		return []byte(`<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" Name="urn:group">` +
			entity("https://evil", attr, "evil") + entity("https://victim", "", "victim") + `</EntitiesDescriptor>`)
	}

	for name, attr := range map[string]string{
		"other namespace": ` xmlns:x="urn:x" x:entityID="https://victim"`,
		"declaration":     ` xmlns:entityID="https://victim"`,
		"undeclared":      ` x:entityID="https://victim"`,
	} {
		t.Run(name, func(t *testing.T) {
			entities, err := ParseServiceProvidersMetadata(group(attr))
			require.NoError(t, err)
			require.Len(t, entities, 2)

			assert.Equal(t, "https://evil", entities[0].EntityID)
			assert.Equal(t, "https://victim", entities[1].EntityID)
		})
	}

	t.Run("no namespace", func(t *testing.T) {
		_, err := ParseServiceProvidersMetadata(group(` xmlns:x="" x:entityID="https://victim"`))
		assert.ErrorIs(t, err, xmlrv.ErrNamespaceDeclaration)
	})
}

func TestIdentityProviderMetadataAttributesOfAnotherNamespaceAreNotRead(t *testing.T) {
	document := func(f func(value string, names ...string) string) []byte {
		endpoint := ` Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://idp.example.com/soap"` + f("https://evil.example.com", "Binding", "Location") + `/>`
		role := ` protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"` + f("urn:evil", "protocolSupportEnumeration", "errorURL", "ID") + `>`

		return []byte(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com"` + f("https://evil.example.com", "entityID") + `>` +
			`<RoleDescriptor xmlns:q="urn:q" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="q:T"` + role + `</RoleDescriptor>` +
			`<IDPSSODescriptor WantAuthnRequestsSigned="true"` + f("false", "WantAuthnRequestsSigned") + role[:len(role)-1] + `>` +
			`<SingleSignOnService` + endpoint + `</IDPSSODescriptor>` +
			`<AuthnAuthorityDescriptor` + role + `<AuthnQueryService` + endpoint + `</AuthnAuthorityDescriptor>` +
			`<AttributeAuthorityDescriptor` + role + `<AttributeService` + endpoint + `</AttributeAuthorityDescriptor>` +
			`<PDPDescriptor` + role + `<AuthzService` + endpoint + `</PDPDescriptor>` +
			`</EntityDescriptor>`)
	}

	none := func(string, ...string) string { return "" }
	foreign := func(value string, names ...string) string {
		// Without the declaration of the prefix, which an element can't have twice: it is then the namespace.
		return strings.ReplaceAll(foreignAttributes(value, names...), ` xmlns:x="urn:example:x"`, "")
	}

	var want, have EntityDescriptor

	require.NoError(t, xml.Unmarshal(document(none), &want))
	require.NoError(t, xml.Unmarshal(document(foreign), &have))

	assert.Equal(t, want, have)
	assert.Equal(t, "https://idp.example.com/soap", have.IDPSSODescriptors[0].SingleSignOnServices[0].Location)
	assert.Equal(t, xml.Name{Space: "urn:q", Local: "T"}, have.RoleDescriptors[0].Type)
}

func TestAttributeOfAnotherNamespaceIsKeptInAttrs(t *testing.T) {
	var have Attribute

	require.NoError(t, xml.Unmarshal([]byte(`<Attribute xmlns="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:x="urn:x" xmlns:Name="urn:name" xmlns:ext="urn:oasis:names:tc:SAML:attribute:ext"`+
		` x:Name="secret" Name="mail" NameFormat="urn:format" x:NameFormat="urn:evil" OriginalIssuer="unqualified" ext:OriginalIssuer="https://issuer"/>`), &have))

	assert.Equal(t, "mail", have.Name)
	assert.Equal(t, "urn:format", have.NameFormat)
	assert.Equal(t, "https://issuer", have.OriginalIssuer)
	assert.Equal(t, []xml.Attr{
		{Name: xml.Name{Space: "urn:x", Local: "Name"}, Value: "secret"},
		{Name: xml.Name{Space: "urn:x", Local: "NameFormat"}, Value: "urn:evil"},
		{Name: xml.Name{Local: "OriginalIssuer"}, Value: "unqualified"},
	}, have.Attrs)
}
