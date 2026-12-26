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
