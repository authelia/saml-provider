package samlidp

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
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
	assert.Equal(t, saml.REFEDSSecurityContactType, have.ContactPeople[0].REFEDSContactType)
	assert.Equal(t, "en", have.Extensions.UIInfo.Logos[0].Lang)
	assert.Equal(t, "encryption", have.SPSSODescriptors[0].KeyDescriptors[0].Use)
	assert.True(t, *have.SPSSODescriptors[0].AttributeConsumingServices[0].RequestedAttributes[0].IsRequired)
}
