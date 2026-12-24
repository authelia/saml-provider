package saml

import "encoding/xml"

// The types in this file are those that the elements of SAML metadata are read with. Each has the fields of the type it
// is named after, which it is converted from, so the two can't differ in anything but their tags: these tags have the
// namespace of each element. encoding/xml reads a field whose tag has no namespace from an element of that name in any
// namespace, and an element of another namespace isn't one that SAML defines, whatever its name (SAMLMeta §1.1).
//
// The exported types don't have the namespace, as encoding/xml would then declare it again on every element that it
// writes. A type that embeds another leaves out its fields, which are decoded with the type for the embedded one.

type entitiesDescriptorElement struct {
	XMLName             xml.Name             `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntitiesDescriptor"`
	ID                  *string              `xml:",attr,omitempty"`
	ValidUntil          RelaxedTime          `xml:"validUntil,attr"`
	CacheDuration       XSDDuration          `xml:"cacheDuration,attr,omitempty"`
	Name                *string              `xml:",attr,omitempty"`
	Extensions          *Extensions          `xml:"urn:oasis:names:tc:SAML:2.0:metadata Extensions"`
	EntitiesDescriptors []EntitiesDescriptor `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntitiesDescriptor"`
	EntityDescriptors   []EntityDescriptor   `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntityDescriptor"`
}

type entityDescriptorElement struct {
	XMLName                       xml.Name                       `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntityDescriptor"`
	EntityID                      string                         `xml:"entityID,attr"`
	ID                            string                         `xml:",attr,omitempty"`
	ValidUntil                    RelaxedTime                    `xml:"validUntil,attr"`
	CacheDuration                 XSDDuration                    `xml:"cacheDuration,attr,omitempty"`
	Extensions                    *Extensions                    `xml:"urn:oasis:names:tc:SAML:2.0:metadata Extensions"`
	RoleDescriptors               []ExtensionRoleDescriptor      `xml:"urn:oasis:names:tc:SAML:2.0:metadata RoleDescriptor"`
	IDPSSODescriptors             []IDPSSODescriptor             `xml:"urn:oasis:names:tc:SAML:2.0:metadata IDPSSODescriptor"`
	SPSSODescriptors              []SPSSODescriptor              `xml:"urn:oasis:names:tc:SAML:2.0:metadata SPSSODescriptor"`
	AuthnAuthorityDescriptors     []AuthnAuthorityDescriptor     `xml:"urn:oasis:names:tc:SAML:2.0:metadata AuthnAuthorityDescriptor"`
	AttributeAuthorityDescriptors []AttributeAuthorityDescriptor `xml:"urn:oasis:names:tc:SAML:2.0:metadata AttributeAuthorityDescriptor"`
	PDPDescriptors                []PDPDescriptor                `xml:"urn:oasis:names:tc:SAML:2.0:metadata PDPDescriptor"`
	AffiliationDescriptor         *AffiliationDescriptor         `xml:"urn:oasis:names:tc:SAML:2.0:metadata AffiliationDescriptor"`
	Organization                  *Organization                  `xml:"urn:oasis:names:tc:SAML:2.0:metadata Organization"`
	ContactPeople                 []ContactPerson                `xml:"urn:oasis:names:tc:SAML:2.0:metadata ContactPerson"`
	AdditionalMetadataLocations   []AdditionalMetadataLocation   `xml:"urn:oasis:names:tc:SAML:2.0:metadata AdditionalMetadataLocation"`
	registration                  RegisteredServiceProvider
}

type organizationElement struct {
	Extensions               *Extensions     `xml:"urn:oasis:names:tc:SAML:2.0:metadata Extensions"`
	OrganizationNames        []LocalizedName `xml:"urn:oasis:names:tc:SAML:2.0:metadata OrganizationName"`
	OrganizationDisplayNames []LocalizedName `xml:"urn:oasis:names:tc:SAML:2.0:metadata OrganizationDisplayName"`
	OrganizationURLs         []LocalizedURI  `xml:"urn:oasis:names:tc:SAML:2.0:metadata OrganizationURL"`
}

type contactPersonElement struct {
	ContactType       string      `xml:"contactType,attr"`
	REFEDSContactType string      `xml:"http://refeds.org/metadata contactType,attr,omitempty"`
	Extensions        *Extensions `xml:"urn:oasis:names:tc:SAML:2.0:metadata Extensions"`
	Company           string      `xml:"urn:oasis:names:tc:SAML:2.0:metadata Company"`
	GivenName         string      `xml:"urn:oasis:names:tc:SAML:2.0:metadata GivenName"`
	SurName           string      `xml:"urn:oasis:names:tc:SAML:2.0:metadata SurName"`
	EmailAddresses    []string    `xml:"urn:oasis:names:tc:SAML:2.0:metadata EmailAddress"`
	TelephoneNumbers  []string    `xml:"urn:oasis:names:tc:SAML:2.0:metadata TelephoneNumber"`
}

type roleDescriptorElement struct {
	ID                         string          `xml:",attr,omitempty"`
	ValidUntil                 RelaxedTime     `xml:"validUntil,attr"`
	CacheDuration              XSDDuration     `xml:"cacheDuration,attr,omitempty"`
	ProtocolSupportEnumeration string          `xml:"protocolSupportEnumeration,attr"`
	ErrorURL                   string          `xml:"errorURL,attr,omitempty"`
	Extensions                 *Extensions     `xml:"urn:oasis:names:tc:SAML:2.0:metadata Extensions"`
	KeyDescriptors             []KeyDescriptor `xml:"urn:oasis:names:tc:SAML:2.0:metadata KeyDescriptor"`
	Organization               *Organization   `xml:"urn:oasis:names:tc:SAML:2.0:metadata Organization"`
	ContactPeople              []ContactPerson `xml:"urn:oasis:names:tc:SAML:2.0:metadata ContactPerson"`
}

type keyDescriptorElement struct {
	Use               string             `xml:"use,attr,omitempty"`
	KeyInfo           KeyInfo            `xml:"http://www.w3.org/2000/09/xmldsig# KeyInfo"`
	EncryptionMethods []EncryptionMethod `xml:"urn:oasis:names:tc:SAML:2.0:metadata EncryptionMethod"`
}

type ssoDescriptorElement struct {
	RoleDescriptor             `xml:"-"`
	ArtifactResolutionServices []IndexedEndpoint `xml:"urn:oasis:names:tc:SAML:2.0:metadata ArtifactResolutionService"`
	SingleLogoutServices       []Endpoint        `xml:"urn:oasis:names:tc:SAML:2.0:metadata SingleLogoutService"`
	ManageNameIDServices       []Endpoint        `xml:"urn:oasis:names:tc:SAML:2.0:metadata ManageNameIDService"`
	NameIDFormats              []NameIDFormat    `xml:"urn:oasis:names:tc:SAML:2.0:metadata NameIDFormat"`
}

type idpSSODescriptorElement struct {
	XMLName                    xml.Name `xml:"-"`
	SSODescriptor              `xml:"-"`
	WantAuthnRequestsSigned    *bool       `xml:",attr"`
	SingleSignOnServices       []Endpoint  `xml:"urn:oasis:names:tc:SAML:2.0:metadata SingleSignOnService"`
	NameIDMappingServices      []Endpoint  `xml:"urn:oasis:names:tc:SAML:2.0:metadata NameIDMappingService"`
	AssertionIDRequestServices []Endpoint  `xml:"urn:oasis:names:tc:SAML:2.0:metadata AssertionIDRequestService"`
	AttributeProfiles          []string    `xml:"urn:oasis:names:tc:SAML:2.0:metadata AttributeProfile"`
	Attributes                 []Attribute `xml:"urn:oasis:names:tc:SAML:2.0:assertion Attribute"`
}

type spSSODescriptorElement struct {
	XMLName                    xml.Name `xml:"-"`
	SSODescriptor              `xml:"-"`
	AuthnRequestsSigned        *bool                       `xml:",attr"`
	WantAssertionsSigned       *bool                       `xml:",attr"`
	AssertionConsumerServices  []IndexedEndpoint           `xml:"urn:oasis:names:tc:SAML:2.0:metadata AssertionConsumerService"`
	AttributeConsumingServices []AttributeConsumingService `xml:"urn:oasis:names:tc:SAML:2.0:metadata AttributeConsumingService"`
}

type attributeConsumingServiceElement struct {
	Index               int                  `xml:"index,attr"`
	IsDefault           *bool                `xml:"isDefault,attr"`
	ServiceNames        []LocalizedName      `xml:"urn:oasis:names:tc:SAML:2.0:metadata ServiceName"`
	ServiceDescriptions []LocalizedName      `xml:"urn:oasis:names:tc:SAML:2.0:metadata ServiceDescription"`
	RequestedAttributes []RequestedAttribute `xml:"urn:oasis:names:tc:SAML:2.0:metadata RequestedAttribute"`
}

type authnAuthorityDescriptorElement struct {
	RoleDescriptor             `xml:"-"`
	AuthnQueryServices         []Endpoint     `xml:"urn:oasis:names:tc:SAML:2.0:metadata AuthnQueryService"`
	AssertionIDRequestServices []Endpoint     `xml:"urn:oasis:names:tc:SAML:2.0:metadata AssertionIDRequestService"`
	NameIDFormats              []NameIDFormat `xml:"urn:oasis:names:tc:SAML:2.0:metadata NameIDFormat"`
}

type pdpDescriptorElement struct {
	RoleDescriptor             `xml:"-"`
	AuthzServices              []Endpoint     `xml:"urn:oasis:names:tc:SAML:2.0:metadata AuthzService"`
	AssertionIDRequestServices []Endpoint     `xml:"urn:oasis:names:tc:SAML:2.0:metadata AssertionIDRequestService"`
	NameIDFormats              []NameIDFormat `xml:"urn:oasis:names:tc:SAML:2.0:metadata NameIDFormat"`
}

type attributeAuthorityDescriptorElement struct {
	RoleDescriptor             `xml:"-"`
	AttributeServices          []Endpoint     `xml:"urn:oasis:names:tc:SAML:2.0:metadata AttributeService"`
	AssertionIDRequestServices []Endpoint     `xml:"urn:oasis:names:tc:SAML:2.0:metadata AssertionIDRequestService"`
	NameIDFormats              []NameIDFormat `xml:"urn:oasis:names:tc:SAML:2.0:metadata NameIDFormat"`
	AttributeProfiles          []string       `xml:"urn:oasis:names:tc:SAML:2.0:metadata AttributeProfile"`
	Attributes                 []Attribute    `xml:"urn:oasis:names:tc:SAML:2.0:assertion Attribute"`
}

type affiliationDescriptorElement struct {
	AffiliationOwnerID string          `xml:"affiliationOwnerID,attr"`
	ID                 string          `xml:",attr,omitempty"`
	ValidUntil         RelaxedTime     `xml:"validUntil,attr"`
	CacheDuration      XSDDuration     `xml:"cacheDuration,attr,omitempty"`
	Extensions         *Extensions     `xml:"urn:oasis:names:tc:SAML:2.0:metadata Extensions"`
	AffiliateMembers   []string        `xml:"urn:oasis:names:tc:SAML:2.0:metadata AffiliateMember"`
	KeyDescriptors     []KeyDescriptor `xml:"urn:oasis:names:tc:SAML:2.0:metadata KeyDescriptor"`
}
