// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"

	"authelia.com/provider/saml/internal/base64binary"
	"authelia.com/provider/saml/internal/xmlutil"
)

// unqualified returns start with only the attributes that are in no namespace, which are all of those that SAML and
// its extensions define on their own elements. The schema of SAML metadata lets most elements have attributes of any
// other namespace as well, and has an attribute such as x:entityID be one of those (SAMLMeta §2), but encoding/xml
// sets a field whose tag has no namespace from an attribute of that local name in any namespace, and even from a
// declaration such as xmlns:entityID. The type of each element of metadata with attributes is decoded from this, so
// that nothing else on the element can state what they do.
//
// ASVS v5.0.0-1.5.3: parsers of the same data must read it consistently. An attribute of another namespace is not taken
// for that of SAML, as encoding/xml would.
func unqualified(start xml.StartElement) *xml.StartElement {
	attrs := make([]xml.Attr, 0, len(start.Attr))

	for _, attr := range start.Attr {
		if attr.Name.Space == "" {
			attrs = append(attrs, attr)
		}
	}

	start.Attr = attrs

	return &start
}

// EntitiesDescriptor represents the SAML object of the same name. Its signature is not kept, nor is that of any
// descriptor in it, as it would not verify once the metadata is marshalled again. MetadataVerifier verifies the
// signature of a document before it is parsed.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.3.1.
type EntitiesDescriptor struct {
	XMLName             xml.Name             `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntitiesDescriptor"`
	ID                  *string              `xml:",attr,omitempty"`
	ValidUntil          RelaxedTime          `xml:"validUntil,attr"`
	CacheDuration       XSDDuration          `xml:"cacheDuration,attr,omitempty"`
	Name                *string              `xml:",attr,omitempty"`
	Extensions          *Extensions          `xml:"Extensions,omitempty"`
	EntitiesDescriptors []EntitiesDescriptor `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntitiesDescriptor"`
	EntityDescriptors   []EntityDescriptor   `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntityDescriptor"`
}

// UnmarshalXML implements [xml.Unmarshaler].
func (m *EntitiesDescriptor) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	if err := d.DecodeElement((*entitiesDescriptorElement)(m), unqualified(start)); err != nil {
		return err
	}

	m.resolveRoleTypes(start.Attr)

	return nil
}

// EntityDescriptor represents the SAML EntityDescriptor object. Its signature is not kept, as that of an
// EntitiesDescriptor isn't. SignedMetadata of samlidp.Provider and samlsp.Provider returns signed metadata.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.3.2.
type EntityDescriptor struct {
	XMLName                       xml.Name                       `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntityDescriptor"`
	EntityID                      string                         `xml:"entityID,attr"`
	ID                            string                         `xml:",attr,omitempty"`
	ValidUntil                    RelaxedTime                    `xml:"validUntil,attr"`
	CacheDuration                 XSDDuration                    `xml:"cacheDuration,attr,omitempty"`
	Extensions                    *Extensions                    `xml:"Extensions,omitempty"`
	RoleDescriptors               []ExtensionRoleDescriptor      `xml:"RoleDescriptor"`
	IDPSSODescriptors             []IDPSSODescriptor             `xml:"IDPSSODescriptor"`
	SPSSODescriptors              []SPSSODescriptor              `xml:"SPSSODescriptor"`
	AuthnAuthorityDescriptors     []AuthnAuthorityDescriptor     `xml:"AuthnAuthorityDescriptor"`
	AttributeAuthorityDescriptors []AttributeAuthorityDescriptor `xml:"AttributeAuthorityDescriptor"`
	PDPDescriptors                []PDPDescriptor                `xml:"PDPDescriptor"`
	AffiliationDescriptor         *AffiliationDescriptor
	Organization                  *Organization
	ContactPeople                 []ContactPerson              `xml:"ContactPerson"`
	AdditionalMetadataLocations   []AdditionalMetadataLocation `xml:"AdditionalMetadataLocation"`

	// registration is what Registration returns, or nil if that is the metadata itself.
	registration RegisteredServiceProvider
}

// GetEntityID implements RegisteredServiceProvider.
func (m *EntityDescriptor) GetEntityID() string {
	return m.EntityID
}

// GetMetadata implements RegisteredServiceProvider.
func (m *EntityDescriptor) GetMetadata() *EntityDescriptor {
	return m
}

// Registration returns the service provider that the ServiceProviderProvider returned, for metadata that a
// samlidp.Provider got from it, such as the ServiceProviderMetadata of a request. An application finds its own record
// of the service provider in it with a type assertion, rather than by another lookup. It is m for any other metadata.
func (m *EntityDescriptor) Registration() RegisteredServiceProvider {
	if m.registration == nil {
		return m
	}

	return m.registration
}

// WithRegistration returns a copy of m whose Registration is registered, which is what a samlidp.Provider makes of the
// metadata that a ServiceProviderProvider returned with a service provider that isn't the metadata itself. The copy
// shares what m holds, and m is not changed, as it belongs to the application.
func (m *EntityDescriptor) WithRegistration(registered RegisteredServiceProvider) *EntityDescriptor {
	carrier := *m
	carrier.registration = registered

	return &carrier
}

// AdditionalMetadataLocation represents the SAML element AdditionalMetadataLocation, which says where there is more
// metadata of the entity.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.3.2.3.
//
// ASVS v5.0.0-1.3.6: untrusted data must not choose what the server requests. The Location is only read, and nothing is
// ever retrieved from it.
type AdditionalMetadataLocation struct {
	// Namespace is the XML namespace of the root element of the document at Location. It is required.
	Namespace string `xml:"namespace,attr"`
	Location  string `xml:",chardata"`
}

// UnmarshalXML implements [xml.Unmarshaler].
func (m *AdditionalMetadataLocation) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type alias AdditionalMetadataLocation

	if err := d.DecodeElement((*alias)(m), unqualified(start)); err != nil {
		return err
	}

	m.Namespace, m.Location = xmlutil.TrimXMLSpace(m.Namespace), xmlutil.TrimXMLSpace(m.Location)

	return nil
}

// UnmarshalXML implements [xml.Unmarshaler].
func (m *EntityDescriptor) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	if err := d.DecodeElement((*entityDescriptorElement)(m), unqualified(start)); err != nil {
		return err
	}

	m.resolveRoleTypes(start.Attr)

	return nil
}

// Organization represents the SAML Organization object.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.3.2.1.
type Organization struct {
	Extensions               *Extensions     `xml:"Extensions,omitempty"`
	OrganizationNames        []LocalizedName `xml:"OrganizationName"`
	OrganizationDisplayNames []LocalizedName `xml:"OrganizationDisplayName"`
	OrganizationURLs         []LocalizedURI  `xml:"OrganizationURL"`
}

// UnmarshalXML implements [xml.Unmarshaler].
func (m *Organization) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	return d.DecodeElement((*organizationElement)(m), unqualified(start))
}

// LocalizedName represents the SAML type localizedNameType.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.2.4.
type LocalizedName struct {
	Lang  string `xml:"http://www.w3.org/XML/1998/namespace lang,attr"`
	Value string `xml:",chardata"`
}

// LocalizedURI represents the SAML type localizedURIType.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.2.5.
type LocalizedURI struct {
	Lang  string `xml:"http://www.w3.org/XML/1998/namespace lang,attr"`
	Value string `xml:",chardata"`
}

// ContactPerson represents the SAML element ContactPerson.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.3.2.2.
type ContactPerson struct {
	// ContactType is technical, support, administrative, billing or other.
	ContactType string `xml:"contactType,attr"`

	// REFEDSContactType is the remd:contactType attribute of the REFEDS Security Contact Metadata Extension, which
	// is REFEDSSecurityContactType for the security contact that Sirtfi requires, whose ContactType is other.
	REFEDSContactType string `xml:"http://refeds.org/metadata contactType,attr,omitempty"`

	Extensions *Extensions `xml:"Extensions,omitempty"`
	Company    string      `xml:",omitempty"`
	GivenName  string      `xml:",omitempty"`
	SurName    string      `xml:",omitempty"`

	// EmailAddresses are URIs, so an address is written as mailto:someone@example.com.
	EmailAddresses   []string `xml:"EmailAddress"`
	TelephoneNumbers []string `xml:"TelephoneNumber"`
}

// UnmarshalXML implements [xml.Unmarshaler]. The contactType and the remd:contactType attributes have the same
// local name, and each is only read from its own namespace.
func (m *ContactPerson) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	if err := d.DecodeElement((*contactPersonElement)(m), unqualified(start)); err != nil {
		return err
	}

	m.REFEDSContactType = ""

	for _, attr := range start.Attr {
		if attr.Name.Space == refedsNamespace && attr.Name.Local == "contactType" {
			m.REFEDSContactType = attr.Value
		}
	}

	return nil
}

// RoleDescriptor represents the SAML element RoleDescriptor.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.4.1.
type RoleDescriptor struct {
	ID                         string          `xml:",attr,omitempty"`
	ValidUntil                 RelaxedTime     `xml:"validUntil,attr"`
	CacheDuration              XSDDuration     `xml:"cacheDuration,attr,omitempty"`
	ProtocolSupportEnumeration string          `xml:"protocolSupportEnumeration,attr"`
	ErrorURL                   string          `xml:"errorURL,attr,omitempty"`
	Extensions                 *Extensions     `xml:"Extensions,omitempty"`
	KeyDescriptors             []KeyDescriptor `xml:"KeyDescriptor,omitempty"`
	Organization               *Organization   `xml:"Organization,omitempty"`
	ContactPeople              []ContactPerson `xml:"ContactPerson,omitempty"`
}

// ExtensionRoleDescriptor represents an element RoleDescriptor, which describes a role that SAML doesn't define. Its
// type is one that extends the abstract RoleDescriptorType, whatever it adds to which is not kept.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.4.1.
type ExtensionRoleDescriptor struct {
	RoleDescriptor

	// Type is the type that the xsi:type of the element names. It is required, as the type of the element is
	// abstract, and it is empty if the element had none, or one whose prefix wasn't declared.
	Type xml.Name `xml:"-"`

	// unresolvedType is the xsi:type of an element being read, while its prefix may still be declared by an element
	// around it, as the decoder only resolves the names of elements and attributes.
	unresolvedType string
}

// MarshalXML implements [xml.Marshaler].
func (m ExtensionRoleDescriptor) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	if m.Type.Space != "" && m.Type.Local != "" {
		start.Attr = append(start.Attr,
			xml.Attr{Name: xml.Name{Local: "xmlns:xsi"}, Value: xmlutil.XSINamespace},
			xml.Attr{Name: xml.Name{Local: "xmlns:role"}, Value: m.Type.Space},
			xml.Attr{Name: xml.Name{Local: "xsi:type"}, Value: "role:" + m.Type.Local})
	}

	return e.EncodeElement(m.RoleDescriptor, start)
}

// UnmarshalXML implements [xml.Unmarshaler].
func (m *ExtensionRoleDescriptor) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	if err := d.DecodeElement((*roleDescriptorElement)(&m.RoleDescriptor), unqualified(start)); err != nil {
		return err
	}

	for _, attr := range start.Attr {
		if attr.Name.Space == xmlutil.XSINamespace && attr.Name.Local == "type" {
			m.unresolvedType = xmlutil.TrimXMLSpace(attr.Value)
		}
	}

	m.resolveType(start.Attr)

	return nil
}

// resolveType sets Type if it is still unresolved and one of the attributes, which are those of the element or of one
// around it, declares its prefix. It must be called for the innermost element first.
func (m *ExtensionRoleDescriptor) resolveType(attrs []xml.Attr) {
	if m.unresolvedType == "" {
		return
	}

	// A declaration of a prefix has the name xmlns:prefix, and that of the default namespace xmlns.
	declaration, local := xml.Name{Local: "xmlns"}, m.unresolvedType
	if prefix, name, ok := strings.Cut(m.unresolvedType, ":"); ok {
		declaration, local = xml.Name{Space: "xmlns", Local: prefix}, name
	}

	for _, attr := range attrs {
		if attr.Name == declaration {
			m.Type, m.unresolvedType = xml.Name{Space: attr.Value, Local: local}, ""

			return
		}
	}
}

// resolveRoleTypes resolves the types of the role descriptors of m with the namespace declarations among attrs.
func (m *EntityDescriptor) resolveRoleTypes(attrs []xml.Attr) {
	for i := range m.RoleDescriptors {
		m.RoleDescriptors[i].resolveType(attrs)
	}
}

// resolveRoleTypes resolves the types of the role descriptors of every entity in m with the namespace declarations
// among attrs.
func (m *EntitiesDescriptor) resolveRoleTypes(attrs []xml.Attr) {
	for i := range m.EntitiesDescriptors {
		m.EntitiesDescriptors[i].resolveRoleTypes(attrs)
	}

	for i := range m.EntityDescriptors {
		m.EntityDescriptors[i].resolveRoleTypes(attrs)
	}
}

// KeyDescriptor represents the md:KeyDescriptor element of SAMLMeta §2.4.1.1, which holds one key of an entity.
type KeyDescriptor struct {
	// Use is "signing" or "encryption". It is optional, and empty when the attribute is absent, which means that
	// the key is for both (SAMLMeta §2.4.1.1), and is how it is written again.
	Use               string             `xml:"use,attr,omitempty"`
	KeyInfo           KeyInfo            `xml:"http://www.w3.org/2000/09/xmldsig# KeyInfo"`
	EncryptionMethods []EncryptionMethod `xml:"EncryptionMethod"`
}

// UnmarshalXML implements [xml.Unmarshaler]. Only the attributes that are in no namespace are those of SAML.
func (m *KeyDescriptor) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	return d.DecodeElement((*keyDescriptorElement)(m), unqualified(start))
}

// EncryptionMethod represents the md:EncryptionMethod element, of the xenc:EncryptionMethodType of XML
// Encryption §3.2.1, which a KeyDescriptor lists for each algorithm its entity supports (SAMLMeta §2.4.1.1).
// The Metadata Profile for Algorithm Support §2.3 allows the KeySize and any parameters an algorithm defines,
// such as the DigestMethod and OAEPparams of RSA-OAEP (XML Encryption §5.4.2) and its MGF in XML Encryption
// 1.1 (§5.5.2), so that the entity can say which of them it accepts.
type EncryptionMethod struct {
	Algorithm string `xml:"Algorithm,attr"`

	// KeySize is the size of key in bits that the entity accepts for an algorithm with keys of more than one size,
	// or zero if it gives none.
	KeySize int `xml:"http://www.w3.org/2001/04/xmlenc# KeySize,omitempty"`

	// OAEPParams is the base64 encoded OAEP label of RSA-OAEP, or empty if there is none.
	OAEPParams string `xml:"http://www.w3.org/2001/04/xmlenc# OAEPparams,omitempty"`

	// DigestMethod is the digest of RSA-OAEP, or nil if it gives none.
	DigestMethod *DigestMethod `xml:"http://www.w3.org/2000/09/xmldsig# DigestMethod,omitempty"`

	// MGF is the mask generation function of XML Encryption 1.1 RSA-OAEP, or nil if it gives none.
	MGF *MGF `xml:"http://www.w3.org/2009/xmlenc11# MGF,omitempty"`
}

// UnmarshalXML implements [xml.Unmarshaler]. Only the attributes that are in no namespace are those of SAML.
func (m *EncryptionMethod) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type alias EncryptionMethod

	return d.DecodeElement((*alias)(m), unqualified(start))
}

// DigestMethod represents a ds:DigestMethod element, which identifies a digest algorithm of XML Signature, and the
// alg:DigestMethod element of Extensions, which says that an entity can verify a signature whose digest is made
// with the algorithm (Metadata Profile for Algorithm Support §2.4). The schema allows an alg:DigestMethod to hold
// what an algorithm defines beyond its identifier; no digest of XML Signature defines anything, and it is not kept.
type DigestMethod struct {
	Algorithm string `xml:"Algorithm,attr"`
}

// UnmarshalXML implements [xml.Unmarshaler]. Only the attributes that are in no namespace are those of SAML.
func (m *DigestMethod) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type alias DigestMethod

	return d.DecodeElement((*alias)(m), unqualified(start))
}

// MGF represents the xenc11:MGF element, which identifies the mask generation function of XML Encryption 1.1
// RSA-OAEP (§5.5.2).
type MGF struct {
	Algorithm string `xml:"Algorithm,attr"`
}

// UnmarshalXML implements [xml.Unmarshaler]. Only the attributes that are in no namespace are those of SAML.
func (m *MGF) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type alias MGF

	return d.DecodeElement((*alias)(m), unqualified(start))
}

// KeyInfo represents the ds:KeyInfo element of XML Signature §4.4 as a KeyDescriptor holds it. The Metadata
// Interoperability Profile (MetaIOP §2.5.1) has it give the key as a KeyValue, an X509Certificate, or both, and
// lets it name the key as well, which is only a hint.
//
// A KeyName, an RSAKeyValue and an X509Certificate are kept, and written again in that order whatever the order
// they were read in. Every other child is dropped when the element is read, such as a DSAKeyValue or an
// ECKeyValue, an X509SubjectName and a RetrievalMethod, none of which this package can use.
//
// ASVS v5.0.0-9.1.3: keys must only come from trusted sources that were configured. A RetrievalMethod, which would have
// the key fetched from elsewhere, is dropped.
type KeyInfo struct {
	XMLName xml.Name `xml:"http://www.w3.org/2000/09/xmldsig# KeyInfo"`

	// KeyNames are the names of the key (XML Signature §4.4.1). A name is a reference which only its producer can
	// resolve, so a KeyInfo with nothing else gives no key.
	KeyNames []string `xml:"http://www.w3.org/2000/09/xmldsig# KeyName"`

	// KeyValues are the bare public keys (XML Signature §4.4.2), which MetaIOP §2.6.1 requires a metadata consumer
	// to support.
	KeyValues []KeyValue `xml:"http://www.w3.org/2000/09/xmldsig# KeyValue"`

	// DEREncodedKeyValues are the bare public keys that are given as the base64 of a DER SubjectPublicKeyInfo (XML
	// Signature 1.1 §4.5.9). Only an ML-KEM key that is encrypted to is read from one.
	DEREncodedKeyValues []string `xml:"http://www.w3.org/2009/xmldsig11# DEREncodedKeyValue"`

	// X509Data holds the certificates of the key. It is not written when it has none, as a ds:X509Data must not be
	// empty (XML Signature §4.4.4).
	X509Data X509Data `xml:"http://www.w3.org/2000/09/xmldsig# X509Data"`
}

// MarshalXML implements [xml.Marshaler]. It leaves out what the schema of XML Signature doesn't allow to be empty:
// an X509Data that has no certificate, which a KeyInfo that only names its key or only has a KeyValue would
// otherwise gain, and a KeyValue that has no RSAKeyValue, which is one whose key was of a type that is not kept.
func (k KeyInfo) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	type keyInfo struct {
		XMLName   xml.Name   `xml:"http://www.w3.org/2000/09/xmldsig# KeyInfo"`
		DER       []string   `xml:"http://www.w3.org/2009/xmldsig11# DEREncodedKeyValue"`
		KeyNames  []string   `xml:"http://www.w3.org/2000/09/xmldsig# KeyName"`
		KeyValues []KeyValue `xml:"http://www.w3.org/2000/09/xmldsig# KeyValue"`
		X509Data  *X509Data  `xml:"http://www.w3.org/2000/09/xmldsig# X509Data,omitempty"`
	}

	out := keyInfo{KeyNames: k.KeyNames, DER: k.DEREncodedKeyValues}

	for _, keyValue := range k.KeyValues {
		if keyValue.RSAKeyValue != nil {
			out.KeyValues = append(out.KeyValues, keyValue)
		}
	}

	if len(k.X509Data.X509Certificates) != 0 {
		out.X509Data = &k.X509Data
	}

	return e.Encode(out)
}

// KeyValue represents the ds:KeyValue element of XML Signature §4.4.2, which holds a single public key. Only an
// RSA key is kept: RSAKeyValue is nil for a KeyValue which held a key of another type, such as a DSAKeyValue or
// the ECKeyValue of XML Signature 1.1, and such a KeyValue is not written again.
type KeyValue struct {
	XMLName     xml.Name     `xml:"http://www.w3.org/2000/09/xmldsig# KeyValue"`
	RSAKeyValue *RSAKeyValue `xml:"http://www.w3.org/2000/09/xmldsig# RSAKeyValue,omitempty"`
}

// RSAKeyValue represents the ds:RSAKeyValue element of XML Signature §4.4.2.2. Modulus and Exponent are each a
// ds:CryptoBinary: the base64 encoding of the big-endian octets of the number (XML Signature §4.0.1).
type RSAKeyValue struct {
	Modulus  string `xml:"http://www.w3.org/2000/09/xmldsig# Modulus"`
	Exponent string `xml:"http://www.w3.org/2000/09/xmldsig# Exponent"`
}

// NewRSAKeyValue returns the KeyValue which holds key.
func NewRSAKeyValue(key *rsa.PublicKey) KeyValue {
	return KeyValue{RSAKeyValue: &RSAKeyValue{
		Modulus:  base64.StdEncoding.EncodeToString(key.N.Bytes()),
		Exponent: base64.StdEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}
}

// PublicKey returns the RSA public key that v holds, or an error if either number is not a ds:CryptoBinary, the
// modulus is zero or longer than MaximumRSAKeySize, or the exponent is not one an RSA public key can have. Whitespace in the encoding is ignored,
// as that of a long value is wrapped.
func (v RSAKeyValue) PublicKey() (*rsa.PublicKey, error) {
	modulus, err := base64binary.Decode(v.Modulus)
	if err != nil {
		return nil, fmt.Errorf("cannot decode the Modulus of the RSAKeyValue: %w", err)
	}

	exponent, err := base64binary.Decode(v.Exponent)
	if err != nil {
		return nil, fmt.Errorf("cannot decode the Exponent of the RSAKeyValue: %w", err)
	}

	n, e := new(big.Int).SetBytes(modulus), new(big.Int).SetBytes(exponent)

	if n.Sign() == 0 {
		return nil, errors.New("the RSAKeyValue has no Modulus")
	}

	// ASVS v5.0.0-15.2.2: what takes many resources must be bounded, which is the cost of an operation with a key that
	// metadata states.
	if size := n.BitLen(); size > MaximumRSAKeySize {
		return nil, fmt.Errorf("the RSAKeyValue has a Modulus of %d bits, which is longer than the maximum of %d bits", size, MaximumRSAKeySize)
	}

	// The bounds are those of crypto/rsa, which refuses an exponent that doesn't fit in 31 bits.
	//
	// ASVS v5.0.0-1.4.2: range checks must prevent an integer overflow, so the exponent is checked before it is made an
	// int.
	if !e.IsInt64() || e.Int64() < 2 || e.Int64() > 1<<31-1 {
		return nil, errors.New("the RSAKeyValue has an Exponent that can't be used")
	}

	return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}

// X509Data represents the ds:X509Data element of XML Signature §4.4.4. Only its certificates are kept.
type X509Data struct {
	XMLName          xml.Name          `xml:"http://www.w3.org/2000/09/xmldsig# X509Data"`
	X509Certificates []X509Certificate `xml:"http://www.w3.org/2000/09/xmldsig# X509Certificate"`
}

// X509Certificate represents the XMLSEC object of the same name.
type X509Certificate struct {
	XMLName xml.Name `xml:"http://www.w3.org/2000/09/xmldsig# X509Certificate"`
	Data    string   `xml:",chardata"`
}

// Endpoint represents the SAML EndpointType object.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.2.2.
type Endpoint struct {
	Binding          string `xml:"Binding,attr"`
	Location         string `xml:"Location,attr"`
	ResponseLocation string `xml:"ResponseLocation,attr,omitempty"`
}

// checkEndpointLocation returns the location of an endpoint with the binding, without the white space around it, which
// the anyURI type of XML Schema collapses, or an error if it isn't one that the binding can have.
//
// ASVS v5.0.0-1.2.2, v5.0.0-2.2.1: only safe URL protocols may be permitted, and input must be validated against its
// expected structure. Only an http or https URL is accepted, so not javascript: or data:, and the location of an
// unknown binding is dropped.
func checkEndpointLocation(binding string, location string) (string, error) {
	location = xmlutil.TrimXMLSpace(location)

	// Within the SAML standard, the complex type EndpointType describes a
	// SAML protocol binding endpoint at which a SAML entity can be sent
	// protocol messages. In particular, the location of an endpoint type is
	// defined as follows in the Metadata for the OASIS Security Assertion
	// Markup Language (SAML) V2.0 - 2.2.2 Complex Type EndpointType:
	//
	//   Location [Required] A required URI attribute that specifies the
	//   location of the endpoint. The allowable syntax of this URI depends
	//   on the protocol binding.
	switch binding {
	case HTTPPostBinding,
		HTTPPostSimpleSignBinding,
		HTTPRedirectBinding,
		HTTPArtifactBinding,
		SOAPBinding,
		PAOSBinding,
		SOAPBindingV1,
		URIBinding:
		locationURL, err := url.Parse(location)
		if err != nil {
			return "", fmt.Errorf("invalid url %q: %w", location, err)
		}

		switch locationURL.Scheme {
		case "http", "https":
		// ok.
		default:
			return "", fmt.Errorf("invalid url scheme %q for binding %q",
				locationURL.Scheme, binding)
		}
	default:
		// We don't know what form location should take, but the protocol
		// requires that we validate its syntax.
		//
		// In practice, lots of metadata contains random bindings, for example
		// "urn:mace:shibboleth:1.0:profiles:AuthnRequest" from our own test suite.
		//
		// We can't fail, but we also can't allow a location parameter whose syntax we
		// cannot verify. The least-bad course of action here is to set location to
		// and empty string, and hope the caller doesn't care need it.
		location = ""
	}

	return location, nil
}

// UnmarshalXML implements [xml.Unmarshaler].
func (m *Endpoint) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type Alias Endpoint

	aux := &struct {
		*Alias
	}{
		Alias: (*Alias)(m),
	}
	if err := d.DecodeElement(aux, unqualified(start)); err != nil {
		return err
	}

	m.Binding = xmlutil.TrimXMLSpace(m.Binding)

	var err error

	m.Location, err = checkEndpointLocation(m.Binding, m.Location)
	if err != nil {
		return err
	}

	if m.ResponseLocation != "" {
		m.ResponseLocation, err = checkEndpointLocation(m.Binding, m.ResponseLocation)
		if err != nil {
			return err
		}
	}

	return nil
}

// IndexedEndpoint represents the SAML IndexedEndpointType object.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.2.3.
type IndexedEndpoint struct {
	Binding          string  `xml:"Binding,attr"`
	Location         string  `xml:"Location,attr"`
	ResponseLocation *string `xml:"ResponseLocation,attr,omitempty"`
	Index            int     `xml:"index,attr"`
	IsDefault        *bool   `xml:"isDefault,attr"`
}

// UnmarshalXML implements [xml.Unmarshaler]. An endpoint without a valid index is refused.
func (m *IndexedEndpoint) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type Alias IndexedEndpoint

	if err := checkIndex(start); err != nil {
		return err
	}

	aux := &struct {
		*Alias
	}{
		Alias: (*Alias)(m),
	}
	if err := d.DecodeElement(aux, unqualified(start)); err != nil {
		return err
	}

	m.Binding = xmlutil.TrimXMLSpace(m.Binding)

	var err error

	m.Location, err = checkEndpointLocation(m.Binding, m.Location)
	if err != nil {
		return err
	}

	if m.ResponseLocation != nil {
		responseLocation, err := checkEndpointLocation(m.Binding, *m.ResponseLocation)
		if err != nil {
			return err
		}

		if responseLocation != "" {
			m.ResponseLocation = &responseLocation
		} else {
			m.ResponseLocation = nil
		}
	}

	return nil
}

// SSODescriptor represents the SAML complex type SSODescriptor
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.4.2.
type SSODescriptor struct {
	RoleDescriptor
	ArtifactResolutionServices []IndexedEndpoint `xml:"ArtifactResolutionService"`
	SingleLogoutServices       []Endpoint        `xml:"SingleLogoutService"`
	ManageNameIDServices       []Endpoint        `xml:"ManageNameIDService"`
	NameIDFormats              []NameIDFormat    `xml:"NameIDFormat"`
}

// IDPSSODescriptor represents the SAML IDPSSODescriptorType object.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.4.3.
type IDPSSODescriptor struct {
	XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:metadata IDPSSODescriptor"`
	SSODescriptor
	WantAuthnRequestsSigned *bool `xml:",attr"`

	SingleSignOnServices       []Endpoint  `xml:"SingleSignOnService"`
	NameIDMappingServices      []Endpoint  `xml:"NameIDMappingService"`
	AssertionIDRequestServices []Endpoint  `xml:"AssertionIDRequestService"`
	AttributeProfiles          []string    `xml:"AttributeProfile"`
	Attributes                 []Attribute `xml:"urn:oasis:names:tc:SAML:2.0:assertion Attribute"`
}

// UnmarshalXML implements [xml.Unmarshaler]. Only the attributes that are in no namespace are those of SAML.
func (m *IDPSSODescriptor) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	// encoding/xml can't set the XMLName of an embedded struct, so it is read here.
	aux := struct {
		XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:metadata IDPSSODescriptor"`
		*idpSSODescriptorElement
		*ssoDescriptorElement
		*roleDescriptorElement
	}{
		idpSSODescriptorElement: (*idpSSODescriptorElement)(m),
		ssoDescriptorElement:    (*ssoDescriptorElement)(&m.SSODescriptor),
		roleDescriptorElement:   (*roleDescriptorElement)(&m.RoleDescriptor),
	}

	if err := d.DecodeElement(&aux, unqualified(start)); err != nil {
		return err
	}

	m.XMLName = aux.XMLName

	return nil
}

// SPSSODescriptor represents the SAML SPSSODescriptorType object.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.4.2.
type SPSSODescriptor struct {
	XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:metadata SPSSODescriptor"`
	SSODescriptor
	AuthnRequestsSigned        *bool                       `xml:",attr"`
	WantAssertionsSigned       *bool                       `xml:",attr"`
	AssertionConsumerServices  []IndexedEndpoint           `xml:"AssertionConsumerService"`
	AttributeConsumingServices []AttributeConsumingService `xml:"AttributeConsumingService"`
}

// UnmarshalXML implements [xml.Unmarshaler]. Only the attributes that are in no namespace are those of SAML.
func (m *SPSSODescriptor) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	// encoding/xml can't set the XMLName of an embedded struct, so it is read here.
	aux := struct {
		XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:metadata SPSSODescriptor"`
		*spSSODescriptorElement
		*ssoDescriptorElement
		*roleDescriptorElement
	}{
		spSSODescriptorElement: (*spSSODescriptorElement)(m),
		ssoDescriptorElement:   (*ssoDescriptorElement)(&m.SSODescriptor),
		roleDescriptorElement:  (*roleDescriptorElement)(&m.RoleDescriptor),
	}

	if err := d.DecodeElement(&aux, unqualified(start)); err != nil {
		return err
	}

	m.XMLName = aux.XMLName

	return nil
}

// checkIndex returns an error if the element has no index, or one that is not an xs:unsignedShort, as an indexed
// endpoint and an AttributeConsumingService must have (SAMLMeta §2.2.3 and §2.4.4.1).
//
// ASVS v5.0.0-2.2.1: input must be validated against its expected structure, so an index that is missing or is not an
// unsigned short is refused.
func checkIndex(start xml.StartElement) error {
	for _, attr := range start.Attr {
		if attr.Name.Space != "" || attr.Name.Local != "index" {
			continue
		}

		if _, err := xmlutil.ParseUnsignedShort(attr.Value); err != nil {
			return fmt.Errorf("the index %q of the %s is not an unsigned short", attr.Value, start.Name.Local)
		}

		return nil
	}

	return fmt.Errorf("the %s has no index", start.Name.Local)
}

// AttributeConsumingService represents the SAML AttributeConsumingService object.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.4.4.1.
type AttributeConsumingService struct {
	Index               int                  `xml:"index,attr"`
	IsDefault           *bool                `xml:"isDefault,attr"`
	ServiceNames        []LocalizedName      `xml:"ServiceName"`
	ServiceDescriptions []LocalizedName      `xml:"ServiceDescription"`
	RequestedAttributes []RequestedAttribute `xml:"RequestedAttribute"`
}

// UnmarshalXML implements [xml.Unmarshaler]. A service without a valid index is refused.
func (m *AttributeConsumingService) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	if err := checkIndex(start); err != nil {
		return err
	}

	return d.DecodeElement((*attributeConsumingServiceElement)(m), unqualified(start))
}

// RequestedAttribute represents the SAML RequestedAttribute object.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.4.4.2.
type RequestedAttribute struct {
	Attribute
	IsRequired *bool `xml:"isRequired,attr"`
}

// AuthnAuthorityDescriptor represents the SAML AuthnAuthorityDescriptor object.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.4.5.
type AuthnAuthorityDescriptor struct {
	RoleDescriptor
	AuthnQueryServices         []Endpoint     `xml:"AuthnQueryService"`
	AssertionIDRequestServices []Endpoint     `xml:"AssertionIDRequestService"`
	NameIDFormats              []NameIDFormat `xml:"NameIDFormat"`
}

// UnmarshalXML implements [xml.Unmarshaler]. Only the attributes that are in no namespace are those of SAML.
func (m *AuthnAuthorityDescriptor) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	return d.DecodeElement(&struct {
		*authnAuthorityDescriptorElement
		*roleDescriptorElement
	}{
		authnAuthorityDescriptorElement: (*authnAuthorityDescriptorElement)(m),
		roleDescriptorElement:           (*roleDescriptorElement)(&m.RoleDescriptor),
	}, unqualified(start))
}

// PDPDescriptor represents the SAML PDPDescriptor object.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.4.6.
type PDPDescriptor struct {
	RoleDescriptor
	AuthzServices              []Endpoint     `xml:"AuthzService"`
	AssertionIDRequestServices []Endpoint     `xml:"AssertionIDRequestService"`
	NameIDFormats              []NameIDFormat `xml:"NameIDFormat"`
}

// UnmarshalXML implements [xml.Unmarshaler]. Only the attributes that are in no namespace are those of SAML.
func (m *PDPDescriptor) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	return d.DecodeElement(&struct {
		*pdpDescriptorElement
		*roleDescriptorElement
	}{
		pdpDescriptorElement:  (*pdpDescriptorElement)(m),
		roleDescriptorElement: (*roleDescriptorElement)(&m.RoleDescriptor),
	}, unqualified(start))
}

// AttributeAuthorityDescriptor represents the SAML AttributeAuthorityDescriptor object.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.4.7.
type AttributeAuthorityDescriptor struct {
	RoleDescriptor
	AttributeServices          []Endpoint     `xml:"AttributeService"`
	AssertionIDRequestServices []Endpoint     `xml:"AssertionIDRequestService"`
	NameIDFormats              []NameIDFormat `xml:"NameIDFormat"`
	AttributeProfiles          []string       `xml:"AttributeProfile"`
	Attributes                 []Attribute    `xml:"urn:oasis:names:tc:SAML:2.0:assertion Attribute"`
}

// UnmarshalXML implements [xml.Unmarshaler]. Only the attributes that are in no namespace are those of SAML.
func (m *AttributeAuthorityDescriptor) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	return d.DecodeElement(&struct {
		*attributeAuthorityDescriptorElement
		*roleDescriptorElement
	}{
		attributeAuthorityDescriptorElement: (*attributeAuthorityDescriptorElement)(m),
		roleDescriptorElement:               (*roleDescriptorElement)(&m.RoleDescriptor),
	}, unqualified(start))
}

// AffiliationDescriptor represents the SAML AffiliationDescriptor object.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf §2.5.
type AffiliationDescriptor struct {
	AffiliationOwnerID string          `xml:"affiliationOwnerID,attr"`
	ID                 string          `xml:",attr,omitempty"`
	ValidUntil         RelaxedTime     `xml:"validUntil,attr"`
	CacheDuration      XSDDuration     `xml:"cacheDuration,attr,omitempty"`
	Extensions         *Extensions     `xml:"Extensions,omitempty"`
	AffiliateMembers   []string        `xml:"AffiliateMember"`
	KeyDescriptors     []KeyDescriptor `xml:"KeyDescriptor"`
}

// UnmarshalXML implements [xml.Unmarshaler]. Only the attributes that are in no namespace are those of SAML.
func (m *AffiliationDescriptor) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	return d.DecodeElement((*affiliationDescriptorElement)(m), unqualified(start))
}
