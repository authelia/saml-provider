package saml

import (
	"bytes"
	"compress/flate"
	"encoding/xml"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig/etreeutils"
)

// RequestedAuthnContext represents the SAML object of the same name, an indication of the
// requirements on the authentication process.
//
// It holds either class references or declaration references, which SAMLCore §3.3.2.2.1 treats as
// alternatives: the request is satisfied by any one of them, according to the Comparison.
type RequestedAuthnContext struct {
	XMLName               xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol RequestedAuthnContext"`
	Comparison            string   `xml:",attr,omitempty"`
	AuthnContextClassRefs []string `xml:"urn:oasis:names:tc:SAML:2.0:assertion AuthnContextClassRef"`
	AuthnContextDeclRefs  []string `xml:"urn:oasis:names:tc:SAML:2.0:assertion AuthnContextDeclRef"`
}

// The values of RequestedAuthnContext.Comparison, from SAMLCore §3.3.2.2.1. An empty Comparison
// means AuthnContextComparisonExact.
const (
	AuthnContextComparisonExact   = "exact"
	AuthnContextComparisonMinimum = "minimum"
	AuthnContextComparisonMaximum = "maximum"
	AuthnContextComparisonBetter  = "better"
)

// Element returns an etree.Element representing the object in XML form.
func (r *RequestedAuthnContext) Element() *etree.Element {
	el := etree.NewElement("samlp:RequestedAuthnContext")
	if r.Comparison != "" {
		el.CreateAttr("Comparison", r.Comparison)
	}

	for _, ref := range r.AuthnContextClassRefs {
		el.CreateElement("saml:AuthnContextClassRef").SetText(ref)
	}

	for _, ref := range r.AuthnContextDeclRefs {
		el.CreateElement("saml:AuthnContextDeclRef").SetText(ref)
	}

	return el
}

// AuthnRequest represents the SAML object of the same name, a request from a service provider
// to authenticate a user.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
type AuthnRequest struct {
	XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol AuthnRequest"`

	ID           string         `xml:",attr"`
	Version      string         `xml:",attr"`
	IssueInstant time.Time      `xml:",attr"`
	Destination  string         `xml:",attr"`
	Consent      string         `xml:",attr"`
	Issuer       *Issuer        `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	Signature    *etree.Element `xml:"http://www.w3.org/2000/09/xmldsig# Signature"`

	// Extensions are the protocol extensions of the message (SAMLCore §3.2.1, §3.2.2), or nil if there are none.
	Extensions *ProtocolExtensions `xml:"urn:oasis:names:tc:SAML:2.0:protocol Extensions"`

	Subject               *Subject
	NameIDPolicy          *NameIDPolicy `xml:"urn:oasis:names:tc:SAML:2.0:protocol NameIDPolicy"`
	Conditions            *Conditions   `xml:"urn:oasis:names:tc:SAML:2.0:assertion Conditions"`
	RequestedAuthnContext *RequestedAuthnContext

	// Scoping is which identity providers the requester accepts and how far the request may be proxied (SAMLCore
	// §3.4.1.2).
	Scoping *Scoping `xml:"urn:oasis:names:tc:SAML:2.0:protocol Scoping"`

	ForceAuthn                     *bool  `xml:",attr"`
	IsPassive                      *bool  `xml:",attr"`
	AssertionConsumerServiceIndex  string `xml:",attr"`
	AssertionConsumerServiceURL    string `xml:",attr"`
	ProtocolBinding                string `xml:",attr"`
	AttributeConsumingServiceIndex string `xml:",attr"`
	ProviderName                   string `xml:",attr"`
}

// LogoutRequest  represents the SAML object of the same name, a request from an IDP
// to destroy a user's session.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
type LogoutRequest struct {
	XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol LogoutRequest"`

	ID           string         `xml:",attr"`
	Version      string         `xml:",attr"`
	IssueInstant time.Time      `xml:",attr"`
	NotOnOrAfter *time.Time     `xml:",attr"`
	Destination  string         `xml:",attr"`
	Issuer       *Issuer        `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	NameID       *NameID        `xml:"urn:oasis:names:tc:SAML:2.0:assertion NameID"`
	Signature    *etree.Element `xml:"http://www.w3.org/2000/09/xmldsig# Signature"`

	// Extensions are the protocol extensions of the message (SAMLCore §3.2.1, §3.2.2), or nil if there are none.
	Extensions *ProtocolExtensions `xml:"urn:oasis:names:tc:SAML:2.0:protocol Extensions"`

	// EncryptedID is the EncryptedID element which identifies the principal in place of the NameID (SAMLCore
	// §3.7.1). Element writes it and not the NameID when it is set. It isn't unmarshalled: the receiver decrypts
	// it from the element whose signature it verified, as IdpLogoutRequest.Validate and
	// ServiceProvider.DecryptNameID do.
	EncryptedID *etree.Element `xml:"-"`

	SessionIndexes []SessionIndex `xml:"urn:oasis:names:tc:SAML:2.0:protocol SessionIndex"`
}

// Element returns an etree.Element representing the object in XML form.
func (r *LogoutRequest) Element() *etree.Element {
	el := etree.NewElement("samlp:LogoutRequest")
	el.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	el.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")
	el.CreateAttr("ID", r.ID)
	el.CreateAttr("Version", r.Version)
	el.CreateAttr("IssueInstant", RelaxedTime(r.IssueInstant).String())

	if r.NotOnOrAfter != nil {
		el.CreateAttr("NotOnOrAfter", RelaxedTime(*r.NotOnOrAfter).String())
	}

	if r.Destination != "" {
		el.CreateAttr("Destination", r.Destination)
	}

	if r.Issuer != nil {
		el.AddChild(r.Issuer.Element())
	}

	if r.Signature != nil {
		el.AddChild(r.Signature)
	}

	if r.Extensions != nil {
		el.AddChild(r.Extensions.Element())
	}

	// The schema has one identifier, and a NameID must never be written beside its own ciphertext.
	switch {
	case r.EncryptedID != nil:
		el.AddChild(r.EncryptedID.Copy())
	case r.NameID != nil:
		el.AddChild(r.NameID.Element())
	}

	for i := range r.SessionIndexes {
		el.AddChild(r.SessionIndexes[i].Element())
	}

	return el
}

// MarshalXML implements [xml.Marshaler].
func (r LogoutRequest) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	type Alias LogoutRequest

	aux := &struct {
		IssueInstant RelaxedTime  `xml:",attr"`
		NotOnOrAfter *RelaxedTime `xml:",attr,omitempty"`
		*Alias
	}{
		IssueInstant: RelaxedTime(r.IssueInstant),
		NotOnOrAfter: (*RelaxedTime)(r.NotOnOrAfter),
		Alias:        (*Alias)(&r),
	}

	return e.Encode(aux)
}

// UnmarshalXML implements [xml.Unmarshaler].
func (r *LogoutRequest) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type Alias LogoutRequest

	aux := &struct {
		IssueInstant RelaxedTime  `xml:",attr"`
		NotOnOrAfter *RelaxedTime `xml:",attr"`
		*Alias
	}{
		Alias: (*Alias)(r),
	}
	if err := d.DecodeElement(&aux, &start); err != nil {
		return err
	}

	r.IssueInstant = time.Time(aux.IssueInstant)
	r.NotOnOrAfter = (*time.Time)(aux.NotOnOrAfter)

	return nil
}

// Bytes returns a byte array representation of the LogoutRequest.
func (r *LogoutRequest) Bytes() ([]byte, error) {
	doc := etreeutils.NewDocumentWithRoot(r.Element())

	buf, err := doc.WriteToBytes()
	if err != nil {
		return nil, err
	}

	return buf, nil
}

// Deflate returns a compressed byte array of the LogoutRequest.
func (r *LogoutRequest) Deflate() ([]byte, error) {
	buf, err := r.Bytes()
	if err != nil {
		return nil, err
	}

	var b bytes.Buffer

	writer, err := flate.NewWriter(&b, flate.DefaultCompression)
	if err != nil {
		return nil, err
	}

	if _, err := writer.Write(buf); err != nil {
		return nil, err
	}

	if err := writer.Close(); err != nil {
		return nil, err
	}

	return b.Bytes(), nil
}

// Element returns an etree.Element representing the object in XML form.
//
//nolint:gocyclo // Complexity is inherent to the specification being implemented.
func (r *AuthnRequest) Element() *etree.Element {
	el := etree.NewElement("samlp:AuthnRequest")
	el.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	el.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")
	el.CreateAttr("ID", r.ID)
	el.CreateAttr("Version", r.Version)
	el.CreateAttr("IssueInstant", RelaxedTime(r.IssueInstant).String())

	if r.Destination != "" {
		el.CreateAttr("Destination", r.Destination)
	}

	if r.Consent != "" {
		el.CreateAttr("Consent", r.Consent)
	}

	if r.Issuer != nil {
		el.AddChild(r.Issuer.Element())
	}

	if r.Signature != nil {
		el.AddChild(r.Signature)
	}

	if r.Extensions != nil {
		el.AddChild(r.Extensions.Element())
	}

	if r.Subject != nil {
		el.AddChild(r.Subject.Element())
	}

	if r.NameIDPolicy != nil {
		el.AddChild(r.NameIDPolicy.Element())
	}

	if r.Conditions != nil {
		el.AddChild(r.Conditions.Element())
	}

	if r.RequestedAuthnContext != nil {
		el.AddChild(r.RequestedAuthnContext.Element())
	}

	if r.Scoping != nil {
		el.AddChild(r.Scoping.Element())
	}

	if r.ForceAuthn != nil {
		el.CreateAttr("ForceAuthn", strconv.FormatBool(*r.ForceAuthn))
	}

	if r.IsPassive != nil {
		el.CreateAttr("IsPassive", strconv.FormatBool(*r.IsPassive))
	}

	if r.AssertionConsumerServiceIndex != "" {
		el.CreateAttr("AssertionConsumerServiceIndex", r.AssertionConsumerServiceIndex)
	}

	if r.AssertionConsumerServiceURL != "" {
		el.CreateAttr("AssertionConsumerServiceURL", r.AssertionConsumerServiceURL)
	}

	if r.ProtocolBinding != "" {
		el.CreateAttr("ProtocolBinding", r.ProtocolBinding)
	}

	if r.AttributeConsumingServiceIndex != "" {
		el.CreateAttr("AttributeConsumingServiceIndex", r.AttributeConsumingServiceIndex)
	}

	if r.ProviderName != "" {
		el.CreateAttr("ProviderName", r.ProviderName)
	}

	return el
}

// MarshalXML implements [xml.Marshaler].
func (r AuthnRequest) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	type Alias AuthnRequest

	aux := &struct {
		IssueInstant RelaxedTime `xml:",attr"`
		*Alias
	}{
		IssueInstant: RelaxedTime(r.IssueInstant),
		Alias:        (*Alias)(&r),
	}

	return e.Encode(aux)
}

// UnmarshalXML implements [xml.Unmarshaler].
func (r *AuthnRequest) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type Alias AuthnRequest

	aux := &struct {
		IssueInstant RelaxedTime `xml:",attr"`
		*Alias
	}{
		Alias: (*Alias)(r),
	}
	if err := d.DecodeElement(&aux, &start); err != nil {
		return err
	}

	r.IssueInstant = time.Time(aux.IssueInstant)

	return nil
}

// Issuer represents the SAML object of the same name.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
type Issuer struct {
	XMLName         xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	NameQualifier   string   `xml:",attr"`
	SPNameQualifier string   `xml:",attr"`
	Format          string   `xml:",attr"`
	SPProvidedID    string   `xml:",attr"`
	Value           string   `xml:",chardata"`
}

// Element returns an etree.Element representing the object in XML form.
func (a *Issuer) Element() *etree.Element {
	el := etree.NewElement("saml:Issuer")
	if a.NameQualifier != "" {
		el.CreateAttr("NameQualifier", a.NameQualifier)
	}

	if a.SPNameQualifier != "" {
		el.CreateAttr("SPNameQualifier", a.SPNameQualifier)
	}

	if a.Format != "" {
		el.CreateAttr("Format", a.Format)
	}

	if a.SPProvidedID != "" {
		el.CreateAttr("SPProvidedID", a.SPProvidedID)
	}

	el.SetText(a.Value)

	return el
}

// NameIDPolicy represents the SAML object of the same name.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
type NameIDPolicy struct {
	XMLName         xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol NameIDPolicy"`
	Format          *string  `xml:",attr"`
	SPNameQualifier *string  `xml:",attr"`
	AllowCreate     *bool    `xml:",attr"`
}

// Element returns an etree.Element representing the object in XML form.
func (a *NameIDPolicy) Element() *etree.Element {
	el := etree.NewElement("samlp:NameIDPolicy")
	if a.Format != nil && *a.Format != "" {
		el.CreateAttr("Format", *a.Format)
	}

	if a.SPNameQualifier != nil {
		el.CreateAttr("SPNameQualifier", *a.SPNameQualifier)
	}

	if a.AllowCreate != nil {
		el.CreateAttr("AllowCreate", strconv.FormatBool(*a.AllowCreate))
	}

	return el
}

// ArtifactResolve represents the SAML object of the same name.
type ArtifactResolve struct {
	XMLName      xml.Name       `xml:"urn:oasis:names:tc:SAML:2.0:protocol ArtifactResolve"`
	ID           string         `xml:",attr"`
	Version      string         `xml:",attr"`
	IssueInstant time.Time      `xml:",attr"`
	Destination  string         `xml:",attr,omitempty"`
	Issuer       *Issuer        `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	Signature    *etree.Element `xml:"http://www.w3.org/2000/09/xmldsig# Signature"`

	// Extensions are the protocol extensions of the message (SAMLCore §3.2.1, §3.2.2), or nil if there are none.
	Extensions *ProtocolExtensions `xml:"urn:oasis:names:tc:SAML:2.0:protocol Extensions"`
	Artifact   string              `xml:"urn:oasis:names:tc:SAML:2.0:protocol Artifact"`
}

// Element returns an etree.Element representing the object in XML form.
func (r *ArtifactResolve) Element() *etree.Element {
	el := etree.NewElement("samlp:ArtifactResolve")
	el.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	el.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")

	// Note: This namespace is not used by any element or attribute name, but
	// is required so that the AttributeValue type element can have a value like
	// "xs:string". If we don't declare it here, then it will be stripped by the
	// cannonicalizer. This could be avoided by providing a prefix list to the
	// cannonicalizer, but prefix lists do not appear to be implemented correctly
	// in some libraries, so the safest action is to always produce XML that is
	// (a) in canonical form and (b) does not require prefix lists.
	el.CreateAttr("xmlns:xs", "http://www.w3.org/2001/XMLSchema")

	el.CreateAttr("ID", r.ID)
	el.CreateAttr("Version", r.Version)
	el.CreateAttr("IssueInstant", RelaxedTime(r.IssueInstant).String())

	if r.Destination != "" {
		el.CreateAttr("Destination", r.Destination)
	}

	if r.Issuer != nil {
		el.AddChild(r.Issuer.Element())
	}

	if r.Signature != nil {
		// ADFS requires that <Signature> come before <Artifact>.
		// ref: https://authelia.com/provider/saml/issues/535
		// ref: https://www.wiktorzychla.com/2017/09/adfs-and-saml2-artifact-binding-woes.html
		el.AddChild(r.Signature)
	}

	if r.Extensions != nil {
		el.AddChild(r.Extensions.Element())
	}

	artifact := etree.NewElement("samlp:Artifact")
	artifact.SetText(r.Artifact)
	el.AddChild(artifact)

	return el
}

// SoapRequest returns a SOAP Envelope contining the ArtifactResolve request.
func (r *ArtifactResolve) SoapRequest() *etree.Element {
	return soapRequestEnvelope(r.Element())
}

// soapRequestEnvelope returns a SOAP envelope whose body is message.
func soapRequestEnvelope(message *etree.Element) *etree.Element {
	envelope := etree.NewElement("soapenv:Envelope")
	envelope.CreateAttr("xmlns:soapenv", "http://schemas.xmlsoap.org/soap/envelope/")
	envelope.CreateAttr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance")

	body := etree.NewElement("soapenv:Body")
	envelope.AddChild(body)
	body.AddChild(message)

	return envelope
}

// MarshalXML implements [xml.Marshaler].
func (r ArtifactResolve) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	type Alias ArtifactResolve

	aux := &struct {
		IssueInstant RelaxedTime `xml:",attr"`
		*Alias
	}{
		IssueInstant: RelaxedTime(r.IssueInstant),
		Alias:        (*Alias)(&r),
	}

	return e.Encode(aux)
}

// UnmarshalXML implements [xml.Unmarshaler].
func (r *ArtifactResolve) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type Alias ArtifactResolve

	aux := &struct {
		IssueInstant RelaxedTime `xml:",attr"`
		*Alias
	}{
		Alias: (*Alias)(r),
	}
	if err := d.DecodeElement(&aux, &start); err != nil {
		return err
	}

	r.IssueInstant = time.Time(aux.IssueInstant)

	return nil
}

// ArtifactResponse represents the SAML object of the same name. The message that it returns is optional (SAMLCore
// §3.5.2): Response is nil for an empty response, or when the message is not a Response.
type ArtifactResponse struct {
	XMLName      xml.Name       `xml:"urn:oasis:names:tc:SAML:2.0:protocol ArtifactResponse"`
	ID           string         `xml:",attr"`
	InResponseTo string         `xml:",attr"`
	Version      string         `xml:",attr"`
	IssueInstant time.Time      `xml:",attr"`
	Issuer       *Issuer        `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	Signature    *etree.Element `xml:"http://www.w3.org/2000/09/xmldsig# Signature"`

	// Extensions are the protocol extensions of the message (SAMLCore §3.2.1, §3.2.2), or nil if there are none.
	Extensions *ProtocolExtensions `xml:"urn:oasis:names:tc:SAML:2.0:protocol Extensions"`
	Status     Status              `xml:"urn:oasis:names:tc:SAML:2.0:protocol Status"`
	Response   *Response           `xml:"urn:oasis:names:tc:SAML:2.0:protocol Response"`
}

// Element returns an etree.Element representing the object in XML form. It returns the error of Assertion.Element
// for the assertion of its Response.
func (r *ArtifactResponse) Element() (*etree.Element, error) {
	el := etree.NewElement("samlp:ArtifactResponse")
	el.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	el.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")

	// Note: This namespace is not used by any element or attribute name, but
	// is required so that the AttributeValue type element can have a value like
	// "xs:string". If we don't declare it here, then it will be stripped by the
	// cannonicalizer. This could be avoided by providing a prefix list to the
	// cannonicalizer, but prefix lists do not appear to be implemented correctly
	// in some libraries, so the safest action is to always produce XML that is
	// (a) in canonical form and (b) does not require prefix lists.
	el.CreateAttr("xmlns:xs", "http://www.w3.org/2001/XMLSchema")

	el.CreateAttr("ID", r.ID)

	if r.InResponseTo != "" {
		el.CreateAttr("InResponseTo", r.InResponseTo)
	}

	el.CreateAttr("Version", r.Version)
	el.CreateAttr("IssueInstant", RelaxedTime(r.IssueInstant).String())

	if r.Issuer != nil {
		el.AddChild(r.Issuer.Element())
	}

	if r.Signature != nil {
		el.AddChild(r.Signature)
	}

	if r.Extensions != nil {
		el.AddChild(r.Extensions.Element())
	}

	el.AddChild(r.Status.Element())

	if r.Response != nil {
		responseEl, err := r.Response.Element()
		if err != nil {
			return nil, err
		}

		el.AddChild(responseEl)
	}

	return el, nil
}

// MarshalXML implements [xml.Marshaler].
func (r ArtifactResponse) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	type Alias ArtifactResponse

	aux := &struct {
		IssueInstant RelaxedTime `xml:",attr"`
		*Alias
	}{
		IssueInstant: RelaxedTime(r.IssueInstant),
		Alias:        (*Alias)(&r),
	}

	return e.Encode(aux)
}

// UnmarshalXML implements [xml.Unmarshaler].
func (r *ArtifactResponse) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type Alias ArtifactResponse

	aux := &struct {
		IssueInstant RelaxedTime `xml:",attr"`
		*Alias
	}{
		Alias: (*Alias)(r),
	}
	if err := d.DecodeElement(&aux, &start); err != nil {
		return err
	}

	r.IssueInstant = time.Time(aux.IssueInstant)

	return nil
}

// Response represents the SAML object of the same name.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
type Response struct {
	XMLName      xml.Name       `xml:"urn:oasis:names:tc:SAML:2.0:protocol Response"`
	ID           string         `xml:",attr"`
	InResponseTo string         `xml:",attr"`
	Version      string         `xml:",attr"`
	IssueInstant time.Time      `xml:",attr"`
	Destination  string         `xml:",attr"`
	Consent      string         `xml:",attr"`
	Issuer       *Issuer        `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	Signature    *etree.Element `xml:"http://www.w3.org/2000/09/xmldsig# Signature"`

	// Extensions are the protocol extensions of the message (SAMLCore §3.2.1, §3.2.2), or nil if there are none.
	Extensions *ProtocolExtensions `xml:"urn:oasis:names:tc:SAML:2.0:protocol Extensions"`
	Status     Status              `xml:"urn:oasis:names:tc:SAML:2.0:protocol Status"`

	// TODO(ross): more than one EncryptedAssertion is allowed.
	EncryptedAssertion *etree.Element `xml:"urn:oasis:names:tc:SAML:2.0:assertion EncryptedAssertion"`

	// TODO(ross): more than one Assertion is allowed.
	Assertion *Assertion `xml:"urn:oasis:names:tc:SAML:2.0:assertion Assertion"`
}

// Element returns an etree.Element representing the object in XML form. It returns the error of Assertion.Element
// for its Assertion.
func (r *Response) Element() (*etree.Element, error) {
	el := etree.NewElement("samlp:Response")
	el.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	el.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")

	// Note: This namespace is not used by any element or attribute name, but
	// is required so that the AttributeValue type element can have a value like
	// "xs:string". If we don't declare it here, then it will be stripped by the
	// cannonicalizer. This could be avoided by providing a prefix list to the
	// cannonicalizer, but prefix lists do not appear to be implemented correctly
	// in some libraries, so the safest action is to always produce XML that is
	// (a) in canonical form and (b) does not require prefix lists.
	el.CreateAttr("xmlns:xs", "http://www.w3.org/2001/XMLSchema")

	el.CreateAttr("ID", r.ID)

	if r.InResponseTo != "" {
		el.CreateAttr("InResponseTo", r.InResponseTo)
	}

	el.CreateAttr("Version", r.Version)
	el.CreateAttr("IssueInstant", RelaxedTime(r.IssueInstant).String())

	if r.Destination != "" {
		el.CreateAttr("Destination", r.Destination)
	}

	if r.Consent != "" {
		el.CreateAttr("Consent", r.Consent)
	}

	if r.Issuer != nil {
		el.AddChild(r.Issuer.Element())
	}

	if r.Signature != nil {
		el.AddChild(r.Signature)
	}

	if r.Extensions != nil {
		el.AddChild(r.Extensions.Element())
	}

	el.AddChild(r.Status.Element())

	if r.EncryptedAssertion != nil {
		el.AddChild(r.EncryptedAssertion)
	}

	if r.Assertion != nil {
		assertionEl, err := r.Assertion.Element()
		if err != nil {
			return nil, err
		}

		el.AddChild(assertionEl)
	}

	return el, nil
}

// MarshalXML implements [xml.Marshaler].
func (r Response) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	type Alias Response

	aux := &struct {
		IssueInstant RelaxedTime `xml:",attr"`
		*Alias
	}{
		IssueInstant: RelaxedTime(r.IssueInstant),
		Alias:        (*Alias)(&r),
	}

	return e.Encode(aux)
}

// UnmarshalXML implements [xml.Unmarshaler].
func (r *Response) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type Alias Response

	aux := &struct {
		IssueInstant RelaxedTime `xml:",attr"`
		*Alias
	}{
		Alias: (*Alias)(r),
	}
	if err := d.DecodeElement(&aux, &start); err != nil {
		return err
	}

	r.IssueInstant = time.Time(aux.IssueInstant)

	return nil
}

// Status represents the SAML object of the same name.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
type Status struct {
	XMLName       xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol Status"`
	StatusCode    StatusCode
	StatusMessage *StatusMessage
	StatusDetail  *StatusDetail `xml:"urn:oasis:names:tc:SAML:2.0:protocol StatusDetail"`
}

// Element returns an etree.Element representing the object in XML form.
func (s *Status) Element() *etree.Element {
	el := etree.NewElement("samlp:Status")
	el.AddChild(s.StatusCode.Element())

	if s.StatusMessage != nil {
		el.AddChild(s.StatusMessage.Element())
	}

	if s.StatusDetail != nil {
		el.AddChild(s.StatusDetail.Element())
	}

	return el
}

// StatusCode represents the SAML object of the same name.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
type StatusCode struct {
	XMLName    xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol StatusCode"`
	Value      string   `xml:",attr"`
	StatusCode *StatusCode
}

// Element returns an etree.Element representing the object in XML form.
func (s *StatusCode) Element() *etree.Element {
	el := etree.NewElement("samlp:StatusCode")
	el.CreateAttr("Value", s.Value)

	if s.StatusCode != nil {
		el.AddChild(s.StatusCode.Element())
	}

	return el
}

// StatusSuccess means the request succeeded. Additional information MAY be returned in the <StatusMessage> and/or <StatusDetail> elements.
//
// TODO(ross): this value is mostly constant, but is mutated in tests. Fix the hacky test so this can be const.
var StatusSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success"

const (
	// The permissible top-level <StatusCode> values are as follows:.

	// StatusRequester means the request could not be performed due to an error on the part of the requester.
	StatusRequester = "urn:oasis:names:tc:SAML:2.0:status:Requester"

	// StatusResponder means the request could not be performed due to an error on the part of the SAML responder or SAML authority.
	StatusResponder = "urn:oasis:names:tc:SAML:2.0:status:Responder"

	// StatusVersionMismatch means the SAML responder could not process the request because the version of the request message was incorrect.
	StatusVersionMismatch = "urn:oasis:names:tc:SAML:2.0:status:VersionMismatch"

	// The following second-level status codes are referenced at various places in this specification. Additional
	// second-level status codes MAY be defined in future versions of the SAML specification. System entities
	// are free to define more specific status codes by defining appropriate URI references.

	// StatusAuthnFailed means the responding provider was unable to successfully authenticate the principal.
	StatusAuthnFailed = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"

	// StatusInvalidAttrNameOrValue means Unexpected or invalid content was encountered within a <saml:Attribute> or <saml:AttributeValue> element.
	StatusInvalidAttrNameOrValue = "urn:oasis:names:tc:SAML:2.0:status:InvalidAttrNameOrValue"

	// StatusInvalidNameIDPolicy means the responding provider cannot or will not support the requested name identifier policy.
	StatusInvalidNameIDPolicy = "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy"

	// StatusNoAuthnContext means the specified authentication context requirements cannot be met by the responder.
	StatusNoAuthnContext = "urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext"

	// StatusNoAvailableIDP is used by an intermediary to indicate that none of the supported identity provider <Loc> elements in an <IDPList> can be resolved or that none of the supported identity providers are available.
	StatusNoAvailableIDP = "urn:oasis:names:tc:SAML:2.0:status:NoAvailableIDP"

	// StatusNoPassive means Indicates the responding provider cannot authenticate the principal passively, as has been requested.
	StatusNoPassive = "urn:oasis:names:tc:SAML:2.0:status:NoPassive" //nolint:gosec

	// StatusNoSupportedIDP is used by an intermediary to indicate that none of the identity providers in an <IDPList> are supported by the intermediary.
	StatusNoSupportedIDP = "urn:oasis:names:tc:SAML:2.0:status:NoSupportedIDP"

	// StatusPartialLogout is used by a session authority to indicate to a session participant that it was not able to propagate logout to all other session participants.
	StatusPartialLogout = "urn:oasis:names:tc:SAML:2.0:status:PartialLogout"

	// StatusProxyCountExceeded means Indicates that a responding provider cannot authenticate the principal directly and is not permitted to proxy the request further.
	StatusProxyCountExceeded = "urn:oasis:names:tc:SAML:2.0:status:ProxyCountExceeded"

	// StatusRequestDenied means the SAML responder or SAML authority is able to process the request but has chosen not to respond. This status code MAY be used when there is concern about the security context of the request message or the sequence of request messages received from a particular requester.
	StatusRequestDenied = "urn:oasis:names:tc:SAML:2.0:status:RequestDenied"

	// StatusRequestUnsupported means the SAML responder or SAML authority does not support the request.
	StatusRequestUnsupported = "urn:oasis:names:tc:SAML:2.0:status:RequestUnsupported"

	// StatusRequestVersionDeprecated means the SAML responder cannot process any requests with the protocol version specified in the request.
	StatusRequestVersionDeprecated = "urn:oasis:names:tc:SAML:2.0:status:RequestVersionDeprecated"

	// StatusRequestVersionTooHigh means the SAML responder cannot process the request because the protocol version specified in the request message is a major upgrade from the highest protocol version supported by the responder.
	StatusRequestVersionTooHigh = "urn:oasis:names:tc:SAML:2.0:status:RequestVersionTooHigh"

	// StatusRequestVersionTooLow means the SAML responder cannot process the request because the protocol version specified in the request message is too low.
	StatusRequestVersionTooLow = "urn:oasis:names:tc:SAML:2.0:status:RequestVersionTooLow"

	// StatusResourceNotRecognized means the resource value provided in the request message is invalid or unrecognized.
	StatusResourceNotRecognized = "urn:oasis:names:tc:SAML:2.0:status:ResourceNotRecognized"

	// StatusTooManyResponses means the response message would contain more elements than the SAML responder is able to return.
	StatusTooManyResponses = "urn:oasis:names:tc:SAML:2.0:status:TooManyResponses"

	// StatusUnknownAttrProfile means an entity that has no knowledge of a particular attribute profile has been presented with an attribute means drawn from that profile.
	StatusUnknownAttrProfile = "urn:oasis:names:tc:SAML:2.0:status:UnknownAttrProfile"

	// StatusUnknownPrincipal means the responding provider does not recognize the principal specified or implied by the request.
	StatusUnknownPrincipal = "urn:oasis:names:tc:SAML:2.0:status:UnknownPrincipal"

	// StatusUnsupportedBinding means the SAML responder cannot properly fulfill the request using the protocol binding specified in the request.
	StatusUnsupportedBinding = "urn:oasis:names:tc:SAML:2.0:status:UnsupportedBinding"
)

// StatusMessage represents the SAML element StatusMessage.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §3.2.2.3.
type StatusMessage struct {
	XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol StatusMessage"`
	Value   string   `xml:",chardata"`
}

// Element returns an etree.Element representing the object in XML form.
func (sm StatusMessage) Element() *etree.Element {
	el := etree.NewElement("samlp:StatusMessage")
	el.SetText(sm.Value)

	return el
}

// StatusDetail represents the SAML element StatusDetail.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §3.2.2.4.
type StatusDetail struct {
	Children []*etree.Element
}

// Element returns an etree.Element representing the object in XML form.
func (sm StatusDetail) Element() *etree.Element {
	el := etree.NewElement("samlp:StatusDetail")
	for _, child := range sm.Children {
		el.AddChild(child)
	}

	return el
}

// UnmarshalXML implements [xml.Unmarshaler]. The children of a StatusDetail are any elements at all (SAMLCore
// §3.2.2.4), so they are kept as elements. Each is rebuilt from what the decoder read, with the namespace of
// every element declared as a default namespace where it changes and the namespace of an attribute given a
// prefix of its own, which says the same as what was sent although it may be spelled differently. The detail
// of a status that was received is text of the other party, and is not to be trusted with anything.
func (sm *StatusDetail) UnmarshalXML(d *xml.Decoder, _ xml.StartElement) error {
	var stack []*etree.Element

	// spaces is the namespace that is in effect as the default at each level of the stack.
	spaces := []string{""}

	for {
		token, err := d.Token()
		if err != nil {
			return err
		}

		switch t := token.(type) {
		case xml.StartElement:
			el := etree.NewElement(t.Name.Local)

			if t.Name.Space != spaces[len(spaces)-1] {
				el.CreateAttr("xmlns", t.Name.Space)
			}

			for i, attr := range t.Attr {
				switch {
				case attr.Name.Space == "xmlns", attr.Name.Space == "" && attr.Name.Local == "xmlns":
				case attr.Name.Space == "":
					el.CreateAttr(attr.Name.Local, attr.Value)
				default:
					prefix := fmt.Sprintf("a%d", i)

					el.CreateAttr("xmlns:"+prefix, attr.Name.Space)
					el.CreateAttr(prefix+":"+attr.Name.Local, attr.Value)
				}
			}

			if len(stack) == 0 {
				sm.Children = append(sm.Children, el)
			} else {
				stack[len(stack)-1].AddChild(el)
			}

			stack, spaces = append(stack, el), append(spaces, t.Name.Space)
		case xml.EndElement:
			if len(stack) == 0 {
				return nil
			}

			stack, spaces = stack[:len(stack)-1], spaces[:len(spaces)-1]
		case xml.CharData:
			if len(stack) != 0 {
				stack[len(stack)-1].CreateText(string(t))
			}
		}
	}
}

// Assertion represents the SAML element Assertion.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.3.3.
type Assertion struct {
	XMLName      xml.Name       `xml:"urn:oasis:names:tc:SAML:2.0:assertion Assertion"`
	ID           string         `xml:",attr"`
	IssueInstant time.Time      `xml:",attr"`
	Version      string         `xml:",attr"`
	Issuer       Issuer         `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	Signature    *etree.Element `xml:"http://www.w3.org/2000/09/xmldsig# Signature"`
	Subject      *Subject
	Conditions   *Conditions `xml:"urn:oasis:names:tc:SAML:2.0:assertion Conditions"`
	// Advice *Advice
	// Statements []Statement.
	AuthnStatements []AuthnStatement `xml:"urn:oasis:names:tc:SAML:2.0:assertion AuthnStatement"`
	// AuthzDecisionStatements []AuthzDecisionStatement.
	AttributeStatements []AttributeStatement `xml:"urn:oasis:names:tc:SAML:2.0:assertion AttributeStatement"`
}

// Element returns an etree.Element representing the object in XML form, in canonical form. It returns an error if
// the assertion can't be canonicalized, such as when an element that the caller supplied, like the Signature or
// the EncryptedID of the Subject, uses a namespace prefix that it doesn't declare.
func (a *Assertion) Element() (*etree.Element, error) {
	el := etree.NewElement("saml:Assertion")
	el.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	el.CreateAttr("Version", "2.0")
	el.CreateAttr("ID", a.ID)
	el.CreateAttr("IssueInstant", RelaxedTime(a.IssueInstant).String())
	el.AddChild(a.Issuer.Element())

	if a.Signature != nil {
		el.AddChild(a.Signature)
	}

	if a.Subject != nil {
		el.AddChild(a.Subject.Element())
	}

	if a.Conditions != nil {
		el.AddChild(a.Conditions.Element())
	}

	for _, authnStatement := range a.AuthnStatements {
		el.AddChild(authnStatement.Element())
	}

	for _, attributeStatement := range a.AttributeStatements {
		el.AddChild(attributeStatement.Element())
	}

	if err := etreeutils.TransformExcC14n(el, canonicalizerPrefixList, false); err != nil {
		return nil, fmt.Errorf("cannot canonicalize the assertion: %w", err)
	}
	// Canonicalization removes the declaration of the xs prefix, because it is only used in the value
	// of xsi:type, but an encrypted assertion stands alone once decrypted and must declare it. This
	// does not affect the signature, because canonicalization removes it again when verifying.
	if len(a.AttributeStatements) != 0 {
		el.CreateAttr("xmlns:xs", "http://www.w3.org/2001/XMLSchema")
	}

	return el, nil
}

// MarshalXML implements [xml.Marshaler].
func (a Assertion) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	type Alias Assertion

	aux := &struct {
		IssueInstant RelaxedTime `xml:",attr"`
		*Alias
	}{
		IssueInstant: RelaxedTime(a.IssueInstant),
		Alias:        (*Alias)(&a),
	}

	return e.Encode(aux)
}

// UnmarshalXML implements [xml.Unmarshaler].
func (a *Assertion) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type Alias Assertion

	aux := &struct {
		IssueInstant RelaxedTime `xml:",attr"`
		*Alias
	}{
		Alias: (*Alias)(a),
	}
	if err := d.DecodeElement(&aux, &start); err != nil {
		return err
	}

	a.IssueInstant = time.Time(aux.IssueInstant)

	return nil
}

// Subject represents the SAML element Subject.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.4.1.
type Subject struct {
	XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:assertion Subject"`
	NameID  *NameID  `xml:"urn:oasis:names:tc:SAML:2.0:assertion NameID"`

	// EncryptedID is the EncryptedID element which identifies the subject in place of the NameID (SAMLCore
	// §2.2.4). Element writes it and not the NameID when it is set. It isn't unmarshalled: a service provider
	// decrypts it, and the Subject it returns has the NameID.
	EncryptedID *etree.Element `xml:"-"`

	SubjectConfirmations []SubjectConfirmation `xml:"urn:oasis:names:tc:SAML:2.0:assertion SubjectConfirmation"`
}

// Element returns an etree.Element representing the object in XML form.
func (a *Subject) Element() *etree.Element {
	el := etree.NewElement("saml:Subject")

	// The schema has one identifier, and a NameID must never be written beside its own ciphertext.
	switch {
	case a.EncryptedID != nil:
		el.AddChild(a.EncryptedID.Copy())
	case a.NameID != nil:
		el.AddChild(a.NameID.Element())
	}

	for _, v := range a.SubjectConfirmations {
		el.AddChild(v.Element())
	}

	return el
}

// NameID represents the SAML element NameID.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.2.3.
type NameID struct {
	NameQualifier   string `xml:",attr"`
	SPNameQualifier string `xml:",attr"`
	Format          string `xml:",attr"`
	SPProvidedID    string `xml:",attr"`
	Value           string `xml:",chardata"`
}

// Element returns an etree.Element representing the object in XML form.
func (a *NameID) Element() *etree.Element {
	el := etree.NewElement("saml:NameID")
	if a.NameQualifier != "" {
		el.CreateAttr("NameQualifier", a.NameQualifier)
	}

	if a.SPNameQualifier != "" {
		el.CreateAttr("SPNameQualifier", a.SPNameQualifier)
	}

	if a.Format != "" {
		el.CreateAttr("Format", a.Format)
	}

	if a.SPProvidedID != "" {
		el.CreateAttr("SPProvidedID", a.SPProvidedID)
	}

	if a.Value != "" {
		el.SetText(a.Value)
	}

	return el
}

// SessionIndex represents the SAML element SessionIndex.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §3.7.1.
type SessionIndex struct {
	Value string `xml:",chardata"`
}

// Element returns an etree.Element representing the object in XML form.
func (s *SessionIndex) Element() *etree.Element {
	el := etree.NewElement("samlp:SessionIndex")
	el.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")

	if s.Value != "" {
		el.SetText(s.Value)
	}

	return el
}

// SubjectConfirmation represents the SAML element SubjectConfirmation.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.4.1.1.
type SubjectConfirmation struct {
	Method string  `xml:",attr"`
	NameID *NameID `xml:"urn:oasis:names:tc:SAML:2.0:assertion NameID"`

	// EncryptedID is the EncryptedID element which identifies the confirming entity in place of the NameID
	// (SAMLCore §2.4.1.1), as for Subject.
	EncryptedID *etree.Element `xml:"-"`

	SubjectConfirmationData *SubjectConfirmationData `xml:"urn:oasis:names:tc:SAML:2.0:assertion SubjectConfirmationData"`
}

// Element returns an etree.Element representing the object in XML form.
func (a *SubjectConfirmation) Element() *etree.Element {
	el := etree.NewElement("saml:SubjectConfirmation")
	el.CreateAttr("Method", a.Method)

	switch {
	case a.EncryptedID != nil:
		el.AddChild(a.EncryptedID.Copy())
	case a.NameID != nil:
		el.AddChild(a.NameID.Element())
	}

	if a.SubjectConfirmationData != nil {
		el.AddChild(a.SubjectConfirmationData.Element())
	}

	return el
}

// SubjectConfirmationData represents the SAML element SubjectConfirmationData.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.4.1.2.
type SubjectConfirmationData struct {
	NotBefore    time.Time `xml:",attr"`
	NotOnOrAfter time.Time `xml:",attr"`
	Recipient    string    `xml:",attr,omitempty"`
	InResponseTo string    `xml:",attr,omitempty"`
	Address      string    `xml:",attr,omitempty"`
}

// Element returns an etree.Element representing the object in XML form.
func (s *SubjectConfirmationData) Element() *etree.Element {
	el := etree.NewElement("saml:SubjectConfirmationData")
	if !s.NotBefore.IsZero() {
		el.CreateAttr("NotBefore", RelaxedTime(s.NotBefore).String())
	}

	if !s.NotOnOrAfter.IsZero() {
		el.CreateAttr("NotOnOrAfter", RelaxedTime(s.NotOnOrAfter).String())
	}

	if s.Recipient != "" {
		el.CreateAttr("Recipient", s.Recipient)
	}

	if s.InResponseTo != "" {
		el.CreateAttr("InResponseTo", s.InResponseTo)
	}

	if s.Address != "" {
		el.CreateAttr("Address", s.Address)
	}

	return el
}

// MarshalXML implements [xml.Marshaler].
func (s SubjectConfirmationData) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	type Alias SubjectConfirmationData

	aux := &struct {
		NotBefore    *RelaxedTime `xml:",attr,omitempty"`
		NotOnOrAfter *RelaxedTime `xml:",attr,omitempty"`
		*Alias
	}{
		NotBefore:    optionalTime(s.NotBefore),
		NotOnOrAfter: optionalTime(s.NotOnOrAfter),
		Alias:        (*Alias)(&s),
	}

	return e.EncodeElement(aux, start)
}

// UnmarshalXML implements [xml.Unmarshaler].
func (s *SubjectConfirmationData) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type Alias SubjectConfirmationData

	aux := &struct {
		NotBefore    RelaxedTime `xml:",attr"`
		NotOnOrAfter RelaxedTime `xml:",attr"`
		*Alias
	}{
		Alias: (*Alias)(s),
	}
	if err := d.DecodeElement(&aux, &start); err != nil {
		return err
	}

	s.NotBefore = time.Time(aux.NotBefore)
	s.NotOnOrAfter = time.Time(aux.NotOnOrAfter)

	return nil
}

// Conditions represents the SAML element Conditions.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.5.1.
type Conditions struct {
	NotBefore            time.Time             `xml:",attr"`
	NotOnOrAfter         time.Time             `xml:",attr"`
	AudienceRestrictions []AudienceRestriction `xml:"urn:oasis:names:tc:SAML:2.0:assertion AudienceRestriction"`
	OneTimeUse           *OneTimeUse           `xml:"urn:oasis:names:tc:SAML:2.0:assertion OneTimeUse"`
	ProxyRestriction     *ProxyRestriction     `xml:"urn:oasis:names:tc:SAML:2.0:assertion ProxyRestriction"`
}

// Element returns an etree.Element representing the object in XML form.
func (c *Conditions) Element() *etree.Element {
	el := etree.NewElement("saml:Conditions")
	if !c.NotBefore.IsZero() {
		el.CreateAttr("NotBefore", RelaxedTime(c.NotBefore).String())
	}

	if !c.NotOnOrAfter.IsZero() {
		el.CreateAttr("NotOnOrAfter", RelaxedTime(c.NotOnOrAfter).String())
	}

	for _, v := range c.AudienceRestrictions {
		el.AddChild(v.Element())
	}

	if c.OneTimeUse != nil {
		el.AddChild(c.OneTimeUse.Element())
	}

	if c.ProxyRestriction != nil {
		el.AddChild(c.ProxyRestriction.Element())
	}

	return el
}

// MarshalXML implements [xml.Marshaler].
func (c Conditions) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	type Alias Conditions

	aux := &struct {
		NotBefore    *RelaxedTime `xml:",attr,omitempty"`
		NotOnOrAfter *RelaxedTime `xml:",attr,omitempty"`
		*Alias
	}{
		NotBefore:    optionalTime(c.NotBefore),
		NotOnOrAfter: optionalTime(c.NotOnOrAfter),
		Alias:        (*Alias)(&c),
	}

	return e.EncodeElement(aux, start)
}

// UnmarshalXML implements [xml.Unmarshaler].
func (c *Conditions) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type Alias Conditions

	aux := &struct {
		NotBefore    RelaxedTime `xml:",attr"`
		NotOnOrAfter RelaxedTime `xml:",attr"`
		*Alias
	}{
		Alias: (*Alias)(c),
	}
	if err := d.DecodeElement(&aux, &start); err != nil {
		return err
	}

	c.NotBefore = time.Time(aux.NotBefore)
	c.NotOnOrAfter = time.Time(aux.NotOnOrAfter)

	return nil
}

// AudienceRestriction represents the SAML element AudienceRestriction.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.5.1.4.
type AudienceRestriction struct {
	Audiences []Audience `xml:"urn:oasis:names:tc:SAML:2.0:assertion Audience"`
}

// Element returns an etree.Element representing the object in XML form.
func (a *AudienceRestriction) Element() *etree.Element {
	el := etree.NewElement("saml:AudienceRestriction")
	for _, audience := range a.Audiences {
		el.AddChild(audience.Element())
	}

	return el
}

// Audience represents the SAML element Audience.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.5.1.4.
type Audience struct {
	Value string `xml:",chardata"`
}

// Element returns an etree.Element representing the object in XML form.
func (a *Audience) Element() *etree.Element {
	el := etree.NewElement("saml:Audience")
	el.SetText(a.Value)

	return el
}

// OneTimeUse represents the SAML element OneTimeUse.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.5.1.5.
type OneTimeUse struct{}

// Element returns an etree.Element representing the object in XML form.
func (a *OneTimeUse) Element() *etree.Element {
	return etree.NewElement("saml:OneTimeUse")
}

// ProxyRestriction represents the SAML element ProxyRestriction.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.5.1.6.
type ProxyRestriction struct {
	// Count is how many times an assertion may be issued on the basis of the one before it, starting from this
	// one. Zero means that the relying party must not issue an assertion to another on the basis of this one,
	// and nil is no limit.
	Count *int `xml:",attr"`

	// Audiences are those that an assertion may be issued to on the basis of this one. None is no restriction.
	Audiences []Audience `xml:"urn:oasis:names:tc:SAML:2.0:assertion Audience"`
}

// UnmarshalXML implements [xml.Unmarshaler]. It returns an error if the Count is not a non-negative integer.
func (a *ProxyRestriction) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	aux := struct {
		Count     *string    `xml:",attr"`
		Audiences []Audience `xml:"urn:oasis:names:tc:SAML:2.0:assertion Audience"`
	}{}

	if err := d.DecodeElement(&aux, &start); err != nil {
		return err
	}

	restriction := ProxyRestriction{Audiences: aux.Audiences}

	if aux.Count != nil {
		count, err := parseNonNegativeInteger(*aux.Count)
		if err != nil {
			return fmt.Errorf("the Count of the ProxyRestriction is %w", err)
		}

		restriction.Count = &count
	}

	*a = restriction

	return nil
}

// clone returns a copy of the restriction which shares nothing with it, or nil for nil.
func (a *ProxyRestriction) clone() *ProxyRestriction {
	if a == nil {
		return nil
	}

	restriction := &ProxyRestriction{Audiences: slices.Clone(a.Audiences)}

	if a.Count != nil {
		count := *a.Count
		restriction.Count = &count
	}

	return restriction
}

// Element returns an etree.Element representing the object in XML form.
func (a *ProxyRestriction) Element() *etree.Element {
	el := etree.NewElement("saml:ProxyRestriction")
	if a.Count != nil {
		el.CreateAttr("Count", strconv.Itoa(*a.Count))
	}

	for _, v := range a.Audiences {
		el.AddChild(v.Element())
	}

	return el
}

// AuthnStatement represents the SAML element AuthnStatement.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.7.2.
type AuthnStatement struct {
	AuthnInstant        time.Time        `xml:",attr"`
	SessionIndex        string           `xml:",attr"`
	SessionNotOnOrAfter *time.Time       `xml:",attr,omitempty"`
	SubjectLocality     *SubjectLocality `xml:"urn:oasis:names:tc:SAML:2.0:assertion SubjectLocality"`
	AuthnContext        AuthnContext     `xml:"urn:oasis:names:tc:SAML:2.0:assertion AuthnContext"`
}

// Element returns an etree.Element representing the object in XML form.
func (a *AuthnStatement) Element() *etree.Element {
	el := etree.NewElement("saml:AuthnStatement")
	el.CreateAttr("AuthnInstant", RelaxedTime(a.AuthnInstant).String())

	if a.SessionIndex != "" {
		el.CreateAttr("SessionIndex", a.SessionIndex)
	}

	if a.SessionNotOnOrAfter != nil {
		el.CreateAttr("SessionNotOnOrAfter", RelaxedTime(*a.SessionNotOnOrAfter).String())
	}

	if a.SubjectLocality != nil {
		el.AddChild(a.SubjectLocality.Element())
	}

	el.AddChild(a.AuthnContext.Element())

	return el
}

// MarshalXML implements [xml.Marshaler].
func (a AuthnStatement) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	type Alias AuthnStatement

	aux := &struct {
		AuthnInstant        RelaxedTime  `xml:",attr"`
		SessionNotOnOrAfter *RelaxedTime `xml:",attr,omitempty"`
		*Alias
	}{
		AuthnInstant:        RelaxedTime(a.AuthnInstant),
		SessionNotOnOrAfter: (*RelaxedTime)(a.SessionNotOnOrAfter),
		Alias:               (*Alias)(&a),
	}

	return e.EncodeElement(aux, start)
}

// UnmarshalXML implements [xml.Unmarshaler].
func (a *AuthnStatement) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type Alias AuthnStatement

	aux := &struct {
		AuthnInstant        RelaxedTime  `xml:",attr"`
		SessionNotOnOrAfter *RelaxedTime `xml:",attr,omitempty"`
		*Alias
	}{
		Alias: (*Alias)(a),
	}
	if err := d.DecodeElement(&aux, &start); err != nil {
		return err
	}

	a.AuthnInstant = time.Time(aux.AuthnInstant)
	a.SessionNotOnOrAfter = (*time.Time)(aux.SessionNotOnOrAfter)

	return nil
}

// SubjectLocality represents the SAML element SubjectLocality.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.7.2.1.
type SubjectLocality struct {
	Address string `xml:",attr"`
	DNSName string `xml:",attr"`
}

// Element returns an etree.Element representing the object in XML form.
func (a *SubjectLocality) Element() *etree.Element {
	el := etree.NewElement("saml:SubjectLocality")
	if a.Address != "" {
		el.CreateAttr("Address", a.Address)
	}

	if a.DNSName != "" {
		el.CreateAttr("DNSName", a.DNSName)
	}

	return el
}

// AuthnContext represents the SAML element AuthnContext.
//
// A context must hold an AuthnContextClassRef, an AuthnContextDeclRef, or both. A declaration by value
// (AuthnContextDecl) is not represented and is skipped when parsing: it is an XML document in one of the schemas of
// SAMLAuthnCxt, a Session is flat data that applications store as JSON with nowhere to carry one, no profile requires
// it, and a declaration reference says the same thing by URI.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.7.2.2.
type AuthnContext struct {
	AuthnContextClassRef *AuthnContextClassRef `xml:"urn:oasis:names:tc:SAML:2.0:assertion AuthnContextClassRef"`
	AuthnContextDeclRef  *AuthnContextDeclRef  `xml:"urn:oasis:names:tc:SAML:2.0:assertion AuthnContextDeclRef"`

	// AuthenticatingAuthorities holds the entity IDs of the other authorities that took part in authenticating the
	// principal, not including the issuer of the assertion.
	AuthenticatingAuthorities []string `xml:"urn:oasis:names:tc:SAML:2.0:assertion AuthenticatingAuthority"`
}

// Element returns an etree.Element representing the object in XML form.
func (a *AuthnContext) Element() *etree.Element {
	el := etree.NewElement("saml:AuthnContext")
	if a.AuthnContextClassRef != nil {
		el.AddChild(a.AuthnContextClassRef.Element())
	}

	if a.AuthnContextDeclRef != nil {
		el.AddChild(a.AuthnContextDeclRef.Element())
	}

	for _, authority := range a.AuthenticatingAuthorities {
		child := etree.NewElement("saml:AuthenticatingAuthority")
		child.SetText(authority)

		el.AddChild(child)
	}

	return el
}

// AuthnContextClassRef represents the SAML element AuthnContextClassRef.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.7.2.2.
type AuthnContextClassRef struct {
	Value string `xml:",chardata"`
}

// Element returns an etree.Element representing the object in XML form.
func (a *AuthnContextClassRef) Element() *etree.Element {
	el := etree.NewElement("saml:AuthnContextClassRef")
	el.SetText(a.Value)

	return el
}

// AuthnContextDeclRef represents the SAML element AuthnContextDeclRef.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.7.2.2.
type AuthnContextDeclRef struct {
	Value string `xml:",chardata"`
}

// Element returns an etree.Element representing the object in XML form.
func (a *AuthnContextDeclRef) Element() *etree.Element {
	el := etree.NewElement("saml:AuthnContextDeclRef")
	el.SetText(a.Value)

	return el
}

// AttributeStatement represents the SAML element AttributeStatement.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.7.3.
type AttributeStatement struct {
	Attributes []Attribute `xml:"urn:oasis:names:tc:SAML:2.0:assertion Attribute"`

	// EncryptedAttributes are the EncryptedAttribute elements of the statement (SAMLCore §2.7.3.2), which
	// Element writes after the Attributes. They aren't unmarshalled: a service provider decrypts them, and the
	// statement it returns has them among the Attributes.
	EncryptedAttributes []*etree.Element `xml:"-"`
}

// Element returns an etree.Element representing the object in XML form.
func (a *AttributeStatement) Element() *etree.Element {
	el := etree.NewElement("saml:AttributeStatement")
	for _, v := range a.Attributes {
		el.AddChild(v.Element())
	}

	for _, v := range a.EncryptedAttributes {
		el.AddChild(v.Copy())
	}

	return el
}

// Attribute represents the SAML element Attribute.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.7.3.1.
type Attribute struct {
	FriendlyName string `xml:",attr"`
	Name         string `xml:",attr"`
	NameFormat   string `xml:",attr"`

	// OriginalIssuer is the entity ID of the entity that first issued the attribute and its values, for one that
	// is passed on by a proxy, or empty. It is the ext:OriginalIssuer of the SAML V2.0 Attribute Extensions §2.3,
	// and is only informational.
	OriginalIssuer string `xml:"-"`

	// LastModified is when the values of the attribute last changed at their source, or the zero time if that is
	// not stated. It is the ext:LastModified of the SAML V2.0 Attribute Extensions §2.4, and is only
	// informational.
	LastModified time.Time `xml:"-"`

	// Attrs are the other XML attributes of the element, such as x500:Encoding, which SAMLCore §2.7.3.1 allows
	// in any namespace other than that of SAML assertions. The name of each holds its namespace, not its prefix,
	// and namespace declarations are not kept.
	Attrs []xml.Attr `xml:",any,attr"`

	Values []AttributeValue `xml:"urn:oasis:names:tc:SAML:2.0:assertion AttributeValue"`
}

// Element returns an etree.Element representing the object in XML form.
func (a *Attribute) Element() *etree.Element {
	el := etree.NewElement("saml:Attribute")
	if a.FriendlyName != "" {
		el.CreateAttr("FriendlyName", a.FriendlyName)
	}

	if a.Name != "" {
		el.CreateAttr("Name", a.Name)
	}

	if a.NameFormat != "" {
		el.CreateAttr("NameFormat", a.NameFormat)
	}

	for _, attr := range a.attributeExtensionAttrs(true) {
		el.CreateAttr(attr.Name.Local, attr.Value)
	}

	setNamespacedAttrs(el, a.Attrs)

	for _, v := range a.Values {
		el.AddChild(v.Element())
	}

	return el
}

// AttributeValue represents the SAML element AttributeValue.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf §2.7.3.1.1.
type AttributeValue struct {
	Type string `xml:"http://www.w3.org/2001/XMLSchema-instance type,attr"`

	// Nil is whether the value is null, which isn't the same as an empty one. A null value is written as an empty element
	// with xsi:nil, without the Value and the NameID (SAMLCore §2.7.3.1.1).
	Nil bool `xml:"http://www.w3.org/2001/XMLSchema-instance nil,attr"`

	Value  string  `xml:",chardata"`
	NameID *NameID `xml:"urn:oasis:names:tc:SAML:2.0:assertion NameID"`
}

// MarshalXML implements [xml.Marshaler]. It leaves out an xsi:type which is empty, as that isn't a valid QName, and
// declares the prefix xs, as Element does.
func (a AttributeValue) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	if a.Type != "" {
		start.Attr = append(start.Attr,
			extAttr("xmlns:xsi", xsiNamespace),
			extAttr("xmlns:xs", "http://www.w3.org/2001/XMLSchema"),
			extAttr("xsi:type", a.Type))
	}

	if a.Nil {
		if a.Type == "" {
			start.Attr = append(start.Attr, extAttr("xmlns:xsi", xsiNamespace))
		}

		start.Attr = append(start.Attr, extAttr("xsi:nil", "true"))

		return e.EncodeElement(struct{}{}, start)
	}

	aux := struct {
		Value  string  `xml:",chardata"`
		NameID *NameID `xml:"urn:oasis:names:tc:SAML:2.0:assertion NameID"`
	}{
		Value:  a.Value,
		NameID: a.NameID,
	}

	return e.EncodeElement(aux, start)
}

// Element returns an etree.Element representing the object in XML form.
func (a *AttributeValue) Element() *etree.Element {
	el := etree.NewElement("saml:AttributeValue")
	el.CreateAttr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance")
	el.CreateAttr("xmlns:xs", "http://www.w3.org/2001/XMLSchema")

	if a.Type != "" {
		el.CreateAttr("xsi:type", a.Type)
	}

	if a.Nil {
		el.CreateAttr("xsi:nil", "true")

		return el
	}

	if a.NameID != nil {
		el.AddChild(a.NameID.Element())
	}

	el.SetText(a.Value)

	return el
}

// LogoutResponse represents the SAML object of the same name.
//
// See http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
type LogoutResponse struct {
	XMLName      xml.Name       `xml:"urn:oasis:names:tc:SAML:2.0:protocol LogoutResponse"`
	ID           string         `xml:",attr"`
	InResponseTo string         `xml:",attr"`
	Version      string         `xml:",attr"`
	IssueInstant time.Time      `xml:",attr"`
	Destination  string         `xml:",attr"`
	Consent      string         `xml:",attr"`
	Issuer       *Issuer        `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	Signature    *etree.Element `xml:"http://www.w3.org/2000/09/xmldsig# Signature"`

	// Extensions are the protocol extensions of the message (SAMLCore §3.2.1, §3.2.2), or nil if there are none.
	Extensions *ProtocolExtensions `xml:"urn:oasis:names:tc:SAML:2.0:protocol Extensions"`
	Status     Status              `xml:"urn:oasis:names:tc:SAML:2.0:protocol Status"`
}

// Element returns an etree.Element representing the object in XML form.
func (r *LogoutResponse) Element() *etree.Element {
	el := etree.NewElement("samlp:LogoutResponse")
	el.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	el.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")

	el.CreateAttr("ID", r.ID)

	if r.InResponseTo != "" {
		el.CreateAttr("InResponseTo", r.InResponseTo)
	}

	el.CreateAttr("Version", r.Version)
	el.CreateAttr("IssueInstant", RelaxedTime(r.IssueInstant).String())

	if r.Destination != "" {
		el.CreateAttr("Destination", r.Destination)
	}

	if r.Consent != "" {
		el.CreateAttr("Consent", r.Consent)
	}

	if r.Issuer != nil {
		el.AddChild(r.Issuer.Element())
	}

	if r.Signature != nil {
		el.AddChild(r.Signature)
	}

	if r.Extensions != nil {
		el.AddChild(r.Extensions.Element())
	}

	el.AddChild(r.Status.Element())

	return el
}

// MarshalXML implements [xml.Marshaler].
func (r LogoutResponse) MarshalXML(e *xml.Encoder, _ xml.StartElement) error {
	type Alias LogoutResponse

	aux := &struct {
		IssueInstant RelaxedTime `xml:",attr"`
		*Alias
	}{
		IssueInstant: RelaxedTime(r.IssueInstant),
		Alias:        (*Alias)(&r),
	}

	return e.Encode(aux)
}

// UnmarshalXML implements [xml.Unmarshaler].
func (r *LogoutResponse) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type Alias LogoutResponse

	aux := &struct {
		IssueInstant RelaxedTime `xml:",attr"`
		*Alias
	}{
		Alias: (*Alias)(r),
	}
	if err := d.DecodeElement(&aux, &start); err != nil {
		return err
	}

	r.IssueInstant = time.Time(aux.IssueInstant)

	return nil
}
