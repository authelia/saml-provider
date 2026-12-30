// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"errors"
	"time"

	"authelia.com/provider/saml/internal/timeutil"
)

const signedDescriptorsMetadata = `<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="group">
  <ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#group"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>
  <md:EntityDescriptor ID="entity" entityID="https://idp.example.org">
    <ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#entity"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>
    <md:IDPSSODescriptor ID="role" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
      <ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#role"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>
      <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/>
    </md:IDPSSODescriptor>
  </md:EntityDescriptor>
  <md:EntityDescriptor entityID="https://affiliation.example.org">
    <md:AffiliationDescriptor ID="affiliation" affiliationOwnerID="https://owner.example.org">
      <ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#affiliation"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>
      <md:AffiliateMember>https://member.example.org</md:AffiliateMember>
    </md:AffiliationDescriptor>
  </md:EntityDescriptor>
</md:EntitiesDescriptor>`

const attributesMetadata = `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" entityID="https://idp.example.org">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
      <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/>
      <saml:Attribute Name="eduPersonAffiliation" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
        <saml:AttributeValue>member</saml:AttributeValue>
        <saml:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">staff</saml:AttributeValue>
      </saml:Attribute>
  </md:IDPSSODescriptor>
  <md:AttributeAuthorityDescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
      <md:AttributeService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://idp.example.org/attributes"/>
      <saml:Attribute Name="eduPersonAffiliation" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
        <saml:AttributeValue>member</saml:AttributeValue>
        <saml:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">staff</saml:AttributeValue>
      </saml:Attribute>
  </md:AttributeAuthorityDescriptor>
</md:EntityDescriptor>`

const uriAttrNameFormat = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"

const weakClass = AuthnContextClassPassword

const transportClass = AuthnContextClassPasswordProtectedTransport

const strongClass = "https://refeds.org/profile/mfa"

const testDeclRef = "urn:example:declaration"

const otherDeclRef = "urn:example:declaration:other"

const testServiceProviderEntityID = "https://sp.example.com/saml2/metadata"

const persistentTestOther = "https://other-sp.example.com/saml2/metadata"

const testNSAlg = "urn:oasis:names:tc:SAML:metadata:algsupport"

const algorithmSupportExample = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"
    xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
    xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport"
    entityID="https://serviceprovider.example.com/SAML">
  <Extensions>
    <alg:DigestMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#sha384"/>
    <alg:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
    <alg:SigningMethod MinKeySize="256" MaxKeySize="511" Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/>
    <alg:SigningMethod MinKeySize="2048" MaxKeySize="4096" Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
    <other:Thing xmlns:other="https://example.com/other"/>
  </Extensions>
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <Extensions>
      <alg:SigningMethod Algorithm="http://www.w3.org/2007/05/xmldsig-more#rsa-pss">
        <pss:RSAPSSParams xmlns:pss="http://www.w3.org/2007/05/xmldsig-more#">
          <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
          <pss:SaltLength>32</pss:SaltLength>
        </pss:RSAPSSParams>
      </alg:SigningMethod>
    </Extensions>
  </SPSSODescriptor>
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>
</EntityDescriptor>`

const testNSMDUI = "urn:oasis:names:tc:SAML:metadata:ui"

const testNSMDAttr = "urn:oasis:names:tc:SAML:metadata:attribute"

const testNSMDRPI = "urn:oasis:names:tc:SAML:metadata:rpi"

const testNSShibMD = "urn:mace:shibboleth:metadata:1.0"

const testNSSAML = "urn:oasis:names:tc:SAML:2.0:assertion"

const (
	extensionsTestNamespace = "urn:example:extension"
	x500Namespace           = "urn:oasis:names:tc:SAML:2.0:profiles:attribute:X500"
)

const attributeExtRaw = `<saml:Attribute xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
	xmlns:ext="urn:oasis:names:tc:SAML:attribute:ext" xmlns:x500="urn:oasis:names:tc:SAML:2.0:profiles:attribute:X500"
	NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri" Name="urn:oid:2.5.4.42" FriendlyName="givenName"
	ext:OriginalIssuer="https://idp.example.com/saml" ext:LastModified="2008-10-31T12:46:02Z" x500:Encoding="LDAP">
	<saml:AttributeValue>Scott</saml:AttributeValue>
</saml:Attribute>`

const namespaceTestDeclarations = `xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ` +
	`xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:x="urn:evil"`

const scopingProtocolNS = ` xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"`

var issueInstantBounds = []struct {
	name     string
	offset   func(skew time.Duration) time.Duration
	accepted bool
	err      string
}{
	{name: "Now", offset: func(time.Duration) time.Duration { return 0 }, accepted: true},
	{name: "WithinTheMaximumAge", offset: func(time.Duration) time.Duration { return -DefaultMaxIssueDelay + time.Second }, accepted: true},
	{name: "OlderWithinTheClockSkew", offset: func(skew time.Duration) time.Duration { return -DefaultMaxIssueDelay - skew + time.Second }, accepted: true},
	{name: "OlderByTheClockSkew", offset: func(skew time.Duration) time.Duration { return -DefaultMaxIssueDelay - skew }, err: "expired at"},
	{name: "InTheFutureAtTheClockSkew", offset: func(skew time.Duration) time.Duration { return skew }, accepted: true},
	{name: "InTheFutureBeyondTheClockSkew", offset: func(skew time.Duration) time.Duration { return skew + time.Second }, err: "issued in the future at"},
}

var clockSkewSettings = map[string]struct{ setting, skew time.Duration }{
	"Default":     {0, timeutil.DefaultMaxClockSkew},
	"None":        {-1, 0},
	"FiveMinutes": {5 * time.Minute, 5 * time.Minute},
}

var durationMarshalTestCases = []struct {
	name     string
	have     time.Duration
	expected []byte
}{
	{"Zero", 0, nil},
	{"Nanosecond", time.Nanosecond, []byte("PT0.000000001S")},
	{"Millisecond", time.Millisecond, []byte("PT0.001S")},
	{"Second", time.Second, []byte("PT1S")},
	{"Minute", time.Minute, []byte("PT1M")},
	{"Hour", time.Hour, []byte("PT1H")},
	{"Negative", -time.Hour, []byte("-PT1H")},
	{"EveryUnit", 2*time.Hour + 3*time.Minute + 4*time.Second + 5*time.Nanosecond, []byte("PT2H3M4.000000005S")},
}

var durationUnmarshalTestCases = []struct {
	name     string
	have     []byte
	expected time.Duration
	err      error
}{
	{"NoText", nil, 0, nil},
	{"BelowANanosecond", []byte("PT0.0000000001S"), 0, nil},
	{"Nanosecond", []byte("PT0.000000001S"), time.Nanosecond, nil},
	{"Millisecond", []byte("PT0.001S"), time.Millisecond, nil},
	{"Second", []byte("PT1S"), time.Second, nil},
	{"Minute", []byte("PT1M"), time.Minute, nil},
	{"Hour", []byte("PT1H"), time.Hour, nil},
	{"Negative", []byte("-PT1H"), -time.Hour, nil},
	{"Day", []byte("P1D"), 24 * time.Hour, nil},
	{"Month", []byte("P1M"), 720 * time.Hour, nil},
	{"Year", []byte("P1Y"), 8760 * time.Hour, nil},
	{"EveryUnit", []byte("P2Y3M4DT5H6M7.000000008S"), 19781*time.Hour + 6*time.Minute + 7*time.Second + 8*time.Nanosecond, nil},
	{"EveryUnitIsZero", []byte("P0Y0M0DT0H0M0S"), 0, nil},
	{"LeadingAndTrailingZeros", []byte("PT0001.0000S"), time.Second, nil},
	{"Empty", []byte(""), 0, errors.New("invalid duration ()")},
	{"NotADuration", []byte("12345"), 0, errors.New("invalid duration (12345)")},
	{"DateUnitsInTheWrongOrder", []byte("P1D1M1Y"), 0, errors.New("invalid duration (P1D1M1Y)")},
	{"TimeUnitsWithoutT", []byte("P1H1M1S"), 0, errors.New("invalid duration (P1H1M1S)")},
	{"TimeUnitsInTheWrongOrder", []byte("PT1S1M1H"), 0, errors.New("invalid duration (PT1S1M1H)")},
	{"SurroundingSpaces", []byte(" P1Y "), 8760 * time.Hour, nil},
	{"SurroundingWhitespace", []byte("\t\r\nP1D "), 24 * time.Hour, nil},
	{"SpaceWithin", []byte("P 1Y"), 0, errors.New("invalid duration (P 1Y)")},
	{"NoUnits", []byte("P"), 0, errors.New("invalid duration (P)")},
	{"NegativeWithoutUnits", []byte("-P"), 0, errors.New("invalid duration (-P)")},
	{"OnlyT", []byte("PT"), 0, errors.New("invalid duration (PT)")},
	{"UnitsWithoutNumbers", []byte("P1YMD"), 0, errors.New("invalid duration (P1YMD)")},
	{"TWithoutTimeUnits", []byte("P1YT"), 0, errors.New("invalid duration (P1YT)")},
	{"NegativeUnit", []byte("P-1Y"), 0, errors.New("invalid duration (P-1Y)")},
	{"FractionOfAYear", []byte("P1.5Y"), 0, errors.New("invalid duration (P1.5Y)")},
	{"NoFractionAfterThePoint", []byte("PT1.S"), 0, errors.New("invalid duration (PT1.S)")},
}

var packageStatusErrors = map[string]*StatusError{
	"ErrServerError":                  ErrServerError,
	"ErrNotImplemented":               ErrNotImplemented,
	"ErrMalformedRequest":             ErrMalformedRequest,
	"ErrInvalidRequest":               ErrInvalidRequest,
	"ErrUnknownServiceProvider":       ErrUnknownServiceProvider,
	"ErrInvalidSignature":             ErrInvalidSignature,
	"ErrSignatureRequired":            ErrSignatureRequired,
	"ErrNoResponseEndpoint":           ErrNoResponseEndpoint,
	"ErrRequestDenied":                ErrRequestDenied,
	"ErrRequestNotCurrent":            ErrRequestNotCurrent,
	"ErrDestinationMismatch":          ErrDestinationMismatch,
	"ErrReplayed":                     ErrReplayed,
	"ErrRequestUnsupported":           ErrRequestUnsupported,
	"ErrVersionMismatch":              ErrVersionMismatch,
	"ErrRequestVersionTooHigh":        ErrRequestVersionTooHigh,
	"ErrRequestVersionTooLow":         ErrRequestVersionTooLow,
	"ErrUnsupportedBinding":           ErrUnsupportedBinding,
	"ErrInvalidNameIDPolicy":          ErrInvalidNameIDPolicy,
	"ErrUnknownPrincipal":             ErrUnknownPrincipal,
	"ErrInvalidAttribute":             ErrInvalidAttribute,
	"ErrTooManyResponses":             ErrTooManyResponses,
	"ErrAuthnFailed":                  ErrAuthnFailed,
	"ErrNoPassive":                    ErrNoPassive,
	"ErrNoAuthnContext":               ErrNoAuthnContext,
	"ErrNoAvailableIDP":               ErrNoAvailableIDP,
	"ErrNoSupportedIDP":               ErrNoSupportedIDP,
	"ErrProxyCountExceeded":           ErrProxyCountExceeded,
	"ErrRequiredAttributeUnavailable": ErrRequiredAttributeUnavailable,
	"ErrLogoutNotFound":               ErrLogoutNotFound,
	"ErrLogoutResponseUncorrelated":   ErrLogoutResponseUncorrelated,
	"ErrInvalidResponse":              ErrInvalidResponse,
	"ErrResponseExpired":              ErrResponseExpired,
	"ErrResponseNotYetValid":          ErrResponseNotYetValid,
	"ErrIssuerMismatch":               ErrIssuerMismatch,
	"ErrInResponseToMismatch":         ErrInResponseToMismatch,
	"ErrAudienceMismatch":             ErrAudienceMismatch,
	"ErrAuthnContextMismatch":         ErrAuthnContextMismatch,
	"ErrNameIDPolicyNotMet":           ErrNameIDPolicyNotMet,
	"ErrAuthnTooOld":                  ErrAuthnTooOld,
	"ErrAssertedSessionExpired":       ErrAssertedSessionExpired,
	"ErrDecryptionFailed":             ErrDecryptionFailed,
	"ErrArtifactResolution":           ErrArtifactResolution,
	"ErrAttributeQuery":               ErrAttributeQuery,
	"ErrAuthnQuery":                   ErrAuthnQuery,
	"ErrAssertionIDRequest":           ErrAssertionIDRequest,
	"ErrUntrustedCertificate":         ErrUntrustedCertificate,
	"ErrCertificateNotCurrent":        ErrCertificateNotCurrent,
	"ErrReceivedStatus":               ErrReceivedStatus,
}

var testNow = func() time.Time { return time.Now().UTC() }

var fixtureNow = time.Date(2015, time.December, 1, 1, 57, 9, 0, time.UTC)

const (
	settingsEntityID = "https://sp.example.com/saml"
	settingsACS      = "https://sp.example.com/saml/acs"
	settingsSLO      = "https://sp.example.com/saml/slo"
)

const auditTestSessionIndex = "index-audit"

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
