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
	{name: "now", offset: func(time.Duration) time.Duration { return 0 }, accepted: true},
	{name: "within the maximum age", offset: func(time.Duration) time.Duration { return -DefaultMaxIssueDelay + time.Second }, accepted: true},
	{name: "older, within the clock skew", offset: func(skew time.Duration) time.Duration { return -DefaultMaxIssueDelay - skew + time.Second }, accepted: true},
	{name: "older by the clock skew", offset: func(skew time.Duration) time.Duration { return -DefaultMaxIssueDelay - skew }, err: "expired at"},
	{name: "in the future, at the clock skew", offset: func(skew time.Duration) time.Duration { return skew }, accepted: true},
	{name: "in the future, beyond the clock skew", offset: func(skew time.Duration) time.Duration { return skew + time.Second }, err: "issued in the future at"},
}

var clockSkewSettings = map[string]struct{ setting, skew time.Duration }{
	"default":      {0, timeutil.DefaultMaxClockSkew},
	"none":         {-1, 0},
	"five minutes": {5 * time.Minute, 5 * time.Minute},
}

var durationMarshalTests = []struct {
	in       time.Duration
	expected []byte
}{
	{0, nil},
	{time.Nanosecond, []byte("PT0.000000001S")},
	{time.Millisecond, []byte("PT0.001S")},
	{time.Second, []byte("PT1S")},
	{time.Minute, []byte("PT1M")},
	{time.Hour, []byte("PT1H")},
	{-time.Hour, []byte("-PT1H")},
	{2*time.Hour + 3*time.Minute + 4*time.Second + 5*time.Nanosecond, []byte("PT2H3M4.000000005S")},
}

var durationUnmarshalTests = []struct {
	in       []byte
	expected time.Duration
	err      error
}{
	{nil, 0, nil},
	{[]byte("PT0.0000000001S"), 0, nil},
	{[]byte("PT0.000000001S"), time.Nanosecond, nil},
	{[]byte("PT0.001S"), time.Millisecond, nil},
	{[]byte("PT1S"), time.Second, nil},
	{[]byte("PT1M"), time.Minute, nil},
	{[]byte("PT1H"), time.Hour, nil},
	{[]byte("-PT1H"), -time.Hour, nil},
	{[]byte("P1D"), 24 * time.Hour, nil},
	{[]byte("P1M"), 720 * time.Hour, nil},
	{[]byte("P1Y"), 8760 * time.Hour, nil},
	{[]byte("P2Y3M4DT5H6M7.000000008S"), 19781*time.Hour + 6*time.Minute + 7*time.Second + 8*time.Nanosecond, nil},
	{[]byte("P0Y0M0DT0H0M0S"), 0, nil},
	{[]byte("PT0001.0000S"), time.Second, nil},
	{[]byte(""), 0, errors.New("invalid duration ()")},
	{[]byte("12345"), 0, errors.New("invalid duration (12345)")},
	{[]byte("P1D1M1Y"), 0, errors.New("invalid duration (P1D1M1Y)")},
	{[]byte("P1H1M1S"), 0, errors.New("invalid duration (P1H1M1S)")},
	{[]byte("PT1S1M1H"), 0, errors.New("invalid duration (PT1S1M1H)")},
	{[]byte(" P1Y "), 8760 * time.Hour, nil},
	{[]byte("\t\r\nP1D "), 24 * time.Hour, nil},
	{[]byte("P 1Y"), 0, errors.New("invalid duration (P 1Y)")},
	{[]byte("P"), 0, errors.New("invalid duration (P)")},
	{[]byte("-P"), 0, errors.New("invalid duration (-P)")},
	{[]byte("PT"), 0, errors.New("invalid duration (PT)")},
	{[]byte("P1YMD"), 0, errors.New("invalid duration (P1YMD)")},
	{[]byte("P1YT"), 0, errors.New("invalid duration (P1YT)")},
	{[]byte("P-1Y"), 0, errors.New("invalid duration (P-1Y)")},
	{[]byte("P1.5Y"), 0, errors.New("invalid duration (P1.5Y)")},
	{[]byte("PT1.S"), 0, errors.New("invalid duration (PT1.S)")},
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
