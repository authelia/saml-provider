// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/testcert"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/samlsp"
)

const encryptedElementRecipient = "https://sp.example.com/saml2/metadata"

const artifactTestURL = "https://idp.example.com/saml/artifact"

const inheritedEntityAttributesMetadata = `<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:mdattr="urn:oasis:names:tc:SAML:metadata:attribute" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
  <md:Extensions>
    <mdattr:EntityAttributes>
      <saml:Attribute Name="http://macedir.org/entity-category" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
        <saml:AttributeValue>https://refeds.org/category/anonymous</saml:AttributeValue>
      </saml:Attribute>
    </mdattr:EntityAttributes>
  </md:Extensions>
  <md:EntitiesDescriptor>
    <md:Extensions>
      <mdattr:EntityAttributes>
        <saml:Attribute Name="urn:oasis:names:tc:SAML:profiles:subject-id:req" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
          <saml:AttributeValue>pairwise-id</saml:AttributeValue>
        </saml:Attribute>
      </mdattr:EntityAttributes>
    </md:Extensions>
    <md:EntityDescriptor entityID="https://nested.example.org/sp">
      <md:Extensions>
        <mdattr:EntityAttributes>
          <saml:Attribute Name="http://macedir.org/entity-category" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
            <saml:AttributeValue>http://refeds.org/category/research-and-scholarship</saml:AttributeValue>
          </saml:Attribute>
        </mdattr:EntityAttributes>
      </md:Extensions>
      <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://nested.example.org/acs" index="1"/>
      </md:SPSSODescriptor>
    </md:EntityDescriptor>
  </md:EntitiesDescriptor>
  <md:EntityDescriptor entityID="https://plain.example.org/sp">
    <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
      <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://plain.example.org/acs" index="1"/>
    </md:SPSSODescriptor>
  </md:EntityDescriptor>
  <md:EntityDescriptor entityID="https://conflict.example.org/sp">
    <md:Extensions>
      <mdattr:EntityAttributes>
        <saml:Attribute Name="urn:oasis:names:tc:SAML:profiles:subject-id:req" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
          <saml:AttributeValue>subject-id</saml:AttributeValue>
        </saml:Attribute>
      </mdattr:EntityAttributes>
    </md:Extensions>
    <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
      <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://conflict.example.org/acs" index="1"/>
    </md:SPSSODescriptor>
  </md:EntityDescriptor>
</md:EntitiesDescriptor>`

const uriAttrNameFormat = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"

const basicAttrNameFormat = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"

const unspecifiedAttrNameFormat = "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified"

const mailAttributeName = "urn:oid:0.9.2342.19200300.100.1.3"

const uidAttributeName = "urn:oid:0.9.2342.19200300.100.1.1"

const affiliationAttributeName = "urn:oid:1.3.6.1.4.1.5923.1.1.1.1"

const weakClass = saml.AuthnContextClassPassword

const transportClass = saml.AuthnContextClassPasswordProtectedTransport

const strongClass = "https://refeds.org/profile/mfa"

const unrankedClass = "urn:example:unranked"

const testDeclRef = "urn:example:declaration"

const otherDeclRef = "urn:example:declaration:other"

const upstreamAuthority = "https://upstream.example.com/idp"

const signatureTestSSOURL = "https://idp.example.com/saml/sso"

const (
	benchmarkRefusalUnsigned  = "request is not signed"
	benchmarkRefusalSignature = "crypto/rsa: verification error"
	benchmarkRefusalDigest    = "Signature could not be verified"
	benchmarkRefusalPrefix    = "undeclared namespace prefix"
)

const benchmarkElements = 975

const benchmarkDeclarations = etreeutils.MaxPrefixes - 8

const aes128CBC = "http://www.w3.org/2001/04/xmlenc#aes128-cbc"

const aes192CBC = "http://www.w3.org/2001/04/xmlenc#aes192-cbc"

const aes256CBC = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"

const aes128GCM = "http://www.w3.org/2009/xmlenc11#aes128-gcm"

const aes256GCM = "http://www.w3.org/2009/xmlenc11#aes256-gcm"

const tripleDES = "http://www.w3.org/2001/04/xmlenc#tripledes-cbc"

const rsaOAEP = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"

const sessionFor = "alice"

const xmlsec1ECDHEncryptedIDTemplate = `<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
	xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" Type="http://www.w3.org/2001/04/xmlenc#Element">
<xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/>
<ds:KeyInfo><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#kw-aes256"/>
<ds:KeyInfo><xenc:AgreementMethod Algorithm="http://www.w3.org/2009/xmlenc11#ECDH-ES">
<xenc11:KeyDerivationMethod Algorithm="http://www.w3.org/2009/xmlenc11#ConcatKDF">
<xenc11:ConcatKDFParams AlgorithmID="00" PartyUInfo="00" PartyVInfo="00">
<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/></xenc11:ConcatKDFParams></xenc11:KeyDerivationMethod>
<xenc:OriginatorKeyInfo><ds:KeyName>originator</ds:KeyName><ds:KeyValue/></xenc:OriginatorKeyInfo>
<xenc:RecipientKeyInfo><ds:KeyName>recipient</ds:KeyName></xenc:RecipientKeyInfo>
</xenc:AgreementMethod></ds:KeyInfo><xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>
<xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedData>`

const (
	ecpTestURL     = "https://idp.example.com/saml/ecp"
	ecpTestPAOSURL = "https://sp.example.com/saml2/paos"
)

const (
	kwAES128    = "http://www.w3.org/2001/04/xmlenc#kw-aes128"
	kwAES192    = "http://www.w3.org/2001/04/xmlenc#kw-aes192"
	kwAES256    = "http://www.w3.org/2001/04/xmlenc#kw-aes256"
	kwTripleDES = "http://www.w3.org/2001/04/xmlenc#kw-tripledes"
)

const (
	keyValueTestECKeyDescriptor = `<KeyDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" use="%USE%">` +
		`<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:KeyValue>` +
		`<dsig11:ECKeyValue xmlns:dsig11="http://www.w3.org/2009/xmldsig11#">` +
		`<dsig11:NamedCurve URI="urn:oid:1.2.840.10045.3.1.7"/>` +
		`<dsig11:PublicKey>BOVKaiLPKEDChhkA64UEBOXTv/VFHnhrUPN+bXqCvEl7rroAYpH5tKzbiGTtMSlp4JO9Pxg44zeX7EoWDvOrpD0=</dsig11:PublicKey>` +
		`</dsig11:ECKeyValue></ds:KeyValue></ds:KeyInfo></KeyDescriptor>`

	keyValueTestDSAKeyDescriptor = `<KeyDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" use="%USE%">` +
		`<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:KeyValue>` +
		`<ds:DSAKeyValue><ds:P>AQAB</ds:P><ds:Q>AQAB</ds:Q><ds:G>AQAB</ds:G><ds:Y>AQAB</ds:Y></ds:DSAKeyValue>` +
		`</ds:KeyValue></ds:KeyInfo></KeyDescriptor>`

	keyValueTestKeyNameDescriptor = `<KeyDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" use="%USE%">` +
		`<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:KeyName>ServiceProvider.com Encrypt Key</ds:KeyName></ds:KeyInfo>` +
		`</KeyDescriptor>`
)

const aes192GCM = "http://www.w3.org/2009/xmlenc11#aes192-gcm"

const camellia128CBC = "http://www.w3.org/2001/04/xmldsig-more#camellia128-cbc"

const rsaOAEP11 = "http://www.w3.org/2009/xmlenc11#rsa-oaep"

const rsaPKCS1v15 = "http://www.w3.org/2001/04/xmlenc#rsa-1_5"

const ecdhES = "http://www.w3.org/2009/xmlenc11#ECDH-ES"

const digestSHA1 = "http://www.w3.org/2000/09/xmldsig#sha1"

const digestSHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"

const digestSHA384 = "http://www.w3.org/2001/04/xmldsig-more#sha384"

const digestXMLEnc384 = "http://www.w3.org/2001/04/xmlenc#sha384"

const digestSHA512 = "http://www.w3.org/2001/04/xmlenc#sha512"

const digestLegacy256 = "http://www.w3.org/2000/09/xmldsig#sha256"

const digestRIPEMD160 = "http://www.w3.org/2001/04/xmlenc#ripemd160"

const mgf1SHA1 = "http://www.w3.org/2009/xmlenc11#mgf1sha1"

const mgf1SHA224 = "http://www.w3.org/2009/xmlenc11#mgf1sha224"

const mgf1SHA256 = "http://www.w3.org/2009/xmlenc11#mgf1sha256"

const mgf1SHA384 = "http://www.w3.org/2009/xmlenc11#mgf1sha384"

const mgf1SHA512 = "http://www.w3.org/2009/xmlenc11#mgf1sha512"

const entityIDTestValue = "urn:example:idp"

const handlerTestSharedURL = "https://idp.example.com/saml/sso"

const hardeningIssuer = `<Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">https://sp.example.com/saml2/metadata</Issuer>`

const interopEntityID = "https://sp.example.com/saml2/metadata"

const testServiceProviderEntityID = "https://sp.example.com/saml2/metadata"

const issuanceEncryptionSP = "https://sp.example.com/saml2/metadata"

const issuanceSHA1Digest = "http://www.w3.org/2000/09/xmldsig#sha1"

const issuanceKeyID = "idp-signing-2026"

const issuanceSHA256Digest = "http://www.w3.org/2001/04/xmlenc#sha256"

const propagationReturnURL = "https://idp.example.com/logged-out"

const parallelLogoutTestLifetime = 5 * time.Minute

const logoutResponseTestRequestID = "id-pending"

const (
	logoutIdentityA = "urn:example:idp:a"
	logoutIdentityB = "urn:example:idp:b"

	logoutIdentityLogoutURLB = "https://idp-b.example.com/saml/slo"
)

var logoutIdentities = map[string]string{
	testServiceProviderEntityID:               logoutIdentityA,
	"https://sp-b.example.com/saml2/metadata": logoutIdentityB,
}

const logoutTestSLOURL = "https://idp.example.com/saml/slo"

const (
	manageNameIDTestURL     = "https://idp.example.com/saml/mni"
	soapManageNameIDTestURL = "https://idp.example.com/saml/mni/soap"
	manageNameIDTestSPURL   = "https://sp.example.com/saml2/mni"
)

const nameIDMappingTestURL = "https://idp.example.com/saml/nim"

const persistentTestIDP = "https://idp.example.com/saml/metadata"

const persistentTestSP = "https://sp.example.com/saml2/metadata"

const persistentTestOther = "https://other-sp.example.com/saml2/metadata"

const persistentTestAffiliation = "https://affiliation.example.com/saml2/metadata"

const unspecifiedNameIDFormat20 = "urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified"

const testAffiliationID = "https://affiliation.example.com"

const (
	attributeServiceTestURL    = "https://idp.example.com/saml/attributes"
	authnQueryServiceTestURL   = "https://idp.example.com/saml/authn-query"
	assertionIDRequestTestURL  = "https://idp.example.com/saml/assertion-id"
	queryTestAffiliationID     = "https://affiliation.example.com"
	queryTestOtherProviderID   = "https://sp-other.example.com/saml2/metadata"
	queryTestPersistentNameID  = "0f1e2d3c4b5a"
	attributeQueryTestID       = "id-attribute-query-of-sp"
	queryTestSurnameAttribute  = "urn:oid:2.5.4.4"
	queryTestUnknownIssuerID   = "https://unknown.example.com/saml2/metadata"
	queryTestStoredAssertionID = "id-stored"
)

const assertionURITestURL = "https://idp.example.com/saml/assertion"

const (
	scopingOtherIDP = "https://other-idp.example.com/metadata"
	scopingBehindSP = "https://behind-the-proxy.example.com/metadata"
)

const (
	dsaKeyValueXML = `<KeyValue><DSAKeyValue><P>/w==</P><Q>/w==</Q><G>Ag==</G><Y>Aw==</Y></DSAKeyValue></KeyValue>`
	ecKeyValueXML  = `<KeyValue><ECKeyValue xmlns="http://www.w3.org/2009/xmldsig11#">` +
		`<NamedCurve URI="urn:oid:1.2.840.10045.3.1.7"/><PublicKey>BA==</PublicKey></ECKeyValue></KeyValue>`
)

const simpleSignTestBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST-SimpleSign"

const soapLogoutTestURL = "https://idp.example.com/saml/slo/soap"

const soapTestProtocolNS = "urn:oasis:names:tc:SAML:2.0:protocol"

const soapTestOtherNS = "https://other.example.com/"

const hostileMarker = "HOSTILE-MARKER"

const holderOfKeyMethod = "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"

const testTransientNameID = "KCosLjAyNDY4Ojw-QEJERkhKTE4"

const interopRequesterHeader = "X-Interop-Requester"

const interopNodeSAMLLogoutBinding = "logout-redirect-signed"

const interopMessageRequestID = "id-request"

const testNSAlg = "urn:oasis:names:tc:SAML:metadata:algsupport"

const testNSMD = "urn:oasis:names:tc:SAML:2.0:metadata"

const testNSMDUI = "urn:oasis:names:tc:SAML:metadata:ui"

const testNSMDAttr = "urn:oasis:names:tc:SAML:metadata:attribute"

const testNSMDRPI = "urn:oasis:names:tc:SAML:metadata:rpi"

const testNSShibMD = "urn:mace:shibboleth:metadata:1.0"

const testAggregate = `<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" ID="agg" validUntil="2015-12-10T00:00:00Z">` +
	`<md:EntityDescriptor entityID="https://idp.example.org/"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
	`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>` +
	`<md:EntityDescriptor entityID="https://sp1.example.org/" validUntil="2016-01-01T00:00:00Z"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
	`<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp1.example.org/acs" index="0"/></md:SPSSODescriptor></md:EntityDescriptor>` +
	`<md:EntitiesDescriptor validUntil="2015-12-05T00:00:00Z">` +
	`<md:EntityDescriptor entityID="https://sp2.example.org/" validUntil="2015-12-04T00:00:00Z"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
	`<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp2.example.org/acs" index="0"/></md:SPSSODescriptor></md:EntityDescriptor>` +
	`<md:EntityDescriptor entityID="https://sp3.example.org/"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
	`<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp3.example.org/acs" index="0"/></md:SPSSODescriptor></md:EntityDescriptor>` +
	`</md:EntitiesDescriptor></md:EntitiesDescriptor>`

const (
	extensionsTestNamespace = "urn:example:extension"
	x500Namespace           = "urn:oasis:names:tc:SAML:2.0:profiles:attribute:X500"
)

const unsignedResponseAssertionsError = "an unsigned Response must contain exactly one Assertion or EncryptedAssertion, not "

const rsaOAEP2009 = "http://www.w3.org/2009/xmlenc11#rsa-oaep"

const sp1Path = "/mdq/entities/https:%2F%2Fsp1.example.org"

const sp2Path = "/mdq/entities/https:%2F%2Fsp2.example.org"

const resolverTestNamespace = ` xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"`

const sp1 = "https://sp1.example.org"

const sp2 = "https://sp2.example.org"

const signatureDeclaration = `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">`

var issueInstantBounds = []struct {
	name     string
	offset   func(skew time.Duration) time.Duration
	accepted bool
	err      string
}{
	{name: "Now", offset: func(time.Duration) time.Duration { return 0 }, accepted: true},
	{name: "WithinTheMaximumAge", offset: func(time.Duration) time.Duration { return -saml.DefaultMaxIssueDelay + time.Second }, accepted: true},
	{name: "OlderWithinTheClockSkew", offset: func(skew time.Duration) time.Duration { return -saml.DefaultMaxIssueDelay - skew + time.Second }, accepted: true},
	{name: "OlderByTheClockSkew", offset: func(skew time.Duration) time.Duration { return -saml.DefaultMaxIssueDelay - skew }, err: "expired at"},
	{name: "InTheFutureAtTheClockSkew", offset: func(skew time.Duration) time.Duration { return skew }, accepted: true},
	{name: "InTheFutureBeyondTheClockSkew", offset: func(skew time.Duration) time.Duration { return skew + time.Second }, err: "issued in the future at"},
}

var clockSkewSettings = map[string]struct{ setting, skew time.Duration }{
	"Default":     {0, timeutil.DefaultMaxClockSkew},
	"None":        {-1, 0},
	"FiveMinutes": {5 * time.Minute, 5 * time.Minute},
}

var ecdsaTestCurves = []struct {
	name    string
	curve   elliptic.Curve
	method  string
	newHash crypto.Hash
}{
	{"P-256", elliptic.P256(), dsig.ECDSASHA256SignatureMethod, crypto.SHA256},
	{"P-384", elliptic.P384(), dsig.ECDSASHA384SignatureMethod, crypto.SHA384},
	{"P-521", elliptic.P521(), dsig.ECDSASHA512SignatureMethod, crypto.SHA512},
}

var interopEncryptionMethods = map[string][]saml.EncryptionMethod{
	"AES128GCMWithOAEPMgf1p":       {method(aes128GCM), method(rsaOAEP)},
	"AES256GCMWithOAEPMgf1pSHA256": {method(aes256GCM), oaepMethod(rsaOAEP, digestSHA256, "")},
	"AES128CBCWithOAEPMgf1p":       {method(aes128CBC), method(rsaOAEP)},
	"AES256CBCWithOAEP11SHA256":    {method(aes256CBC), oaepMethod(rsaOAEP11, digestSHA256, mgf1SHA256)},
	"AES256GCMWithOAEP11SHA384":    {method(aes256GCM), oaepMethod(rsaOAEP11, digestSHA384, mgf1SHA384)},
	"AES192GCMWithOAEP11SHA512":    {method(aes192GCM), oaepMethod(rsaOAEP11, digestSHA512, mgf1SHA512)},
}

var testEncryptedNameID = saml.NameID{
	Format:          string(saml.PersistentNameIDFormat),
	NameQualifier:   "https://idp.example.com/saml/metadata",
	SPNameQualifier: encryptedElementRecipient,
	Value:           "p-1234",
}

var releaseEveryAttribute = attributeReleasePolicyFunc(func(_ AttributeReleaseRequest, _ *saml.Session, candidates []saml.Attribute) ([]saml.Attribute, error) {
	return candidates, nil
})

var encryptedSubjectBindings = []struct {
	name  string
	serve func(*encryptedSubjectFixture, *testing.T, *etree.Element, bool) *httptest.ResponseRecorder
}{
	{saml.HTTPPostBinding, (*encryptedSubjectFixture).post},
	{saml.HTTPRedirectBinding, (*encryptedSubjectFixture).redirect},
}

var benchmarkRequestSizes = []int{2 << 10, 4 << 10, 8 << 10, samlcore.MaxAuthnRequestSize}

var benchmarkShapes = []benchmarkShape{
	{
		name:      "Text",
		signature: benchmarkSignatureReplayed,
		refusal:   benchmarkRefusalDigest,
		fill: func(budget int) (attrs, before, after string) {
			return "", strings.Repeat("x", budget), ""
		},
	},
	{
		name:      "Elements",
		signature: benchmarkSignatureReplayed,
		refusal:   benchmarkRefusalDigest,
		fill: func(budget int) (attrs, before, after string) {
			before = strings.Repeat("<a/>", min(benchmarkElements, budget/len("<a/>")))

			return "", before + strings.Repeat("x", budget-len(before)), ""
		},
	},
	{
		name:      "NestedElements",
		signature: benchmarkSignatureReplayed,
		refusal:   benchmarkRefusalDigest,
		fill: func(budget int) (attrs, before, after string) {
			const depth = xmlrv.MaxDepth - 1

			nested := strings.Repeat("<a>", depth) + strings.Repeat("</a>", depth)
			before = strings.Repeat(nested, min(benchmarkElements/depth, budget/len(nested)))

			return "", before + strings.Repeat("x", budget-len(before)), ""
		},
	},
	{
		name:      "Attributes",
		signature: benchmarkSignatureReplayed,
		refusal:   benchmarkRefusalDigest,
		fill: func(budget int) (attrs, before, after string) {
			return benchmarkRepeat(budget, func(i int) string { return " " + benchmarkName(i) + `=""` }), "", ""
		},
	},
	{
		name:      "PrefixedAttributes",
		signature: benchmarkSignatureReplayed,
		refusal:   benchmarkRefusalPrefix,
		fill: func(budget int) (attrs, before, after string) {
			return benchmarkRepeat(budget, func(i int) string { return " " + benchmarkName(i) + `:a=""` }), "", ""
		},
	},
	{
		name:      "NamespacesAndSignatureNamedElementsUnsigned",
		signature: benchmarkSignatureNone,
		refusal:   benchmarkRefusalUnsigned,
		fill: func(budget int) (attrs, before, after string) {
			return benchmarkFillNamespaces(budget, `<Signature xmlns:x="u"/>`)
		},
	},
	{
		name:      "NamespacesAndElementsForged",
		signature: benchmarkSignatureForged,
		refusal:   benchmarkRefusalSignature,
		fill:      benchmarkFillNamespacesAndElements,
	},
	{
		name:      "NamespacesAndElementsReplayed",
		signature: benchmarkSignatureReplayed,
		refusal:   benchmarkRefusalDigest,
		fill:      benchmarkFillNamespacesAndElements,
	},
}

var benchmarkOverLimitShapes = []benchmarkShape{
	{
		name:      "TooDeep",
		signature: benchmarkSignatureReplayed,
		refusal:   xmlrv.ErrTooDeep.Error(),
		fill: func(budget int) (attrs, before, after string) {
			depth := budget / len("<a></a>")

			return "", strings.Repeat("<a>", depth) + strings.Repeat("</a>", depth), ""
		},
	},
	{
		name:      "TooManyNamespaces",
		signature: benchmarkSignatureReplayed,
		refusal:   xmlrv.ErrTooManyNamespaces.Error(),
		fill: func(budget int) (attrs, before, after string) {
			return benchmarkRepeat(budget, benchmarkDeclaration), "", ""
		},
	},
}

var encryptedPartsSession = &saml.Session{
	ID:           "session",
	Index:        "index-one",
	NameID:       "alice@example.com",
	NameIDFormat: string(saml.EmailAddressNameIDFormat),
	UserName:     "alice",
	UserEmail:    "alice@example.com",
	Groups:       []string{"admins", "users"},
}

var ecdhKey = sync.OnceValues(func() (*ecdsa.PrivateKey, *x509.Certificate) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}

	cert, err := testcert.Create(key, testcert.CommonName("sp.example.com"), testcert.Validity(time.Unix(0, 0), time.Now().Add(100*365*24*time.Hour)))
	if err != nil {
		panic(err)
	}

	return key, cert
})

var encryptionTestKeys = sync.OnceValue(func() []*rsa.PrivateKey {
	keys := make([]*rsa.PrivateKey, 4)

	for i := range keys {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}

		keys[i] = key
	}

	return keys
})

var encryptionKeyConfigurations = map[string]func(t *testing.T, test *IdentityProviderTest) *x509.Certificate{
	"CurrentKey": func(t *testing.T, test *IdentityProviderTest) *x509.Certificate {
		current, previous := encryptionTestPair(t, 0, "idp"), encryptionTestPair(t, 1, "idp")
		test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, current.Key
		test.Config().DecryptionKeys = []saml.DecryptionKey{previous}

		return current.Certificate
	},
	"DecryptionKey": func(t *testing.T, test *IdentityProviderTest) *x509.Certificate {
		current, previous := encryptionTestPair(t, 0, "idp"), encryptionTestPair(t, 1, "idp")
		test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, current.Key
		test.Config().DecryptionKeys = []saml.DecryptionKey{encryptionTestPair(t, 2, "idp"), previous}

		return previous.Certificate
	},
	"DecryptionKeyWithoutACurrentKey": func(t *testing.T, test *IdentityProviderTest) *x509.Certificate {
		previous := encryptionTestPair(t, 1, "idp")
		test.Config().EncryptionCertificate, test.Config().EncryptionKey = nil, nil
		test.Config().DecryptionKeys = []saml.DecryptionKey{previous}

		return previous.Certificate
	},
	"RetiredSigningKey": func(t *testing.T, test *IdentityProviderTest) *x509.Certificate {
		current := encryptionTestPair(t, 0, "idp")
		key := encryptionTestKeys()[2]
		retired := encryptionTestCertificate(t, key, "idp signing", nil)

		test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, current.Key
		test.Config().DecryptionKeys = []saml.DecryptionKey{{Certificate: retired, Key: key}}

		return retired
	},
	"OpaqueDecryptionKey": func(t *testing.T, test *IdentityProviderTest) *x509.Certificate {
		current, previous := encryptionTestPair(t, 0, "idp"), encryptionTestPair(t, 1, "idp")
		test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, &countingDecrypter{key: encryptionTestKeys()[0]}
		test.Config().DecryptionKeys = []saml.DecryptionKey{{Certificate: previous.Certificate, Key: &countingDecrypter{key: encryptionTestKeys()[1]}}}

		return previous.Certificate
	},
}

var negotiationKey = sync.OnceValues(func() (*rsa.PrivateKey, *x509.Certificate) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	cert, err := testcert.Create(key, testcert.CommonName("sp.example.com"), testcert.Validity(time.Unix(0, 0), time.Now().Add(100*365*24*time.Hour)))
	if err != nil {
		panic(err)
	}

	return key, cert
})

var (
	insecureACS = saml.IndexedEndpoint{Binding: saml.HTTPPostBinding, Location: "http://sp.example.com/saml2/acs", Index: 1}
	secureACS   = saml.IndexedEndpoint{Binding: saml.HTTPPostBinding, Location: "https://sp.example.com/saml2/acs", Index: 2}
)

const (
	tenantACSA        = "https://sp.example.com/saml2/acs/a"
	tenantACSB        = "https://sp.example.com/saml2/acs/b"
	tenantACSC        = "https://sp.example.com/saml2/acs/c"
	tenantACSD        = "https://sp.example.com/saml2/acs/d"
	tenantACSInsecure = "http://sp.example.com/saml2/acs/e"
)

var tenantACS = []saml.IndexedEndpoint{
	{Binding: saml.HTTPPostBinding, Location: tenantACSB, Index: 2},
	{Binding: saml.HTTPPostBinding, Location: tenantACSA, Index: 1, IsDefault: new(true)},
	{Binding: saml.HTTPPostSimpleSignBinding, Location: tenantACSC, Index: 3},
	{Binding: saml.HTTPRedirectBinding, Location: tenantACSD, Index: 4},
	{Binding: saml.HTTPPostBinding, Location: tenantACSInsecure, Index: 5},
	{Binding: saml.HTTPPostSimpleSignBinding, Location: tenantACSB, Index: 6},
}

var (
	issuanceLegacyEncryption = ServiceProviderIssuance{
		ContentEncryptionMethod:  aes256CBC,
		KeyTransportMethod:       rsaOAEP11,
		KeyTransportDigestMethod: digestSHA256,
	}

	issuanceLegacyEncrypted = negotiated{content: aes256CBC, keyTransport: rsaOAEP11, digest: digestSHA256, mgf: mgf1SHA1}
)

var encryptedLogoutBindings = map[string]func(t *testing.T, test *IdentityProviderTest, mutate func(*saml.LogoutRequest)) saml.Status{
	"Redirect": func(t *testing.T, test *IdentityProviderTest, mutate func(*saml.LogoutRequest)) saml.Status {
		r, _ := redirectLogoutRequest(t, &test.SP, mutate)
		_, response := redirectedLogoutResponse(t, serveSLO(test, r))

		return response.Status
	},
	"Post": func(t *testing.T, test *IdentityProviderTest, mutate func(*saml.LogoutRequest)) saml.Status {
		r, _ := postLogoutRequest(t, &test.SP, mutate)
		_, _, response := postedLogoutResponse(t, serveSLO(test, r))

		return response.Status
	},
	"SOAP": func(t *testing.T, test *IdentityProviderTest, mutate func(*saml.LogoutRequest)) saml.Status {
		r, _ := soapLogoutRequest(t, &test.SP, mutate)

		return soapLogoutResponse(t, serveSOAPLogout(test, r)).Status
	},
}

var manageNameIDBindings = map[string]func(t *testing.T, test *IdentityProviderTest, opts manageNameIDOptions) manageNameIDResult{
	"Redirect": func(t *testing.T, test *IdentityProviderTest, opts manageNameIDOptions) manageNameIDResult {
		t.Helper()

		el, id := manageNameIDRequestElement(test, manageNameIDTestURL, opts)
		u, err := redirectURL(context.Background(), manageNameIDTestURL, el, "relay", testSigner(&test.SP, opts.signer, opts.unsigned))
		require.NoError(t, err)

		w := httptest.NewRecorder()
		test.IDP.ServeManageNameID(w, httptest.NewRequest(http.MethodGet, u.String(), nil))

		return frontChannelManageNameIDResult(t, w, id)
	},
	"Post": func(t *testing.T, test *IdentityProviderTest, opts manageNameIDOptions) manageNameIDResult {
		t.Helper()

		el, id := manageNameIDRequestElement(test, manageNameIDTestURL, opts)

		doc := etree.NewDocument()
		doc.SetRoot(signTestElement(t, testSigner(&test.SP, opts.signer, opts.unsigned), el))
		body, err := doc.WriteToBytes()
		require.NoError(t, err)

		form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}, "RelayState": {"relay"}}
		r := httptest.NewRequest(http.MethodPost, manageNameIDTestURL, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		w := httptest.NewRecorder()
		test.IDP.ServeManageNameID(w, r)

		return frontChannelManageNameIDResult(t, w, id)
	},
	"SOAP": func(t *testing.T, test *IdentityProviderTest, opts manageNameIDOptions) manageNameIDResult {
		t.Helper()

		el, id := manageNameIDRequestElement(test, soapManageNameIDTestURL, opts)
		el = signTestElement(t, testSigner(&test.SP, opts.signer, opts.unsigned), el)

		w := httptest.NewRecorder()
		test.IDP.ServeSOAPManageNameID(w, nameIDTestSOAPPost(t, soapManageNameIDTestURL, el))

		result := manageNameIDResult{Code: w.Code, RequestID: id, Binding: saml.SOAPBinding}

		if w.Code == http.StatusOK {
			result.Response = &saml.ManageNameIDResponse{}
			require.NoError(t, samlcore.UnmarshalElement(nameIDTestSOAPMessage(t, w, "ManageNameIDResponse"), result.Response))
		}

		return result
	},
}

var persistentTestSecret = []byte("0123456789abcdef0123456789abcdef")

var persistentValue = regexp.MustCompile(`^[a-z2-7]{52}$`)

var queryServices = []queryService{
	{
		name:    samlcore.AttributeQueryMessage,
		url:     attributeServiceTestURL,
		serve:   func(idp *Provider) http.HandlerFunc { return idp.ServeAttributeQuery },
		message: func(f *queryFixture) *etree.Element { return f.attributeQuery().Element() },
	},
	{
		name:    samlcore.AuthnQueryMessage,
		url:     authnQueryServiceTestURL,
		serve:   func(idp *Provider) http.HandlerFunc { return idp.ServeAuthnQuery },
		message: func(f *queryFixture) *etree.Element { return f.authnQuery().Element() },
	},
	{
		name:  samlcore.AssertionIDRequestMessage,
		url:   assertionIDRequestTestURL,
		serve: func(idp *Provider) http.HandlerFunc { return idp.ServeAssertionIDRequest },
		message: func(f *queryFixture) *etree.Element {
			return f.assertionIDRequest(queryTestStoredAssertionID).Element()
		},
	},
}

var querySubjectCases = []querySubjectCase{
	{
		name: "NoSubject",
		mutate: func(_ *queryFixture, message *etree.Element) {
			message.RemoveChild(message.FindElement("./Subject"))
		},
		top: saml.StatusRequester,
	},
	{
		name: "EncryptedIDBesideANameID",
		mutate: func(_ *queryFixture, message *etree.Element) {
			message.FindElement("./Subject").CreateElement("saml:EncryptedID")
		},
		top: saml.StatusRequester, second: saml.StatusRequestDenied,
	},
	{
		name: "TwoNameIDs",
		mutate: func(_ *queryFixture, message *etree.Element) {
			subject := message.FindElement("./Subject")
			subject.InsertChildAt(0, subject.FindElement("./NameID").Copy())
		},
		top: saml.StatusRequester, second: saml.StatusRequestDenied,
	},
	{
		name: "BaseID",
		mutate: func(_ *queryFixture, message *etree.Element) {
			subject := message.FindElement("./Subject")
			subject.RemoveChild(subject.FindElement("./NameID"))
			subject.CreateElement("saml:BaseID")
		},
		top: saml.StatusRequester, second: saml.StatusRequestUnsupported,
	},
	{
		name: "SubjectConfirmation",
		mutate: func(_ *queryFixture, message *etree.Element) {
			message.FindElement("./Subject").CreateElement("saml:SubjectConfirmation").CreateAttr("Method", samlcore.BearerSubjectConfirmationMethod)
		},
		top: saml.StatusRequester, second: saml.StatusRequestUnsupported,
	},
	{
		name: "NoIdentifier",
		mutate: func(_ *queryFixture, message *etree.Element) {
			subject := message.FindElement("./Subject")
			subject.RemoveChild(subject.FindElement("./NameID"))
		},
		top: saml.StatusRequester, second: saml.StatusUnknownPrincipal,
	},
	{
		name: "EmptyNameID",
		mutate: func(_ *queryFixture, message *etree.Element) {
			message.FindElement("./Subject/NameID").SetText("")
		},
		top: saml.StatusRequester, second: saml.StatusUnknownPrincipal,
	},
	{
		name: "SPNameQualifierOfAnotherServiceProvider",
		mutate: func(_ *queryFixture, message *etree.Element) {
			message.FindElement("./Subject/NameID").CreateAttr("SPNameQualifier", queryTestOtherProviderID)
		},
		top: saml.StatusRequester, second: saml.StatusRequestDenied,
	},
	{
		name: "SPNameQualifierOfAnAffiliationOfOtherServiceProviders",
		setup: func(f *queryFixture) {
			f.entities[queryTestAffiliationID] = &saml.EntityDescriptor{
				EntityID:              queryTestAffiliationID,
				AffiliationDescriptor: &saml.AffiliationDescriptor{AffiliationOwnerID: queryTestOtherProviderID, AffiliateMembers: []string{queryTestOtherProviderID}},
			}
		},
		mutate: func(_ *queryFixture, message *etree.Element) {
			message.FindElement("./Subject/NameID").CreateAttr("SPNameQualifier", queryTestAffiliationID)
		},
		top: saml.StatusRequester, second: saml.StatusRequestDenied,
	},
	{
		name: "SPNameQualifierOfAnAffiliationOfTheServiceProvider",
		setup: func(f *queryFixture) {
			f.entities[queryTestAffiliationID] = &saml.EntityDescriptor{
				EntityID: queryTestAffiliationID,
				AffiliationDescriptor: &saml.AffiliationDescriptor{
					AffiliationOwnerID: queryTestOtherProviderID,
					AffiliateMembers:   []string{queryTestOtherProviderID, spConfig(&f.test.SP).MetadataURL.String()},
				},
			}
		},
		mutate: func(_ *queryFixture, message *etree.Element) {
			message.FindElement("./Subject/NameID").CreateAttr("SPNameQualifier", queryTestAffiliationID)
		},
		top: saml.StatusSuccess,
	},
	{
		name: "NoSPNameQualifier",
		mutate: func(_ *queryFixture, message *etree.Element) {
			nameID := message.FindElement("./Subject/NameID")
			nameID.RemoveAttr("SPNameQualifier")
			nameID.RemoveAttr("NameQualifier")
			nameID.CreateAttr("Format", string(saml.EmailAddressNameIDFormat))
			nameID.SetText("alice@example.com")
		},
		top: saml.StatusSuccess,
	},
}

var scopingBindings = []string{saml.HTTPPostBinding, saml.HTTPRedirectBinding}

var signatureMethodTestHashes = map[string]crypto.Hash{
	dsig.RSASHA1SignatureMethod:   crypto.SHA1,
	dsig.RSASHA256SignatureMethod: crypto.SHA256,
	dsig.SHA1DigestMethod:         crypto.SHA1,
	dsig.SHA256DigestMethod:       crypto.SHA256,
}

var signatureMethodCases = []struct {
	name      string
	signature string
	digest    string
	sha1      bool
}{
	{"sha-256", dsig.RSASHA256SignatureMethod, dsig.SHA256DigestMethod, false},
	{"sha-1 signature and digest", dsig.RSASHA1SignatureMethod, dsig.SHA1DigestMethod, true},
	{"sha-1 signature", dsig.RSASHA1SignatureMethod, dsig.SHA256DigestMethod, true},
	{"sha-1 digest", dsig.RSASHA256SignatureMethod, dsig.SHA1DigestMethod, true},
}

var envelopedSignaturePaths = map[string]func(t *testing.T, configure func(*Provider), signature, digest string) error{
	"AuthnRequest": func(t *testing.T, configure func(*Provider), signature, digest string) error {
		test := signatureTestIDP(t)
		configure(&test.IDP)

		request, err := unsignedSP(test).MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPPostBinding, saml.HTTPPostBinding)
		require.NoError(t, err)

		return validatePost(t, test, elementBytes(t, signAsTestSP(t, test, request.Element(), signature, digest)))
	},
	"LogoutRequest": func(t *testing.T, configure func(*Provider), signature, digest string) error {
		test, _ := logoutTestIDP(t)
		configure(&test.IDP)

		el := signAsTestSP(t, test, unsignedTestLogoutRequest(t, test, logoutTestSLOURL), signature, digest)

		req, err := NewLogoutRequest(&test.IDP, postLogoutBody(elementBytes(t, el)))
		require.NoError(t, err)

		return req.Validate()
	},
	"LogoutResponse": func(t *testing.T, configure func(*Provider), signature, digest string) error {
		test, _ := logoutTestIDP(t)
		configure(&test.IDP)

		response, err := unsignedSP(test).MakeLogoutResponse(context.Background(), logoutTestSLOURL, logoutResponseTestRequestID)
		require.NoError(t, err)

		body := elementBytes(t, signAsTestSP(t, test, response.Element(), signature, digest))
		form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(body)}, "RelayState": {"state-id"}}
		r := httptest.NewRequest(http.MethodPost, logoutTestSLOURL, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		_, err = validateLogoutResponse(test, r, logoutResponseState(test))

		return err
	},
	"SOAP": func(t *testing.T, configure func(*Provider), signature, digest string) error {
		test, _ := soapLogoutTestIDP(t)
		configure(&test.IDP)

		el := signAsTestSP(t, test, unsignedTestLogoutRequest(t, test, soapLogoutTestURL), signature, digest)

		_, _, err := test.IDP.verifySOAPRequester(soapLogoutPost(nil), el, spConfig(&test.SP).MetadataURL.String())
		if err != nil {
			statusErr, ok := errors.AsType[*saml.StatusError](err)

			require.True(t, ok)
			assert.True(t, errors.Is(err, saml.ErrInvalidSignature), "%v", err)
			assert.Equal(t, statusErr.TopLevelField, saml.StatusRequester)
			assert.Equal(t, statusErr.SecondLevelField, saml.StatusRequestDenied)
		}

		return err
	},
	"FrontChannelRequester": func(t *testing.T, configure func(*Provider), signature, digest string) error {
		test, _ := logoutTestIDP(t)
		configure(&test.IDP)

		el := signAsTestSP(t, test, unsignedTestLogoutRequest(t, test, logoutTestSLOURL), signature, digest)

		_, _, err := test.IDP.verifyFrontChannelRequester(httptest.NewRequest(http.MethodPost, logoutTestSLOURL, nil), el, samlcore.DetachedSignature{}, spConfig(&test.SP).MetadataURL.String())

		return err
	},
	"ManageNameIDResponse": func(t *testing.T, configure func(*Provider), signature, digest string) error {
		test, _ := logoutTestIDP(t)
		configure(&test.IDP)

		response := &saml.ManageNameIDResponse{ID: "id-response", Version: "2.0", IssueInstant: saml.RelaxedTime{Time: testNow()}}
		el := signAsTestSP(t, test, response.Element(), signature, digest)

		policy, err := test.IDP.signaturePolicy(context.Background(), test.SP.Metadata(context.Background()))
		require.NoError(t, err)

		_, err = verifyManageNameIDResponseSignature(el, response, true, test.SP.Metadata(context.Background()), policy)

		return err
	},
	"Metadata": func(t *testing.T, configure func(*Provider), signature, digest string) error {
		key, cert := negotiationKey()

		idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}
		configure(idp)

		verifier := &saml.MetadataVerifier{
			Clock:            testClock{},
			Certificates:     []*x509.Certificate{cert},
			SignatureMethods: idpConfig(idp).SignatureMethods,
			DigestMethods:    idpConfig(idp).DigestMethods,
		}

		NewIdentityProviderTest(t)

		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromString(testAggregate))

		signed := signElementWithMethods(t, doc.Root(), key, cert, signature, digest, nil)
		last := len(signed.Child) - 1
		signatureEl := signed.Child[last]
		signed.RemoveChildAt(last)
		signed.InsertChildAt(0, signatureEl)

		_, err := verifier.Verify(elementBytes(t, signed))

		return err
	},
}

var anySignaturePolicy = &sigverify.Policy{
	SignatureMethods: sigverify.SupportedSignatureMethods,

	IgnoreCertificateValidityPeriod: true,
}

var (
	spCertTestKeysOnce sync.Once
	spCertTestRSA2048  *rsa.PrivateKey
	spCertTestRSA1024  *rsa.PrivateKey
)

var applyKey = idpTestOpts{
	apply: func(t *testing.T, test *IdentityProviderTest) {
		test.Key = mustParsePrivateKey(golden.Get(t, "keys/idp_key.pem"))
		idpConfig((&test.IDP)).SigningKeys[0].Signer = test.Key
	},
}

var applySigner = idpTestOpts{
	apply: func(t *testing.T, test *IdentityProviderTest) {
		test.Signer = mustParsePrivateKey(golden.Get(t, "keys/idp_key.pem"))
		idpConfig((&test.IDP)).SigningKeys[0].Signer = test.Signer
	},
}

var legacyFixtureEncryptionKeyEnforcer = DefaultEncryptionKeyEnforcer{IgnoreValidityPeriod: true, MinimumRSAKeySize: 1024}

var legacyFixtureSigningKeyEnforcer = DefaultSigningKeyEnforcer{MinimumRSAKeySize: 1024}

var interopSeed = [32]byte([]byte("authelia saml-provider interop!!"))

var interopInstant = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

var interopProfiles = map[string]interopProfile{
	"rsa": {
		IDPKey:      "idp-signing-rsa",
		IDPMetadata: "idp-rsa.xml",
		Configure: func(_ testing.TB, idp *Provider) {
			idpConfig(idp).IssuancePolicy = DefaultIssuancePolicy{AssertionEncryption: saml.NoAssertionEncryption}
		},
	},
	"rsa-encrypt-assertion": {
		IDPKey: "idp-signing-rsa",
		Configure: func(_ testing.TB, idp *Provider) {
			idpConfig(idp).IssuancePolicy = DefaultIssuancePolicy{AssertionEncryption: saml.RequireAssertionEncryption}
		},
	},
	"rsa-encrypt-name-id": {
		IDPKey: "idp-signing-rsa",
		Configure: func(_ testing.TB, idp *Provider) {
			idpConfig(idp).IssuancePolicy = DefaultIssuancePolicy{AssertionEncryption: saml.NoAssertionEncryption}
			idpConfig(idp).ElementEncryptionPolicy = DefaultElementEncryptionPolicy{
				NameIDServiceProviders: []string{interopServiceProviders["sp-rsa-mail"], interopServiceProviders["node-saml-encryption"]},
			}
		},
	},
	"rsa-encrypt-attribute": {
		IDPKey: "idp-signing-rsa",
		Configure: func(_ testing.TB, idp *Provider) {
			idpConfig(idp).IssuancePolicy = DefaultIssuancePolicy{AssertionEncryption: saml.NoAssertionEncryption}
			idpConfig(idp).ElementEncryptionPolicy = DefaultElementEncryptionPolicy{
				AttributeServiceProviders: []string{interopServiceProviders["sp-rsa-mail"], interopServiceProviders["node-saml-encryption"]},
			}
		},
	},
	"rsa-query": {
		IDPKey:  "idp-signing-rsa",
		Session: interopEmailSession,
		Configure: func(_ testing.TB, idp *Provider) {
			idpConfig(idp).IssuancePolicy = DefaultIssuancePolicy{AssertionEncryption: saml.NoAssertionEncryption}
		},
	},
	"rsa-logout": {
		IDPKey:      "idp-signing-rsa",
		IDPMetadata: "idp-rsa-logout.xml",
		Session:     interopEmailSession,
		Configure: func(_ testing.TB, idp *Provider) {
			idpConfig(idp).IssuancePolicy = DefaultIssuancePolicy{AssertionEncryption: saml.NoAssertionEncryption}
			idpConfig(idp).LogoutURL = mustParseURL("https://idp.example.com/saml/slo")
		},
	},
	"rsa-query-encrypt-assertion": {
		IDPKey:  "idp-signing-rsa",
		Session: interopEmailSession,
		Configure: func(_ testing.TB, idp *Provider) {
			idpConfig(idp).IssuancePolicy = DefaultIssuancePolicy{AssertionEncryption: saml.RequireAssertionEncryption}
		},
	},
	"rsa-subject": {
		IDPKey:  "idp-signing-rsa",
		Session: interopEmailSession,
		Configure: func(_ testing.TB, idp *Provider) {
			idpConfig(idp).IssuancePolicy = DefaultIssuancePolicy{AssertionEncryption: saml.NoAssertionEncryption}
		},
	},
	"rsa-ec-encryption-subject": {
		IDPKey:  "idp-signing-rsa",
		Session: interopEmailSession,
		Configure: func(tb testing.TB, idp *Provider) {
			idpConfig(idp).IssuancePolicy = DefaultIssuancePolicy{AssertionEncryption: saml.NoAssertionEncryption}
			idpConfig(idp).EncryptionKey, idpConfig(idp).EncryptionCertificate = interopKey(tb, "idp-ec")
		},
	},
	"rsa-ec-encryption": {
		IDPKey:      "idp-signing-rsa",
		IDPMetadata: "idp-rsa-ec-encryption.xml",
		Configure: func(tb testing.TB, idp *Provider) {
			idpConfig(idp).IssuancePolicy = DefaultIssuancePolicy{AssertionEncryption: saml.NoAssertionEncryption}
			idpConfig(idp).EncryptionKey, idpConfig(idp).EncryptionCertificate = interopKey(tb, "idp-ec")
		},
	},
}

var interopServiceProviders = map[string]string{
	"sp-rsa":           "https://sp-rsa.example.com/saml2/metadata",
	"sp-ec":            "https://sp-ec.example.com/saml2/metadata",
	"sp-rsa-negotiate": "https://sp-rsa-negotiate.example.com/saml2/metadata",
	"sp-rsa-cbc":       "https://sp-rsa-cbc.example.com/saml2/metadata",
	"sp-rsa-keyvalue":  "https://sp-rsa-keyvalue.example.com/saml2/metadata",
	"sp-ecdh":          "https://sp-ecdh.example.com/saml2/metadata",
	"sp-rsa-mail":      "https://sp-rsa-mail.example.com/saml2/metadata",
	"sp-rsa-artifact":  "https://sp-rsa-artifact.example.com/saml2/metadata",
	"sp-rsa-logout":    "https://sp-rsa-logout.example.com/saml2/metadata",

	"node-saml":            "https://node-saml.example.com/saml2/metadata",
	"node-saml-encryption": "https://node-saml-encryption.example.com/saml2/metadata",
}

var interopEncryptionKeys = map[string]string{
	"sp-rsa-negotiate": "sp-rsa",
	"sp-rsa-cbc":       "sp-rsa",
	"sp-rsa-keyvalue":  "sp-rsa",
	"sp-ecdh":          "sp-ec",
	"sp-rsa-mail":      "sp-rsa",
	"sp-rsa-artifact":  "sp-rsa",
	"sp-rsa-logout":    "sp-rsa",

	"node-saml":            "sp-rsa",
	"node-saml-encryption": "sp-rsa",
}

var interopResponseInput = regexp.MustCompile(`name="SAMLResponse" value="([^"]*)"`)

var interopRelayStateInput = regexp.MustCompile(`name="RelayState" value="([^"]*)"`)

var interopMessageInput = regexp.MustCompile(`name="(SAMLRequest|SAMLResponse)" value="([^"]*)"`)

var interopArtifactInput = regexp.MustCompile(`name="SAMLart" value="([^"]*)"`)

var interopBindings = map[string]string{
	"redirect-signed": http.MethodGet,
	"post-signed":     http.MethodPost,
	"soap":            http.MethodPost,
	"uri":             http.MethodGet,
}

var interopEndpoints = map[string]func(idp *Provider) http.HandlerFunc{
	"attribute":    func(idp *Provider) http.HandlerFunc { return idp.ServeAttributeQuery },
	"authn-query":  func(idp *Provider) http.HandlerFunc { return idp.ServeAuthnQuery },
	"assertion-id": func(idp *Provider) http.HandlerFunc { return idp.ServeAssertionIDRequest },
	"artifact":     func(idp *Provider) http.HandlerFunc { return idp.ServeArtifactResolution },
}

var fixedStatusMessages = func() map[string]bool {
	messages := map[string]bool{}

	for _, e := range []*saml.StatusError{
		saml.ErrServerError, saml.ErrNotImplemented, saml.ErrMalformedRequest, saml.ErrInvalidRequest, saml.ErrUnknownServiceProvider,
		saml.ErrInvalidSignature, saml.ErrSignatureRequired, saml.ErrNoResponseEndpoint, saml.ErrRequestDenied, saml.ErrRequestNotCurrent,
		saml.ErrDestinationMismatch, saml.ErrReplayed, saml.ErrRequestUnsupported, saml.ErrVersionMismatch, saml.ErrRequestVersionTooHigh,
		saml.ErrRequestVersionTooLow, saml.ErrUnsupportedBinding, saml.ErrInvalidNameIDPolicy, saml.ErrUnknownPrincipal,
		saml.ErrInvalidAttribute, saml.ErrTooManyResponses, saml.ErrAuthnFailed, saml.ErrNoPassive, saml.ErrNoAuthnContext, saml.ErrNoAvailableIDP,
		saml.ErrNoSupportedIDP, saml.ErrProxyCountExceeded, saml.ErrRequiredAttributeUnavailable, saml.ErrLogoutNotFound,
		saml.ErrLogoutResponseUncorrelated, saml.ErrInvalidResponse, saml.ErrReceivedStatus,
	} {
		messages[e.StatusMessageField] = true
	}

	return messages
}()

var (
	sha1SignatureFixtureMethods = []string{dsig.RSASHA256SignatureMethod, dsig.RSASHA1SignatureMethod}
	sha1DigestFixtureMethods    = []string{dsig.SHA256DigestMethod, dsig.SHA1DigestMethod}
)

var packageStatusErrors = map[string]*saml.StatusError{
	"ErrServerError":                  saml.ErrServerError,
	"ErrNotImplemented":               saml.ErrNotImplemented,
	"ErrMalformedRequest":             saml.ErrMalformedRequest,
	"ErrInvalidRequest":               saml.ErrInvalidRequest,
	"ErrUnknownServiceProvider":       saml.ErrUnknownServiceProvider,
	"ErrInvalidSignature":             saml.ErrInvalidSignature,
	"ErrSignatureRequired":            saml.ErrSignatureRequired,
	"ErrNoResponseEndpoint":           saml.ErrNoResponseEndpoint,
	"ErrRequestDenied":                saml.ErrRequestDenied,
	"ErrRequestNotCurrent":            saml.ErrRequestNotCurrent,
	"ErrDestinationMismatch":          saml.ErrDestinationMismatch,
	"ErrReplayed":                     saml.ErrReplayed,
	"ErrRequestUnsupported":           saml.ErrRequestUnsupported,
	"ErrVersionMismatch":              saml.ErrVersionMismatch,
	"ErrRequestVersionTooHigh":        saml.ErrRequestVersionTooHigh,
	"ErrRequestVersionTooLow":         saml.ErrRequestVersionTooLow,
	"ErrUnsupportedBinding":           saml.ErrUnsupportedBinding,
	"ErrInvalidNameIDPolicy":          saml.ErrInvalidNameIDPolicy,
	"ErrUnknownPrincipal":             saml.ErrUnknownPrincipal,
	"ErrInvalidAttribute":             saml.ErrInvalidAttribute,
	"ErrTooManyResponses":             saml.ErrTooManyResponses,
	"ErrAuthnFailed":                  saml.ErrAuthnFailed,
	"ErrNoPassive":                    saml.ErrNoPassive,
	"ErrNoAuthnContext":               saml.ErrNoAuthnContext,
	"ErrNoAvailableIDP":               saml.ErrNoAvailableIDP,
	"ErrNoSupportedIDP":               saml.ErrNoSupportedIDP,
	"ErrProxyCountExceeded":           saml.ErrProxyCountExceeded,
	"ErrRequiredAttributeUnavailable": saml.ErrRequiredAttributeUnavailable,
	"ErrLogoutNotFound":               saml.ErrLogoutNotFound,
	"ErrLogoutResponseUncorrelated":   saml.ErrLogoutResponseUncorrelated,
	"ErrInvalidResponse":              saml.ErrInvalidResponse,
	"ErrResponseExpired":              saml.ErrResponseExpired,
	"ErrResponseNotYetValid":          saml.ErrResponseNotYetValid,
	"ErrIssuerMismatch":               saml.ErrIssuerMismatch,
	"ErrInResponseToMismatch":         saml.ErrInResponseToMismatch,
	"ErrAudienceMismatch":             saml.ErrAudienceMismatch,
	"ErrAuthnContextMismatch":         saml.ErrAuthnContextMismatch,
	"ErrNameIDPolicyNotMet":           saml.ErrNameIDPolicyNotMet,
	"ErrAuthnTooOld":                  saml.ErrAuthnTooOld,
	"ErrAssertedSessionExpired":       saml.ErrAssertedSessionExpired,
	"ErrDecryptionFailed":             saml.ErrDecryptionFailed,
	"ErrArtifactResolution":           saml.ErrArtifactResolution,
	"ErrAttributeQuery":               saml.ErrAttributeQuery,
	"ErrAuthnQuery":                   saml.ErrAuthnQuery,
	"ErrAssertionIDRequest":           saml.ErrAssertionIDRequest,
	"ErrUntrustedCertificate":         saml.ErrUntrustedCertificate,
	"ErrCertificateNotCurrent":        saml.ErrCertificateNotCurrent,
	"ErrReceivedStatus":               saml.ErrReceivedStatus,
}

var xmlLimitMutations = []xmlLimitMutation{
	{name: "Control", content: "<a><a/></a>"},
	{name: "TooDeep", content: strings.Repeat("<a>", xmlrv.MaxDepth) + strings.Repeat("</a>", xmlrv.MaxDepth), err: xmlrv.ErrTooDeep},
	{name: "TooManyNamespaces", attrs: xmlLimitDeclarations(xmlrv.MaxNamespacesInScope), err: xmlrv.ErrTooManyNamespaces},
}

const manyElements = 5000

var signedAuthnRequestTransports = map[string]func(*testing.T, *IdentityProviderTest, *samlsp.Provider) error{
	"HTTPRedirect": sendSignedRedirect,
	"HTTPPost": func(t *testing.T, test *IdentityProviderTest, sp *samlsp.Provider) error {
		return validatePost(t, test, signedPostBody(t, sp, nil))
	},
	"HTTPPostSimpleSign": sendSimpleSigned,
}

var errCustomValidation = errors.New("custom validation")

var outsideValidityPeriod = map[string]func(*x509.Certificate) time.Time{
	"Expired":     func(cert *x509.Certificate) time.Time { return cert.NotAfter.Add(time.Hour) },
	"NotYetValid": func(cert *x509.Certificate) time.Time { return cert.NotBefore.Add(-time.Hour) },
}

const lineBreakText = "line1\r\nline2\rline3\n\tline4"

var lineBreakMessages = map[string]func(*testing.T, *IdentityProviderTest) string{
	"ResponseOnHTTPPost": func(t *testing.T, test *IdentityProviderTest) string {
		form, err := lineBreakAuthnRequest(t, test, false).PostBinding()
		require.NoError(t, err)

		message, err := base64.StdEncoding.DecodeString(form.SAMLResponse)
		require.NoError(t, err)

		return string(message)
	},
	"ResponseInTheArtifactStore": func(t *testing.T, test *IdentityProviderTest) string {
		store := newTestArtifactStore(0)
		test.Store().ArtifactStore = store

		_, key, err := test.IDP.issueArtifact(context.Background(), "https://sp.example.com", "", lineBreakAuthnRequest(t, test, false).responseEl)
		require.NoError(t, err)

		entry, err := store.GetArtifact(context.Background(), key)
		require.NoError(t, err)

		return string(entry.Message)
	},
	"ResponseOverSOAP": func(t *testing.T, test *IdentityProviderTest) string {
		w := httptest.NewRecorder()
		require.NoError(t, samlcore.WriteSOAPResponse(w, nil, lineBreakAuthnRequest(t, test, false).responseEl))

		envelope := etree.NewDocument()
		require.NoError(t, envelope.ReadFromString(normalizedByXMLParser(w.Body.String())))

		doc := etree.NewDocument()
		doc.WriteSettings = etree.WriteSettings{CanonicalText: true, CanonicalAttrVal: true}
		doc.SetRoot(samlcore.DetachSOAPBodyChild(envelope.Root().FindElement("./Body").ChildElements()[0]))

		return mustString(t, doc)
	},
	"Metadata": func(t *testing.T, test *IdentityProviderTest) string {
		test.Config().MetadataInfo = MetadataInfo{Organization: &saml.Organization{
			OrganizationNames:        []saml.LocalizedName{{Lang: "en", Value: lineBreakText}},
			OrganizationDisplayNames: []saml.LocalizedName{{Lang: "en", Value: "example"}},
			OrganizationURLs:         []saml.LocalizedURI{{Lang: "en", Value: "https://example.com"}},
		}}

		signed, err := test.IDP.SignedMetadata(context.Background())
		require.NoError(t, err)

		return string(signed)
	},
	"AuthnRequestOnHTTPPost": func(t *testing.T, test *IdentityProviderTest) string {
		unsigned := *cloneSP(&test.SP)
		spConfig(&unsigned).SignatureMethod = ""
		spConfig(&unsigned).SendUnsignedAuthnRequests = true

		request, err := unsigned.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/sso", saml.HTTPPostBinding, saml.HTTPPostBinding)
		require.NoError(t, err)

		request.ProviderName = lineBreakText
		require.NoError(t, test.SP.SignAuthnRequest(context.Background(), request))

		form, err := test.SP.PostForm(context.Background(), request, "relay", "")
		require.NoError(t, err)

		return formMessage(t, form, "SAMLRequest")
	},
	"LogoutRequestOnHTTPPost": func(t *testing.T, test *IdentityProviderTest) string {
		form, err := test.SP.PostForm(context.Background(), lineBreakLogoutRequest(t, test), "relay", "")
		require.NoError(t, err)

		return formMessage(t, form, "SAMLRequest")
	},
	"LogoutRequestBytes": func(t *testing.T, test *IdentityProviderTest) string {
		message, err := lineBreakLogoutRequest(t, test).Bytes()
		require.NoError(t, err)

		return string(message)
	},
	"LogoutResponseOnHTTPPost": func(t *testing.T, test *IdentityProviderTest) string {
		unsigned := *cloneSP(&test.SP)
		spConfig(&unsigned).SignatureMethod = ""
		spConfig(&unsigned).SendUnsignedAuthnRequests = true

		response, err := unsigned.MakeLogoutResponse(context.Background(), "https://idp.example.com/slo", "id-request")
		require.NoError(t, err)

		response.Status.StatusMessage = &saml.StatusMessage{Value: lineBreakText}
		require.NoError(t, test.SP.SignLogoutResponse(context.Background(), response))

		form, err := test.SP.PostForm(context.Background(), response, "relay", "")
		require.NoError(t, err)

		return formMessage(t, form, "SAMLResponse")
	},
}

var testNow = func() time.Time { return time.Now().UTC() }

var fixtureNow = time.Date(2015, time.December, 1, 1, 57, 9, 0, time.UTC)

const messageTraceSSOURL = "https://idp.example.com/saml/sso"

const (
	settingsEntityID = "https://sp.example.com/saml"
	settingsACS      = "https://sp.example.com/saml/acs"
	settingsSLO      = "https://sp.example.com/saml/slo"
)

const auditTestUserName = "alice.audit"

const auditTestSessionIndex = "index-audit"

var signedBindings = map[string]func(t *testing.T, test *IdentityProviderTest) error{
	"HTTPRedirect": func(t *testing.T, test *IdentityProviderTest) error {
		return validateURL(t, test, signedRedirectURL(t, test).String())
	},
	"HTTPPost": func(t *testing.T, test *IdentityProviderTest) error {
		return validatePost(t, test, signedPostBody(t, &test.SP, nil))
	},
	"HTTPPostSimpleSign": func(t *testing.T, test *IdentityProviderTest) error {
		message := simpleSignAuthnRequest(t, test, nil)

		signingContext, err := samlsp.GetSigningContext(context.Background(), &test.SP)
		require.NoError(t, err)

		signature, err := samlcore.SignSimple(signingContext, "SAMLRequest", []byte(message), "")
		require.NoError(t, err)

		form := simpleSignedForm(t, &samlsp.Provider{Store: &samlsp.Store{}, Config: &samlsp.Config{Key: testcert.RSA(t)}}, "SAMLRequest", message, "")
		form.Set("SigAlg", signature.SigAlg)
		form.Set("Signature", signature.Signature)

		req, err := NewAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, form))
		require.NoError(t, err)

		return req.Validate()
	},
	"SOAP": func(t *testing.T, test *IdentityProviderTest) error {
		el, _ := soapLogoutRequestElement(t, &test.SP, nil)
		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromBytes(elementBytes(t, el)))

		r, err := http.NewRequest(http.MethodPost, soapLogoutTestURL, nil)
		require.NoError(t, err)

		_, _, err = test.IDP.verifySOAPRequester(r, doc.Root(), spConfig(&test.SP).MetadataURL.String())

		return err
	},
}

const aes256GCMAlgorithm = "http://www.w3.org/2009/xmlenc11#aes256-gcm"

const (
	authnTestWeak   = saml.AuthnContextClassPasswordProtectedTransport
	authnTestStrong = "https://refeds.org/profile/mfa"
	authnTestDecl   = "https://idp.example.com/contexts/mfa"
)

const invalidXMLCharacter = "has a character that XML does not allow, or is not valid UTF-8"
