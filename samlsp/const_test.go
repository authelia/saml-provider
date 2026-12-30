// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/testcert"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/samlidp"
)

const encryptedElementRecipient = "https://sp.example.com/saml2/metadata"

const artifactTestURL = "https://idp.example.com/saml/artifact"

const signatureTestSSOURL = "https://idp.example.com/saml/sso"

const aes128CBC = "http://www.w3.org/2001/04/xmlenc#aes128-cbc"

const aes256CBC = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"

const aes128GCM = "http://www.w3.org/2009/xmlenc11#aes128-gcm"

const aes256GCM = "http://www.w3.org/2009/xmlenc11#aes256-gcm"

const tripleDES = "http://www.w3.org/2001/04/xmlenc#tripledes-cbc"

const rsaOAEP = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"

const rsaOAEP11 = "http://www.w3.org/2009/xmlenc11#rsa-oaep"

const rsaPKCS1v15 = "http://www.w3.org/2001/04/xmlenc#rsa-1_5"

const digestSHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"

const mgf1SHA1 = "http://www.w3.org/2009/xmlenc11#mgf1sha1"

const hardeningIssuer = `<Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">https://sp.example.com/saml2/metadata</Issuer>`

const interopEntityID = "https://sp.example.com/saml2/metadata"

const issuanceSHA1Digest = "http://www.w3.org/2000/09/xmldsig#sha1"

const issuanceKeyID = "idp-signing-2026"

const issuanceSHA256Digest = "http://www.w3.org/2001/04/xmlenc#sha256"

const issuanceSHA512Digest = "http://www.w3.org/2001/04/xmlenc#sha512"

const logoutTestSLOURL = "https://idp.example.com/saml/slo"

const nameIDMappingTestURL = "https://idp.example.com/saml/nim"

const simpleSignTestBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST-SimpleSign"

const soapLogoutTestURL = "https://idp.example.com/saml/slo/soap"

const hostileMarker = "HOSTILE-MARKER"

const interopMessageRequestID = "id-request"

const loginRequestID = "id-request"

const artifactResolveID = "id-resolve"

// delegationCondition is a condition of SAML V2.0 Condition for Delegation Restriction §2.4.
const delegationCondition = `<saml:Condition xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ` +
	`xmlns:del="urn:oasis:names:tc:SAML:2.0:conditions:delegation" xsi:type="del:DelegationRestrictionType">` +
	`<del:Delegate><saml:NameID>https://portal.example.com</saml:NameID></del:Delegate></saml:Condition>`

var delegationType = xml.Name{Space: "urn:oasis:names:tc:SAML:2.0:conditions:delegation", Local: "DelegationRestrictionType"}

const (
	extensionsTestNamespace = "urn:example:extension"
	x500Namespace           = "urn:oasis:names:tc:SAML:2.0:profiles:attribute:X500"
)

const unsignedResponseAssertionsError = "an unsigned Response must contain exactly one Assertion or EncryptedAssertion, not "

const unsignedResponseAssertion = `<saml:Assertion ID="id-a" Version="2.0"><saml:Issuer>x</saml:Issuer></saml:Assertion>`

const inResponseToError = "`InResponseTo` does not match"

const sp1Path = "/mdq/entities/https:%2F%2Fsp1.example.org"

const resolverTestNamespace = ` xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"`

const testIDPEntity = `<md:EntityDescriptor entityID="https://idp.example.org"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
	`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`

const sp1 = "https://sp1.example.org"

const sp2 = "https://sp2.example.org"

const sp3 = "https://sp3.example.org"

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

var testEncryptedNameID = saml.NameID{
	Format:          string(saml.PersistentNameIDFormat),
	NameQualifier:   "https://idp.example.com/saml/metadata",
	SPNameQualifier: encryptedElementRecipient,
	Value:           "p-1234",
}

var encryptedSubjectBindings = []struct {
	name  string
	serve func(*encryptedSubjectFixture, *testing.T, *etree.Element, bool) *httptest.ResponseRecorder
}{
	{saml.HTTPPostBinding, (*encryptedSubjectFixture).post},
	{saml.HTTPRedirectBinding, (*encryptedSubjectFixture).redirect},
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
	issuanceLegacyEncryption = samlidp.ServiceProviderIssuance{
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

var legacyFixtureEncryptionKeyEnforcer = samlidp.DefaultEncryptionKeyEnforcer{IgnoreValidityPeriod: true, MinimumRSAKeySize: 1024}

var legacyFixtureSigningKeyEnforcer = samlidp.DefaultSigningKeyEnforcer{MinimumRSAKeySize: 1024}

var interopInstant = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

var interopRelayStateInput = regexp.MustCompile(`name="RelayState" value="([^"]*)"`)

var interopMessageInput = regexp.MustCompile(`name="(SAMLRequest|SAMLResponse)" value="([^"]*)"`)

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

const (
	idp1 = "https://idp1.example.org"
	idp2 = "https://idp2.example.org"
)

var messagesToTheIDP = map[string]func(*Provider) (string, error){
	"AuthnRequestOnHTTPRedirect": func(sp *Provider) (string, error) {
		return redirectString(spRedirectAuthenticationRequest(context.Background(), sp, "relay"))
	},
	"AuthnRequestOnHTTPPost": func(sp *Provider) (string, error) {
		form, err := spPostAuthenticationRequest(context.Background(), sp, "relay")
		return string(form), err
	},
	"LogoutRequestOnHTTPRedirect": func(sp *Provider) (string, error) {
		return redirectString(spRedirectLogoutRequest(context.Background(), sp, "alice", "relay"))
	},
	"LogoutRequestOnHTTPPost": func(sp *Provider) (string, error) {
		form, err := spPostLogoutRequest(context.Background(), sp, "alice", "relay")
		return string(form), err
	},
	"LogoutResponseOnHTTPRedirect": func(sp *Provider) (string, error) {
		return redirectString(spRedirectLogoutResponse(context.Background(), sp, "id-request", "relay"))
	},
	"LogoutResponseOnHTTPPost": func(sp *Provider) (string, error) {
		form, err := spPostLogoutResponse(context.Background(), sp, "id-request", "relay")
		return string(form), err
	},
}

const metadataURLWord = "hunter2"

var errCustomValidation = errors.New("custom validation")

var testNow = func() time.Time { return time.Now().UTC() }

var fixtureNow = time.Date(2015, time.December, 1, 1, 57, 9, 0, time.UTC)

var specFormField = regexp.MustCompile(`name="(\w+)"\s+value="([^"]*)"`)

const invalidXMLCharacter = "has a character that XML does not allow, or is not valid UTF-8"
