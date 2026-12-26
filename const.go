// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base32"
	"encoding/xml"
	"errors"
	"html/template"
	"net/http"
	"regexp"
	"slices"
	"sync"
	"time"
	"unicode"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/rsakey"
	"authelia.com/provider/saml/internal/xhtml"
	"authelia.com/provider/saml/xmlenc"
)

// The form fields of a SimpleSignature, which are also the query parameters of the HTTP-Redirect binding.
const (
	sigAlgFormField    = "SigAlg"
	signatureFormField = "Signature"
)

const (
	day   = 24 * time.Hour
	month = 30 * day  // Assumed to be 30 days.
	year  = 365 * day // Assumed to be non-leap year.
)

var (
	durationRegexp     = regexp.MustCompile(`^(-?)P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)D)?(?:T(.+))?$`)
	durationTimeRegexp = regexp.MustCompile(`^(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)(?:\.(\d+))?S)?$`)
)

// xmlWhiteSpace is the white space of XML, which XML Schema collapses in a value of any type but a string, so that
// around the value is not part of it.
const xmlWhiteSpace = " \t\r\n"

const (
	samlAssertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion"
	xmlencNamespace        = "http://www.w3.org/2001/04/xmlenc#"

	// xmlencElementType is the Type of an EncryptedData which replaces an element, the only one SAMLCore §6.1
	// allows.
	xmlencElementType = "http://www.w3.org/2001/04/xmlenc#Element"

	// maxEncryptedKeys is the most EncryptedKey elements of an EncryptedData that are tried, so that an
	// encrypted element can't be made to cost an unbounded number of private key operations.
	maxEncryptedKeys = 4
)

// EncryptedNameIDFormat is the Format of a NameIDPolicy which requests that the identifier is sent as an
// EncryptedID (SAMLCore §3.4.1.1). It is never the Format of a NameID: the identifier that is encrypted has a
// format of its own, which the service provider can't choose (errata E6). A ServiceProvider requests it with
// EncryptNameID, rather than as its AuthnNameIDFormat.
const EncryptedNameIDFormat NameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted"

const (
	xmldsigNamespace   = "http://www.w3.org/2000/09/xmldsig#"
	xmldsig11Namespace = "http://www.w3.org/2009/xmldsig11#"
)

// x509DigestHashes are the hashes of the X509Digest of XML Signature 1.1 §4.5.4.1 that are compared, by the
// identifier of the digest.
var x509DigestHashes = map[string]crypto.Hash{
	"http://www.w3.org/2000/09/xmldsig#sha1":        crypto.SHA1,
	"http://www.w3.org/2001/04/xmlenc#sha256":       crypto.SHA256,
	"http://www.w3.org/2001/04/xmldsig-more#sha384": crypto.SHA384,
	"http://www.w3.org/2001/04/xmlenc#sha512":       crypto.SHA512,
}

// keyAgreementDigests are the digests of ConcatKDF that are accepted in what is encrypted to this entity by
// ECDH-ES: SHA-256, which XML Encryption 1.1 §5.4.1 requires, and the stronger SHA-384 and SHA-512. SHA-1, which it
// keeps only for backwards compatibility, is not. SHA-384 has the identifiers of RFC 9231 §2.1.3 and XML Encryption 1.1
// §5.8.3.
var keyAgreementDigests = []string{
	"http://www.w3.org/2001/04/xmlenc#sha256",
	"http://www.w3.org/2001/04/xmldsig-more#sha384",
	"http://www.w3.org/2001/04/xmlenc#sha384",
	"http://www.w3.org/2001/04/xmlenc#sha512",
}

// flateUncompressLimit is the most that a message of the HTTP-Redirect binding is inflated to. The message is in a
// URL, and inflates to a few kilobytes in practice. Every byte that is inflated is then checked and parsed before any
// signature is verified, and DEFLATE compresses repetitive XML about a thousand times, so the limit bounds the work
// that a request of a few kilobytes can cause.
const flateUncompressLimit = 1024 * 1024

// maxAuthnRequestSize is the largest decoded AuthnRequest that the identity provider will process.
// Real requests are a few kilobytes, including any signature and certificate, except that those of ML-DSA-87
// take about 18 KiB. Requests are parsed before any authentication, so this limit bounds the work an anonymous client
// can cause.
const maxAuthnRequestSize = 24 * 1024

// maxAuthnRequestBodySize is the largest HTTP POST body that the identity provider will read. It
// allows for a request of maxAuthnRequestSize whose base64 is entirely percent-encoded, with room
// for RelayState and any login form fields.
const maxAuthnRequestBodySize = 128 * 1024

// maxAuthnRequestIDLength is the longest AuthnRequest ID that the identity provider will accept.
const maxAuthnRequestIDLength = 256

// ErrInsecureEndpoint is returned when the endpoint that a message would be sent to is not secure.
// See IdentityProviderConfig.AllowInsecureServiceProviderEndpoints and
// ServiceProviderConfig.AllowInsecureIdentityProviderEndpoints.
var ErrInsecureEndpoint = errors.New("the endpoint is not https")

// maxEntityIDLength is the longest entity identifier that SAML2Int SDP-G04 allows a deployment to be named by, in
// characters. SAMLCore §8.3.6 allows 1024, so the entity identifier of a service provider may be longer.
const maxEntityIDLength = 256

// minimumECKeySize is the shortest EC public key that SAML2Int SDP-MD07 allows, in bits.
const minimumECKeySize = 256

// RedirectQueryFormField is the POST form field which re-presents a signed HTTP-Redirect request. See
// IdpAuthnRequest.RedirectQuery.
const RedirectQueryFormField = "SAMLRedirectQuery"

// bearerSubjectConfirmationMethod is the only confirmation method of the assertions made here.
const bearerSubjectConfirmationMethod = "urn:oasis:names:tc:SAML:2.0:cm:bearer" //nolint:gosec // A SAML method identifier, not a credential.

// unspecifiedNameIDFormat is the value that SAMLCore §3.4.1.1 gave for a format left open, which errata
// E84 corrects to the identifier that UnspecifiedNameIDFormat holds, as defined by SAMLCore §8.3.1. It is
// still accepted where it is found, as the 1.1 URI.
const unspecifiedNameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified"

// encryptedNameIDFormat is the format that requests an EncryptedID, from SAMLCore §3.4.1.1.
const encryptedNameIDFormat = string(EncryptedNameIDFormat)

// nonAlphanumeric matches the characters which are ignored in a name recognised by
// requestedNameAttributes.
var nonAlphanumeric = regexp.MustCompile("[^A-Za-z0-9]+")

// The Canonicalizer prefix list MUST be empty. Various implementations
// (maybe ours?) do not appear to support non-empty prefix lists in XML C14N.
const canonicalizerPrefixList = ""

// errNoAssertion is returned when an assertion element or a response is to be made for an IdpAuthnRequest whose
// Assertion is not set, because no AssertionMaker was called for it.
var errNoAssertion = errors.New("the request has no assertion: call MakeAssertion first")

// errNoACSEndpoint is returned when a response is to be made for an IdpAuthnRequest whose ACSEndpoint is not set,
// typically because Validate was not called or failed.
var errNoACSEndpoint = errors.New("the request has no assertion consumer service endpoint: call Validate first")

var defaultResponseFormTemplate = template.Must(template.New("saml-post-form").Parse(xhtml.Head +
	`<form method="post" action="{{.URL}}" id="SAMLResponseForm"><div>` +
	`<input type="hidden" name="SAMLResponse" value="{{.SAMLResponse}}" />` +
	`{{if or .RelayState (not .Signature)}}<input type="hidden" name="RelayState" value="{{.RelayState}}" />{{end}}` +
	`{{if .Signature}}<input type="hidden" name="SigAlg" value="{{.SigAlg}}" />` +
	`<input type="hidden" name="Signature" value="{{.Signature}}" />{{end}}` +
	`<input id="SAMLSubmitButton" type="submit" value="Continue" /></div>` +
	`</form>` +
	`<script type="text/javascript">document.getElementById('SAMLSubmitButton').style.visibility='hidden';</script>` +
	`<script type="text/javascript">document.getElementById('SAMLResponseForm').submit();</script>` +
	xhtml.Foot))

var defaultLogoutRequestFormTemplate = template.Must(template.New("saml-logout-request-form").Parse(xhtml.Head +
	`<form method="post" action="{{.URL}}" id="SAMLRequestForm"><div>` +
	`<input type="hidden" name="SAMLRequest" value="{{.SAMLRequest}}" />` +
	`{{if or .RelayState (not .Signature)}}<input type="hidden" name="RelayState" value="{{.RelayState}}" />{{end}}` +
	`{{if .Signature}}<input type="hidden" name="SigAlg" value="{{.SigAlg}}" />` +
	`<input type="hidden" name="Signature" value="{{.Signature}}" />{{end}}` +
	`<input id="SAMLSubmitButton" type="submit" value="Continue" /></div>` +
	`</form>` +
	`<script type="text/javascript">document.getElementById('SAMLSubmitButton').style.visibility='hidden';</script>` +
	`<script type="text/javascript">document.getElementById('SAMLRequestForm').submit();</script>` +
	xhtml.Foot))

// ErrResponseNotBuilt is wrapped by an error of IdpAuthnRequest.WriteResponse that happened before
// anything was written, so the request can still be answered, such as with WriteErrorResponse. Any other
// error of WriteResponse may have happened after the body started.
var ErrResponseNotBuilt = errors.New("the response could not be built")

// ErrNoSession is returned by IdentityProvider.MakeIDPInitiatedResponse when it is given no session, as there is then no
// principal to make an assertion about.
var ErrNoSession = errors.New("there is no session to make an assertion for")

// oidExtensionKeyUsage is the identifier of the KeyUsage extension, from RFC 5280 §4.2.1.3.
var oidExtensionKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 15}

// DefaultMinimumRSAKeySize is the shortest RSA key, in bits, that DefaultEncryptionKeyEnforcer
// accepts unless its MinimumRSAKeySize is set. It follows NIST SP 800-131A, which disallows RSA keys
// shorter than 2048 bits for key transport.
const DefaultMinimumRSAKeySize = 2048

// MaximumRSAKeySize is the longest RSA key that is used, in bits, whether it is public or private, the key of this
// entity or of another, and in a certificate or a ds:KeyValue. Nothing is signed, verified, encrypted or decrypted with
// a longer one, and no option allows it. The cost of an operation with an RSA key grows with the square of its size,
// crypto/rsa has no limit of its own, and metadata can hold a key of millions of bits, with which a single operation
// takes seconds or more.
const MaximumRSAKeySize = rsakey.MaximumSize

// DefaultMinimumECKeySize is the size in bits of the smallest curve of an elliptic curve key that
// DefaultEncryptionKeyEnforcer accepts unless its MinimumECKeySize is set. It is that of P-256, the smallest curve
// that the SAML V2.0 Deployment Profile for Federation Interoperability allows (SDP-MD07).
const DefaultMinimumECKeySize = 256

// The signature methods that are negotiated with a service provider, for each type of key, and the digests. Those
// of SHA-1 are not among them: the Metadata Profile for Algorithm Support §2.6 warns that metadata can be used to
// step down to a weaker algorithm than the parties support, so a service provider is only signed for with SHA-1
// when the operator chose it, in the SignatureMethods of a SigningKey or in an IssuancePolicy.
var (
	negotiatedRSASignatureMethods = dsig.SignatureMethods(func(method dsig.SignatureMethod) bool {
		return method.PublicKeyAlgorithm == x509.RSA && method.Hash != crypto.SHA1
	})
	negotiatedECDSASignatureMethods = dsig.SignatureMethods(func(method dsig.SignatureMethod) bool {
		return method.PublicKeyAlgorithm == x509.ECDSA && method.Hash != crypto.SHA1
	})
	negotiatedDigestMethods = []string{
		dsig.SHA256DigestMethod,
		dsig.SHA384DigestMethod,
		dsig.SHA512DigestMethod,
	}
)

const (
	// artifactTypeCode is the type code of the one artifact format of SAML V2.0 (SAMLBind §3.6.4.2). No other
	// format may be used with the binding (errata E4).
	artifactTypeCode = 0x0004

	// artifactSize is the size of an artifact of that type before it is encoded: the type code, the endpoint
	// index, the SourceID and the MessageHandle.
	artifactSize = 2 + 2 + 20 + 20

	// artifactResolutionServiceIndex is the index of the one ArtifactResolutionService in the metadata of the
	// identity provider, and so the EndpointIndex of every artifact it issues (SAMLProf §5.5).
	artifactResolutionServiceIndex = 0

	// replayKindArtifact is the kind of the key an artifact has in the ArtifactStore and the ReplayStore.
	replayKindArtifact = "artifact"
)

// DefaultArtifactLifetime is how long an artifact can be resolved for when IdentityProviderConfig.ArtifactLifetime is
// not set. SAMLCore §3.5.3 asks for the shortest practical time: the service provider resolves the artifact
// while it handles the request that delivers it.
const DefaultArtifactLifetime = time.Minute

// DefaultMemoryArtifactStoreCapacity is the capacity of the MemoryArtifactStore an IdentityProvider uses when
// it has no ArtifactStore.
const DefaultMemoryArtifactStoreCapacity = 4096

// ErrArtifactStoreFull is returned by MemoryArtifactStore.SaveArtifact when the store holds its capacity of
// messages that have not expired. The response that was to be delivered by artifact is then not sent.
var ErrArtifactStoreFull = errors.New("the artifact store is full")

// DefaultMemoryArtifactStorePrincipalLimit is the PrincipalLimit of a MemoryArtifactStore that doesn't set one. A service
// provider resolves an artifact as soon as it is delivered, so no user has nearly as many waiting.
const DefaultMemoryArtifactStorePrincipalLimit = 64

// ErrArtifactPrincipalLimit is returned by MemoryArtifactStore.SaveArtifact when the store holds as many messages that have
// not expired as it allows for the principal, or without one. The response that was to be delivered by artifact is then not sent.
var ErrArtifactPrincipalLimit = errors.New("the artifact store holds as many messages as it allows for the principal")

// errNoArtifactStore is the error of a noArtifactStore.
var errNoArtifactStore = errors.New("the storage has no ArtifactStore")

var defaultArtifactFormTemplate = template.Must(template.New("saml-artifact-form").Parse(xhtml.Head +
	`<form method="post" action="{{.URL}}" id="SAMLArtifactForm"><div>` +
	`<input type="hidden" name="SAMLart" value="{{.SAMLart}}" />` +
	`{{if .RelayState}}<input type="hidden" name="RelayState" value="{{.RelayState}}" />{{end}}` +
	`<input id="SAMLSubmitButton" type="submit" value="Continue" /></div>` +
	`</form>` +
	`<script type="text/javascript">document.getElementById('SAMLSubmitButton').style.visibility='hidden';</script>` +
	`<script type="text/javascript">document.getElementById('SAMLArtifactForm').submit();</script>` +
	xhtml.Foot))

// The names of the attributes that the attribute bundles of the REFEDS entity categories hold, each with the
// NameFormat urn:oasis:names:tc:SAML:2.0:attrname-format:uri. DefaultAssertionMaker states those of the fields of
// a Session under these names, as attributes of the X.500/LDAP Attribute Profile which state x500:Encoding="LDAP"
// (X.500 profile §2.4). A session has no field for EduPersonTargetedIDAttributeName,
// EduPersonAssuranceAttributeName and SchacHomeOrganizationAttributeName, which are stated when
// Session.CustomAttributes holds an attribute with the name.
const (
	// DisplayNameAttributeName names displayName, which is Session.UserDisplayName.
	DisplayNameAttributeName = "urn:oid:2.16.840.1.113730.3.1.241"

	// GivenNameAttributeName names givenName, which is Session.UserGivenName.
	GivenNameAttributeName = "urn:oid:2.5.4.42"

	// SurnameAttributeName names sn, which is Session.UserSurname.
	SurnameAttributeName = "urn:oid:2.5.4.4"

	// MailAttributeName names mail, which is Session.UserEmail.
	MailAttributeName = "urn:oid:0.9.2342.19200300.100.1.3"

	// EduPersonPrincipalNameAttributeName names eduPersonPrincipalName, which is Session.EduPersonPrincipalName,
	// or else Session.UserEmail.
	EduPersonPrincipalNameAttributeName = "urn:oid:1.3.6.1.4.1.5923.1.1.1.6"

	// EduPersonTargetedIDAttributeName names eduPersonTargetedID, whose value is a persistent NameID.
	EduPersonTargetedIDAttributeName = "urn:oid:1.3.6.1.4.1.5923.1.1.1.10"

	// EduPersonScopedAffiliationAttributeName names eduPersonScopedAffiliation, which is
	// Session.UserScopedAffiliation.
	EduPersonScopedAffiliationAttributeName = "urn:oid:1.3.6.1.4.1.5923.1.1.1.9"

	// EduPersonAssuranceAttributeName names eduPersonAssurance, whose values are those of the REFEDS Assurance
	// Framework.
	EduPersonAssuranceAttributeName = "urn:oid:1.3.6.1.4.1.5923.1.1.1.11"

	// SchacHomeOrganizationAttributeName names schacHomeOrganization, the domain name of the organization of the
	// principal.
	SchacHomeOrganizationAttributeName = "urn:oid:1.3.6.1.4.1.25178.1.2.9"
)

const (
	// ecpNS is the namespace of the header blocks of the Enhanced Client or Proxy profile (SAMLProf §4.2.4).
	ecpNS = "urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp"

	// channelBindingNS is the namespace of the channel bindings extension, which ECP v2.0 uses.
	channelBindingNS = "urn:oasis:names:tc:SAML:protocol:ext:channel-binding"

	soapFaultStringAuthnRequest = "the request is not an acceptable authentication request"
)

// ecpUnderstoodHeaders are the header blocks that ServeECP accepts with mustUnderstand set. A cb:ChannelBindings
// block is understood only so that it is answered with the Response that ECP v2.0 §2.3.6.2 requires, in place of a
// MustUnderstand fault.
var ecpUnderstoodHeaders = []xml.Name{{Space: channelBindingNS, Local: "ChannelBindings"}}

const (
	algorithmRSAOAEPMGF1P = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
	algorithmRSAOAEP2009  = "http://www.w3.org/2009/xmlenc11#rsa-oaep"
	algorithmRSAPKCS1v15  = "http://www.w3.org/2001/04/xmlenc#rsa-1_5"
	algorithmECDHES       = "http://www.w3.org/2009/xmlenc11#ECDH-ES"
)

// mlkemAlgorithms are the identifiers of the key encapsulation of ML-KEM, which the identity provider encrypts to a
// service provider with that registered such a key.
var mlkemAlgorithms = []string{xmlenc.MLKEM768Algorithm, xmlenc.MLKEM1024Algorithm}

// oidMLKEM768 and oidMLKEM1024 identify an ML-KEM key in a SubjectPublicKeyInfo (RFC 9935 §3).
var (
	oidMLKEM768  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	oidMLKEM1024 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}
)

// keyWrapAlgorithms are the symmetric key wrap algorithms this identity provider can wrap the key of an assertion
// with when it agrees the key with ECDH-ES, in the default order of IdentityProviderConfig.KeyWrapMethods. XML
// Encryption 1.1 §5.1 requires every implementation to support AES Key Wrap with a 128-bit and a 256-bit key, and
// the 256-bit one is first, as it is the stronger.
var keyWrapAlgorithms = []xmlenc.KeyWrap{
	xmlenc.AES256KW,
	xmlenc.AES192KW,
	xmlenc.AES128KW,
}

// keyWrapIdentifiers are the identifiers of the symmetric key wrap algorithms of XML Encryption §5.6, XML
// Encryption 1.1 §5.7 and RFC 6931, including those this identity provider can't use. They tell which algorithms
// a service provider lists are key wrap algorithms, for the Metadata Profile for Algorithm Support §2.5.
var keyWrapIdentifiers = []string{
	"http://www.w3.org/2001/04/xmlenc#kw-tripledes",
	"http://www.w3.org/2001/04/xmlenc#kw-aes128",
	"http://www.w3.org/2001/04/xmlenc#kw-aes192",
	"http://www.w3.org/2001/04/xmlenc#kw-aes256",
	"http://www.w3.org/2009/xmlenc11#kw-aes-128-pad",
	"http://www.w3.org/2009/xmlenc11#kw-aes-192-pad",
	"http://www.w3.org/2009/xmlenc11#kw-aes-256-pad",
	"http://www.w3.org/2001/04/xmldsig-more#kw-camellia128",
	"http://www.w3.org/2001/04/xmldsig-more#kw-camellia192",
	"http://www.w3.org/2001/04/xmldsig-more#kw-camellia256",
	"http://www.w3.org/2007/05/xmldsig-more#kw-seed128",
}

// contentEncryptionCiphers are the block ciphers this identity provider can encrypt an assertion with, in the
// default order of IdentityProviderConfig.ContentEncryptionMethods. Those in GCM mode are first, as SAML2Int SDP-ALG01
// requires AES-128-GCM or AES-256-GCM to be used and CBC doesn't protect the integrity of what it encrypts
// (errata E93). AES-128-GCM is the first of them because XML Encryption 1.1 §5.1 requires every implementation
// to support it and leaves AES-256-GCM optional, so it is what a service provider which lists no algorithm is
// most likely to decrypt.
var contentEncryptionCiphers = []xmlenc.BlockCipher{
	xmlenc.AES128GCM,
	xmlenc.AES192GCM,
	xmlenc.AES256GCM,
	xmlenc.AES128CBC,
	xmlenc.AES192CBC,
	xmlenc.AES256CBC,
}

// keyTransportAlgorithms are the key transport algorithms this identity provider can encrypt the key of an
// assertion with, in the default order of IdentityProviderConfig.KeyTransportMethods. RSA-OAEP-MGF1P is first because
// XML Encryption §5.1 requires every implementation to support it, and it is the key transport algorithm of
// SAML2Int SDP-ALG01.
var keyTransportAlgorithms = []string{
	algorithmRSAOAEPMGF1P,
	algorithmRSAOAEP2009,
}

// legacyContentEncryptionCiphers are the block ciphers that a service provider only decrypts with if
// ServiceProviderConfig.ContentEncryptionMethods lists them, and that nothing is encrypted with.
var legacyContentEncryptionCiphers = []xmlenc.BlockCipher{
	xmlenc.TripleDES,
}

// legacyKeyTransportAlgorithms are the key transport algorithms that a service provider only decrypts with if
// ServiceProviderConfig.KeyTransportMethods lists them, and that nothing is encrypted with.
var legacyKeyTransportAlgorithms = []string{
	algorithmRSAPKCS1v15,
}

// keyTransportDigests are the digests this identity provider can use for RSA-OAEP, in the default order of
// IdentityProviderConfig.KeyTransportDigestMethods. SHA-1 is first because it is the default of XML Encryption §5.4.2,
// and so the digest a service provider which names none is certain to support, and the key transport digest of
// SAML2Int SDP-ALG01. SHA-384 has the identifier of RFC 9231 §2.1.3 and XML Signature 1.1, which implementations
// write, and that of XML Encryption 1.1 §5.8.3.
var keyTransportDigests = []keyTransportDigest{
	{method: xmlenc.SHA1, hash: crypto.SHA1, mgf: "http://www.w3.org/2009/xmlenc11#mgf1sha1"},
	{method: xmlenc.SHA256, hash: crypto.SHA256, mgf: "http://www.w3.org/2009/xmlenc11#mgf1sha256"},
	{method: xmlenc.SHA384, hash: crypto.SHA384, mgf: "http://www.w3.org/2009/xmlenc11#mgf1sha384", alternate: xmlenc.XMLEncSHA384},
	{method: xmlenc.SHA512, hash: crypto.SHA512, mgf: "http://www.w3.org/2009/xmlenc11#mgf1sha512"},
}

// legacyDigestIdentifiers are the identifiers which some implementations write for a digest in place of its
// standard one, which are accepted but never written.
var legacyDigestIdentifiers = map[string]string{
	xmlenc.LegacySHA256.Algorithm(): xmlenc.SHA256.Algorithm(),
	xmlenc.LegacySHA512.Algorithm(): xmlenc.SHA512.Algorithm(),
}

// contentEncryptionIdentifiers are the identifiers of the block encryption algorithms of XML Encryption §5.2,
// XML Encryption 1.1 §5.2 and RFC 6931, including those this identity provider can't use. They tell which
// algorithms a service provider lists are content encryption algorithms, as the Metadata Profile for Algorithm
// Support §2.5 has a metadata consumer choose from the algorithms of each type separately.
var contentEncryptionIdentifiers = []string{
	"http://www.w3.org/2001/04/xmlenc#tripledes-cbc",
	"http://www.w3.org/2001/04/xmlenc#aes128-cbc",
	"http://www.w3.org/2001/04/xmlenc#aes192-cbc",
	"http://www.w3.org/2001/04/xmlenc#aes256-cbc",
	"http://www.w3.org/2009/xmlenc11#aes128-gcm",
	"http://www.w3.org/2009/xmlenc11#aes192-gcm",
	"http://www.w3.org/2009/xmlenc11#aes256-gcm",
	"http://www.w3.org/2001/04/xmldsig-more#camellia128-cbc",
	"http://www.w3.org/2001/04/xmldsig-more#camellia192-cbc",
	"http://www.w3.org/2001/04/xmldsig-more#camellia256-cbc",
	"http://www.w3.org/2007/05/xmldsig-more#seed128-cbc",
}

// keyTransportIdentifiers are the identifiers of the key transport and key agreement algorithms of XML
// Encryption §5.4 and §5.5 and XML Encryption 1.1 §5.5 and §5.6, which the Metadata Profile for Algorithm Support
// §2.3 treats as one type, and the key encapsulation of draft-eastlake-rfc9231bis-xmlsec-uris-12 §3.6.9, including those
// this identity provider can't use.
var keyTransportIdentifiers = []string{
	algorithmRSAPKCS1v15,
	algorithmRSAOAEPMGF1P,
	algorithmRSAOAEP2009,
	"http://www.w3.org/2001/04/xmlenc#dh",
	"http://www.w3.org/2009/xmlenc11#dh-es",
	"http://www.w3.org/2009/xmlenc11#ECDH-ES",
	"http://www.w3.org/2026/08/xmldsig-more#ml-kem-512",
	xmlenc.MLKEM768Algorithm,
	xmlenc.MLKEM1024Algorithm,
}

const (
	// minimumEncryptionKeySize is the size in bits of the smallest RSA key that an entity publishes or accepts as
	// its own for encryption (SAML V2.0 Deployment Profile for Federation Interoperability
	// SDP-MD06).
	minimumEncryptionKeySize = 2048

	// maxDecryptionKeys is the most DecryptionKeys an entity can have. Each of them may cost a private
	// key operation for each EncryptedKey of a request, of which maxEncryptedKeys are tried.
	maxDecryptionKeys = 4
)

const (
	// SignResponseAndAssertion signs the Response and the Assertion in it. It is the default, and satisfies a
	// service provider which verifies either.
	SignResponseAndAssertion ResponseSigning = iota

	// SignAssertion signs the Assertion and leaves the Response unsigned, for a service provider that can't
	// process a signed Response. A Response without an assertion, which reports an error, is still signed, and so
	// is one that carries ResponseExtensions, which the signature of the assertion doesn't cover, and one whose
	// assertion is encrypted with a block cipher in CBC mode, unless Issuance.AllowUnsignedCBC is set.
	SignAssertion

	// SignResponse signs the Response, and the Assertion only if the metadata of the service provider sets
	// WantAssertionsSigned. That is what SAML2Int requires: SDP-IDP09, "successful responses MUST be directly
	// signed using a <ds:Signature> element within the <samlp:Response> element", and SDP-MD01, by which the
	// "optional signing of assertions via the WantAssertionsSigned flag" is taken from metadata alone.
	SignResponse
)

const (
	// NoSignatureKeyName sends no KeyName. It is the default.
	NoSignatureKeyName SignatureKeyName = iota

	// SignatureKeyNameKeyID sends the SigningKey.ID of the key, which must then not be empty.
	SignatureKeyNameKeyID

	// SignatureKeyNameCertificateSubject sends the subject of the certificate of the key, as the distinguished name
	// that [pkix.Name.String] writes, which follows RFC 2253, for a service provider such as AD FS that identifies a key
	// that way. The subject must then not be empty.
	SignatureKeyNameCertificateSubject
)

const (
	// EncryptAssertionWhenPossible encrypts the assertion for a service provider that has an encryption key, and
	// sends it in plaintext to one that has none. It is the default.
	EncryptAssertionWhenPossible AssertionEncryption = iota

	// RequireAssertionEncryption only issues an assertion encrypted. A service provider that has no encryption
	// key is then issued none, in place of an assertion in plaintext (SAML2Int SDP-IDP11). A Response that
	// reports an error has no assertion and is still sent.
	RequireAssertionEncryption

	// NoAssertionEncryption never encrypts the assertion as a whole, although the service provider has an
	// encryption key, for one that can't decrypt an EncryptedAssertion or that wants an assertion it can read with
	// only an EncryptedID or EncryptedAttribute elements in it. The assertion is still signed, after its parts are
	// encrypted (SAMLCore §6.2), and it is still not issued if a part must be encrypted and the encryption key of
	// the service provider is missing or can't be used. That key is not looked at, and the
	// EncryptionKeyEnforcer is not asked about it, when no part is encrypted.
	NoAssertionEncryption
)

// issuanceDigestMethods are the identifiers that Issuance.DigestMethod may have.
var issuanceDigestMethods = []string{
	"http://www.w3.org/2000/09/xmldsig#sha1",
	"http://www.w3.org/2001/04/xmlenc#sha256",
	"http://www.w3.org/2001/04/xmldsig-more#sha384",
	"http://www.w3.org/2001/04/xmlenc#sha512",
}

// ErrPartialLogout is returned by LogoutSessionProvider.TerminateSession when the session at the
// identity provider has ended, but other session participants are known to remain logged in. The
// service provider receives a Success status with a PartialLogout second-level status.
//
// It is also returned by ServiceProvider.ValidateLogoutResponseRequest, ValidateLogoutResponseForm and
// ValidateLogoutResponseRedirect for a valid response that has this status (SAMLCore §3.7.3.2).
var ErrPartialLogout = errors.New("other session participants were not logged out")

// ErrNotSessionParticipant is returned by IdpLogoutRequest.MatchesSession, wrapped, when the requesting service
// provider is not a participant of the session.
var ErrNotSessionParticipant = errors.New("the service provider is not a participant of the session")

// ErrCannotMatchSession is wrapped by the error of IdpLogoutRequest.MatchesSession when it can't tell whether the
// request names the session, because something it reads failed, such as the SessionParticipants of the session. It
// says nothing of whether the request names the session, and is answered as a failure of the identity provider.
var ErrCannotMatchSession = errors.New("cannot tell whether the logout request names the session")

// ErrNoLogoutResponse is the Reason of a participant of a parallel logout that had not answered when
// FinishParallelLogout was called.
var ErrNoLogoutResponse = errors.New("the service provider did not answer the logout request")

var (
	// frontChannelLogoutBindings are the bindings a LogoutRequest is sent on while the browser is at the identity
	// provider, in order of preference. A request on the SOAP binding is still sent without the browser.
	frontChannelLogoutBindings = []string{HTTPRedirectBinding, HTTPPostBinding, HTTPPostSimpleSignBinding, SOAPBinding}

	// backChannelLogoutBindings are the bindings a LogoutRequest is sent on without the browser.
	backChannelLogoutBindings = []string{SOAPBinding}
)

// ErrLogoutNotPropagated is wrapped by the error of StartLogout when the session at the identity provider was ended,
// but the logout could not begin, so no service provider was sent a LogoutRequest and each may still be logged in
// (SAMLProfiles §4.4). Nothing has been written to the response but headers, so the caller completes it.
var ErrLogoutNotPropagated = errors.New("the session was ended but the logout was not propagated to the service providers")

const (
	// LogoutOutcomePending means no result is known yet.
	LogoutOutcomePending LogoutOutcome = ""

	// LogoutOutcomeSuccess means the service provider reported that it ended the session.
	LogoutOutcomeSuccess LogoutOutcome = "success"

	// LogoutOutcomeFailed means the service provider reported a failure, or the request could not be completed.
	LogoutOutcomeFailed LogoutOutcome = "failed"

	// LogoutOutcomeSkipped means no LogoutRequest was sent to the service provider.
	LogoutOutcomeSkipped LogoutOutcome = "skipped"
)

// ErrLogoutStateConflict is wrapped by the error of LogoutStateProvider.SaveLogoutState when the stored state is not
// the revision that state follows, as another request has advanced, finished or abandoned the logout.
var ErrLogoutStateConflict = errors.New("the logout state was changed by another request")

// ErrIDPMetadataExpired is returned by a ServiceProvider for what can't be done because the validUntil of the metadata
// of the identity provider, or that of each IDPSSODescriptor in it, has passed. See
// ServiceProviderConfig.AllowExpiredIDPMetadata.
var ErrIDPMetadataExpired = errors.New("the metadata of the identity provider has expired")

// ErrServiceProviderMetadataExpired is the cause of the ErrUnknownServiceProvider of a message whose Issuer is a
// service provider that the ServiceProviderProvider has metadata for, but whose validUntil, or that of every
// SPSSODescriptor in it, has passed. That metadata is invalid and must not be used (SAMLMeta §4.3.2, errata E94),
// so the service provider is unknown to the other party, which is answered as one that isn't registered is: Requester
// with RequestDenied (SAMLCore §3.2.2.2). The cause is only for the application, such as its HTTPErrorHandler, which
// can tell with [errors.Is] that the registration is stale rather than missing. An error that wraps it also wraps
// [os.ErrNotExist], and a ServiceProviderProvider may return such an error for metadata that it knows has expired.
var ErrServiceProviderMetadataExpired = errors.New("the metadata of the service provider has expired")

// errNoIDPMetadata is returned for what can't be done without the metadata of the identity provider.
var errNoIDPMetadata = errors.New("ServiceProviderStore.IDPMetadata is not set")

// contactTypes are the values of the contactType of a ContactPerson (SAMLMeta §2.3.2.2).
var contactTypes = []string{"technical", "support", "administrative", "billing", "other"}

// maxSPProvidedIDLength is the longest NewID, in characters, that a service provider may register as its
// SPProvidedID. SAMLCore doesn't limit it; this is the limit that §8.3.7 puts on a persistent identifier, which
// it is carried beside in every NameID from then on.
const maxSPProvidedIDLength = 256

// minPersistentNameIDSecretLength is the shortest PersistentNameIDProvider.Secret, in bytes, which is the size of
// the output of the HMAC that it keys.
const minPersistentNameIDSecretLength = 32

// persistentNameIDLabel is the first field of what the secret authenticates to derive an identifier, which keeps
// the derivation apart from any other use of the secret.
const persistentNameIDLabel = "saml-persistent-nameid-v1"

// persistentNameIDEncoding encodes a derived identifier. Base32 has one case, so the identifier survives a service
// provider that compares or stores it without regard to case, and it only has characters that the uniqueID of a
// pairwise-id may have.
var persistentNameIDEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// ErrPersistentNameIDConflict is wrapped by the error of PersistentNameIDStore.SavePersistentNameID when the stored
// record is not the revision that record follows, as another request has changed it.
var ErrPersistentNameIDConflict = errors.New("the persistent NameID was changed by another request")

// maxPersistentNameIDAttempts is how often a change of a record is tried while other requests keep changing it.
const maxPersistentNameIDAttempts = 5

// ErrSessionParticipantsClosed may be returned by SessionParticipantProvider.AddSessionParticipant for a session whose
// participants were closed by CloseSessionParticipants.
var ErrSessionParticipantsClosed = errors.New("the session is being logged out and takes no more participants")

// samlAssertionNS is the namespace of SAML assertions and their content.
const samlAssertionNS = "urn:oasis:names:tc:SAML:2.0:assertion"

// The local names of the requests of the assertion query and request protocol (SAMLCore §3.3) that are served.
const (
	attributeQueryMessage     = "AttributeQuery"
	authnQueryMessage         = "AuthnQuery"
	assertionIDRequestMessage = "AssertionIDRequest"
)

// The kinds of request of the assertion query and request protocol (SAMLCore §3.3) that a service provider sends.
var (
	attributeQueryKind = &queryKind{
		message:     attributeQueryMessage,
		service:     "AttributeService",
		description: "attribute query",
		action:      "query attributes",
		failure:     ErrAttributeQuery,
	}

	authnQueryKind = &queryKind{
		message:     authnQueryMessage,
		service:     "AuthnQueryService",
		description: "authentication query",
		action:      "query authentications",
		failure:     ErrAuthnQuery,
	}

	assertionIDRequestKind = &queryKind{
		message:     assertionIDRequestMessage,
		service:     "AssertionIDRequestService",
		description: "assertion ID request",
		action:      "request assertions",
		failure:     ErrAssertionIDRequest,
	}
)

// maxAssertionIDRefs is the most assertions that one AssertionIDRequest may ask for. Each one is looked up and
// encrypted, so this bounds the work of one request.
const maxAssertionIDRefs = 32

// assertionURIContentType is the MIME type of an assertion on the SAML URI binding (SAMLBind §3.7.4).
const assertionURIContentType = "application/samlassertion+xml"

// ErrReplayStoreFull is returned by MemoryReplayStore.Consume when the store holds its capacity of keys that
// have not yet expired. The identity provider and the service provider treat it like any other failure of the store,
// and refuse the message.
var ErrReplayStoreFull = errors.New("the replay store is full")

// DefaultMemoryReplayStoreCapacity is the capacity of the MemoryReplayStore that an IdentityProvider or a
// ServiceProvider uses when it has no ReplayStore. Each key takes roughly 250 bytes, so a full store takes roughly 16 MB.
const DefaultMemoryReplayStoreCapacity = 65536

// ErrReplayPrincipalLimit is returned by MemoryReplayStore.ConsumeForPrincipal when the store holds as many keys that have
// not yet expired as it allows for the principal. The identity provider treats it like any other failure of the store, and
// refuses the message.
var ErrReplayPrincipalLimit = errors.New("the replay store holds as many keys as it allows for the principal")

// DefaultMemoryReplayStorePrincipalLimit is the PrincipalLimit of a MemoryReplayStore that doesn't set one. A key of an
// AuthnRequest is held for up to ten and a half minutes with the default MaxIssueDelay and MaxClockSkew, in which no user
// logs in to nearly as many service providers, and it takes hundreds of users to fill a store of the default capacity.
const DefaultMemoryReplayStorePrincipalLimit = 256

// ErrReplayServiceProviderLimit is returned by MemoryReplayStore.ConsumeForServiceProvider when the store holds as many
// keys that have not yet expired as it allows for the service provider. The identity provider treats it like any other
// failure of the store, and refuses the message.
var ErrReplayServiceProviderLimit = errors.New("the replay store holds as many keys as it allows for the service provider")

const (
	// replayPrincipalPrefix is the prefix of what a PrincipalReplayStore knows a principal by.
	replayPrincipalPrefix = "principal"

	// replayServiceProviderPrefix is the prefix of what a ServiceProviderReplayStore knows a service provider by.
	replayServiceProviderPrefix = "serviceprovider"
)

// The kinds of value which a provider records in its ReplayStore, each the prefix of a key. The service provider
// only records an assertion and an artifact, whose kind is replayKindArtifact.
const (
	replayKindAssertion = "assertion"

	replayKindAuthnRequest       = "authnrequest"
	replayKindLogoutRequest      = "logoutrequest"
	replayKindAttributeQuery     = "attributequery"
	replayKindAuthnQuery         = "authnquery"
	replayKindAssertionIDRequest = "assertionidrequest"

	replayKindManageNameIDRequest  = "managenameidrequest"
	replayKindNameIDMappingRequest = "nameidmappingrequest"
)

// defaultStoreMu is held while a default store is made. It is not a field of the provider, which may be copied.
var defaultStoreMu sync.Mutex

// defaultSignatureMethods are the signature algorithms the identity provider accepts on what it receives when
// IdentityProviderConfig.SignatureMethods is empty: all that it can verify but those of SHA-1.
var defaultSignatureMethods = slices.Concat(negotiatedRSASignatureMethods, negotiatedECDSASignatureMethods)

// defaultDigestMethods are the digest algorithms the identity provider accepts in the signature of what it
// receives when IdentityProviderConfig.DigestMethods is empty: all that it can verify but SHA-1.
var defaultDigestMethods = []string{
	dsig.SHA256DigestMethod,
	dsig.SHA384DigestMethod,
	dsig.SHA512DigestMethod,
}

// sha1SignatureMethods and sha1DigestMethods can be verified, and are only accepted when they are listed.
var (
	sha1SignatureMethods = dsig.SignatureMethods(func(method dsig.SignatureMethod) bool { return method.Hash == crypto.SHA1 })
	sha1DigestMethods    = []string{dsig.SHA1DigestMethod}
)

// mldsaSignatureMethods can be verified, and are only accepted when they are listed or from a service provider whose
// metadata has such a key.
var mldsaSignatureMethods = dsig.SignatureMethods(func(method dsig.SignatureMethod) bool { return method.PublicKeyAlgorithm == x509.MLDSA })

// supportedSignatureMethods and supportedDigestMethods are every algorithm that can be verified, which a list
// that is configured may name.
var (
	supportedSignatureMethods = slices.Concat(defaultSignatureMethods, sha1SignatureMethods, mldsaSignatureMethods)
	supportedDigestMethods    = slices.Concat(defaultDigestMethods, sha1DigestMethods)
)

// rsaSignatureMethods and ecdsaSignatureMethods are every signature method that each type of key can sign with. Those
// of SHA-1 are only used when they are chosen.
var (
	rsaSignatureMethods   = slices.Concat(negotiatedRSASignatureMethods, []string{dsig.RSASHA1SignatureMethod})
	ecdsaSignatureMethods = slices.Concat(negotiatedECDSASignatureMethods, []string{dsig.ECDSASHA1SignatureMethod})
)

const (
	soapEnvelopeNS     = "http://schemas.xmlsoap.org/soap/envelope/"
	soapActorNext      = "http://schemas.xmlsoap.org/soap/actor/next"
	soapMaxMessageSize = 64 << 10
	soapActionSAML     = "http://www.oasis-open.org/committees/security"
)

const (
	soapFaultStringEnvelope       = "the request is not a SOAP 1.1 envelope"
	soapFaultStringMustUnderstand = "a header block that must be understood is not"
	soapFaultStringProcessing     = "the request could not be processed"
)

var (
	errSOAPNotXML         = errors.New("the message is not well-formed XML")
	errSOAPNotEnvelope    = errors.New("the root element is not a SOAP 1.1 Envelope")
	errSOAPHeaderNotFirst = errors.New("the Header is not the first element of the envelope")
	errSOAPBody           = errors.New("the envelope does not have exactly one Body")
	errSOAPFault          = errors.New("the answer is a SOAP Fault")
	errSOAPBodyChildren   = errors.New("the Body does not have exactly one child element")
	errSOAPContentType    = errors.New("the content type is not text/xml")
	errSOAPReadFailed     = errors.New("the request body could not be read")
	errSOAPMustUnderstand = errors.New("a header block that must be understood is not")
	errSOAPSerialize      = errors.New("the message could not be serialized")
)

// samlProtocolNS is the namespace of the SAML protocol messages.
const samlProtocolNS = "urn:oasis:names:tc:SAML:2.0:protocol"

// defaultHTTPClientTimeout is the timeout of the client that httpClient returns when HTTPClient is not set.
const defaultHTTPClientTimeout = 10 * time.Second

// SubjectIDAttributeName and PairwiseIDAttributeName are the names of the attributes of the SAML V2.0 Subject
// Identifier Attributes Profile, whose NameFormat is urn:oasis:names:tc:SAML:2.0:attrname-format:uri. Both have
// one value, of the form uniqueID@scope, which is compared without regard to case. A subject-id is the same for
// every service provider, and a pairwise-id is an opaque one that differs for each.
const (
	SubjectIDAttributeName  = "urn:oasis:names:tc:SAML:attribute:subject-id"
	PairwiseIDAttributeName = "urn:oasis:names:tc:SAML:attribute:pairwise-id"
)

// subjectIdentifier and subjectIdentifierScope are the syntax that the profile gives the value of both attributes
// and its scope: a uniqueID of 1 to 127 ASCII letters, digits, "=" and "-", then "@", then a scope of 1 to 127 ASCII
// letters, digits, "-" and ".", each of which starts with a letter or a digit. \z rather than $ is the end of the
// value, which a trailing newline is not part of.
var (
	subjectIdentifier      = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9=-]{0,126}@[A-Za-z0-9][A-Za-z0-9.-]{0,126}\z`)
	subjectIdentifierScope = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9.-]{0,126}\z`)
)

const (
	// MessageReceived is a message that a service provider sent to the identity provider.
	MessageReceived MessageDirection = "received"

	// MessageSent is a message that the identity provider sent to a service provider.
	MessageSent MessageDirection = "sent"
)

// HTTPPostBinding is the official URN for the HTTP-POST binding (transport).
const HTTPPostBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"

// HTTPRedirectBinding is the official URN for the HTTP-Redirect binding (transport).
const HTTPRedirectBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"

// HTTPPostSimpleSignBinding is the URN for the HTTP-POST-SimpleSign binding, which is that of HTTP-POST with a signature
// over the octets of the message, in place of one in its XML or in addition to it.
const HTTPPostSimpleSignBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST-SimpleSign"

// HTTPArtifactBinding is the official URN for the HTTP-Artifact binding (transport).
const HTTPArtifactBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact"

// SOAPBinding is the official URN for the SOAP binding (transport).
const SOAPBinding = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP"

// URIBinding is the official URN for the SAML URI binding, by which an assertion is fetched by its ID.
const URIBinding = "urn:oasis:names:tc:SAML:2.0:bindings:URI"

// PAOSBinding is the official URN for the reverse SOAP (PAOS) binding, which a service provider receives the Response
// of the Enhanced Client or Proxy profile on.
const PAOSBinding = "urn:oasis:names:tc:SAML:2.0:bindings:PAOS"

// SOAPBindingV1 is the URN for the SOAP binding in SAML 1.0.
const SOAPBindingV1 = "urn:oasis:names:tc:SAML:1.0:bindings:SOAP-binding"

// Metadata as been renamed to EntityDescriptor
//
// This change was made to be consistent with the rest of the API which uses names
// from the SAML specification for types.
//
// This is a tombstone to help you discover this fact. You should update references
// to saml.Metadata to be saml.EntityDescriptor.
var Metadata = struct{}{}

// The names of the entity attributes that federations use, each with the NameFormat
// urn:oasis:names:tc:SAML:2.0:attrname-format:uri.
const (
	// EntityCategoryAttributeName names the categories that an entity belongs to, which its registrar vouches for.
	EntityCategoryAttributeName = "http://macedir.org/entity-category"

	// EntityCategorySupportAttributeName names the categories that an entity supports: an identity provider
	// lists a category here when it releases the attributes of the category to the service providers in it.
	EntityCategorySupportAttributeName = "http://macedir.org/entity-category-support"

	// AssuranceCertificationAttributeName names the certifications that an entity has, such as
	// AssuranceCertificationSIRTFI (SAML V2.0 Identity Assurance Profiles §3).
	AssuranceCertificationAttributeName = "urn:oasis:names:tc:SAML:attribute:assurance-certification"

	// SubjectIDRequirementAttributeName names the subject identifier that a service provider requires. See
	// EntityDescriptor.SubjectIDRequirement.
	SubjectIDRequirementAttributeName = "urn:oasis:names:tc:SAML:profiles:subject-id:req"
)

// Values of the entity attributes that federations use.
const (
	// EntityCategoryResearchAndScholarship is the REFEDS Research and Scholarship category.
	EntityCategoryResearchAndScholarship = "http://refeds.org/category/research-and-scholarship"

	// EntityCategoryCodeOfConductV1 is the GÉANT Data Protection Code of Conduct, version 1.
	EntityCategoryCodeOfConductV1 = "http://www.geant.net/uri/dataprotection-code-of-conduct/v1"

	// EntityCategoryCodeOfConductV2 is the REFEDS Data Protection Code of Conduct, version 2.
	EntityCategoryCodeOfConductV2 = "https://refeds.org/category/code-of-conduct/v2"

	// EntityCategoryAnonymous, EntityCategoryPseudonymous and EntityCategoryPersonalized are the REFEDS access
	// categories.
	EntityCategoryAnonymous    = "https://refeds.org/category/anonymous"
	EntityCategoryPseudonymous = "https://refeds.org/category/pseudonymous"
	EntityCategoryPersonalized = "https://refeds.org/category/personalized"

	// AssuranceCertificationSIRTFI is the REFEDS Security Incident Response Trust Framework for Federated
	// Identity, a value of AssuranceCertificationAttributeName.
	AssuranceCertificationSIRTFI = "https://refeds.org/sirtfi"
)

const (
	// SubjectIDRequirementUnspecified is that of a service provider which doesn't signal a requirement, or
	// doesn't signal exactly one that the profile defines. SAML2Int (SDP-IDP17) then leaves the identity provider
	// free to state either attribute, both or neither.
	SubjectIDRequirementUnspecified SubjectIDRequirement = ""

	// SubjectIDRequirementSubjectID requires the subject-id attribute.
	SubjectIDRequirementSubjectID SubjectIDRequirement = "subject-id"

	// SubjectIDRequirementPairwiseID requires the pairwise-id attribute.
	SubjectIDRequirementPairwiseID SubjectIDRequirement = "pairwise-id"

	// SubjectIDRequirementNone requires neither attribute.
	SubjectIDRequirementNone SubjectIDRequirement = "none"

	// SubjectIDRequirementAny requires either attribute, whichever the identity provider chooses.
	SubjectIDRequirementAny SubjectIDRequirement = "any"
)

// The namespaces of the metadata extensions that are modelled, and the prefixes they are marshalled with, which are
// those their specifications use.
const (
	mduiNamespace   = "urn:oasis:names:tc:SAML:metadata:ui"
	mdattrNamespace = "urn:oasis:names:tc:SAML:metadata:attribute"
	mdrpiNamespace  = "urn:oasis:names:tc:SAML:metadata:rpi"
	shibmdNamespace = "urn:mace:shibboleth:metadata:1.0"
	samlNamespace   = "urn:oasis:names:tc:SAML:2.0:assertion"
	xsNamespace     = "http://www.w3.org/2001/XMLSchema"
	xsiNamespace    = "http://www.w3.org/2001/XMLSchema-instance"
	xmlNamespace    = "http://www.w3.org/XML/1998/namespace"
	refedsNamespace = "http://refeds.org/metadata"
	algNamespace    = "urn:oasis:names:tc:SAML:metadata:algsupport"
)

// REFEDSSecurityContactType is the ContactPerson.REFEDSContactType of the security contact that the REFEDS Security
// Contact Metadata Extension defines, and Sirtfi requires. Its ContactType is other.
const REFEDSSecurityContactType = "http://refeds.org/metadata/contactType/security"

// metadataNamespace is the namespace of the elements of SAML metadata.
const metadataNamespace = "urn:oasis:names:tc:SAML:2.0:metadata"

// The operations. An identity provider reports one event of these kinds for each request that it has finished
// with: OutcomeSuccess when it was answered as asked, OutcomeFailure with the error otherwise, and
// OutcomeWarning when it was answered with less than was asked, as a partial logout is. A request that is
// handed to the SessionProvider, such as to show a login form, is not finished and reports nothing.
const (
	// EventSSO is an AuthnRequest at ServeSSO.
	EventSSO EventKind = "sso"

	// EventIDPInitiatedSSO is a response without a request, from ServeIDPInitiated.
	EventIDPInitiatedSSO EventKind = "idp_initiated_sso"

	// EventECP is an AuthnRequest at ServeECP.
	EventECP EventKind = "ecp"

	// EventLogout is a LogoutRequest of a service provider, at ServeSLO or ServeSOAPLogout, and a logout that
	// the identity provider started with StartLogout, once it has ended.
	EventLogout EventKind = "logout"

	// EventLogoutPropagation is the logout of one session participant during a logout: its LogoutResponse at
	// ServeSLO, or the exchange with it over SOAP. The ServiceProvider is the participant.
	EventLogoutPropagation EventKind = "logout_propagation"

	// EventArtifactResolve is an ArtifactResolve at ServeArtifactResolution. An artifact that is not resolved is
	// answered with success and no message, and is reported as OutcomeWarning with the reason.
	EventArtifactResolve EventKind = "artifact_resolve"

	// EventAttributeQuery is an AttributeQuery at ServeAttributeQuery.
	EventAttributeQuery EventKind = "attribute_query"

	// EventAuthnQuery is an AuthnQuery at ServeAuthnQuery.
	EventAuthnQuery EventKind = "authn_query"

	// EventAssertionIDRequest is an AssertionIDRequest at ServeAssertionIDRequest.
	EventAssertionIDRequest EventKind = "assertion_id_request"

	// EventAssertionURI is a request for an assertion by its ID at ServeAssertionURI, on the SAML URI binding.
	EventAssertionURI EventKind = "assertion_uri"

	// EventNameIDManagement is a ManageNameIDRequest at ServeManageNameID or ServeSOAPManageNameID.
	EventNameIDManagement EventKind = "name_id_management"

	// EventNameIDMapping is a NameIDMappingRequest at ServeNameIDMapping.
	EventNameIDMapping EventKind = "name_id_mapping"

	// EventMetadata is a request for the metadata of the identity provider at ServeMetadata, which is only
	// reported when it fails.
	EventMetadata EventKind = "metadata"

	// EventMetadataRefresh is a refresh of a source of a ServiceProviderMetadataResolver or of an
	// IdentityProviderMetadataResolver, or a request of a ServiceProviderMetadataQuery, which is only reported when it fails.
	EventMetadataRefresh EventKind = "metadata_refresh"
)

// ErrOperationPanicked is the Err of the OperationResult of an operation that panicked. The panic is not recovered, so it is
// never returned.
var ErrOperationPanicked = errors.New("the operation panicked")

// The things that go wrong within an operation without failing it. They are reported with OutcomeWarning.
const (
	// EventAlgorithmFallback is a signature or an encryption for which no algorithm was negotiated with the
	// service provider, so that a default was used.
	EventAlgorithmFallback EventKind = "algorithm_fallback"

	// EventSessionTermination is a session that the SessionProvider could not end during a logout.
	EventSessionTermination EventKind = "session_termination"

	// EventAttributeRelease is an attribute, or a subject identifier, that was left out of an assertion.
	EventAttributeRelease EventKind = "attribute_release"

	// EventPrincipalUnidentified is a request whose principal could not be identified, such as one with an
	// EncryptedID that can't be decrypted, which is answered like one that names nobody.
	EventPrincipalUnidentified EventKind = "principal_unidentified"

	// EventStore is a failure to save or delete something that the operation could do without: a stored
	// artifact or assertion, the state of a logout, or what a provider knows of a NameID.
	EventStore EventKind = "store"

	// EventMetadataExpired is a service provider whose metadata the ServiceProviderProvider returned although
	// it has expired, which is then unknown.
	EventMetadataExpired EventKind = "metadata_expired"

	// EventMetadataMismatch is a service provider for which the ServiceProviderProvider returned the metadata of
	// an entity with another entity ID, which is then unknown.
	EventMetadataMismatch EventKind = "metadata_mismatch"

	// EventStatusDetail is a child of the StatusDetail of an error that was left out of the response, as
	// StatusError.WithStatusDetail describes.
	EventStatusDetail EventKind = "status_detail"

	// EventLogoutContext is a service provider that started a logout which could not be answered in the context
	// that IdentityProviderConfig.LogoutContext derives for it, as the identity provider has another entity ID
	// there than the one it asked, and which is answered in the context of the request instead.
	EventLogoutContext EventKind = "logout_context"
)

const (
	// OutcomeSuccess is an operation that did what was asked.
	OutcomeSuccess Outcome = "success"

	// OutcomeWarning is an operation that did less than was asked, or something that went wrong without
	// failing an operation.
	OutcomeWarning Outcome = "warning"

	// OutcomeFailure is an operation that failed.
	OutcomeFailure Outcome = "failure"
)

// MaxRelayStateLength is the length in bytes that a RelayState must not exceed (SAMLBind §3.4.3, §3.5.3, §3.6.3.1).
const MaxRelayStateLength = 80

// ErrRelayStateTooLong is matched by the error for a message that would be sent with a RelayState that is longer than
// MaxRelayStateLength. See ServiceProviderConfig.AllowLongRelayState and IdentityProviderConfig.AllowLongRelayState.
var ErrRelayStateTooLong = errors.New("saml: the RelayState is too long")

// The values of RequestedAuthnContext.Comparison, from SAMLCore §3.3.2.2.1. An empty Comparison
// means AuthnContextComparisonExact.
const (
	AuthnContextComparisonExact   = "exact"
	AuthnContextComparisonMinimum = "minimum"
	AuthnContextComparisonMaximum = "maximum"
	AuthnContextComparisonBetter  = "better"
)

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

// The attribute name formats of SAMLCore §8.2: unspecified (§8.2.1), uri (§8.2.2) and basic (§8.2.3).
const (
	AttributeNameFormatUnspecified = "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified"
	AttributeNameFormatURI         = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"
	AttributeNameFormatBasic       = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
)

// X500AttributeNamespace is the namespace of the XML attributes of the SAML V2.0 X.500/LDAP Attribute Profile, which
// is the one of its x500:Encoding attribute (X.500 profile §2.4).
const X500AttributeNamespace = "urn:oasis:names:tc:SAML:2.0:profiles:attribute:X500"

// X500EncodingLDAP is the value of x500:Encoding which states that the values of an attribute are encoded as LDAP
// does (X.500 profile §2.4).
const X500EncodingLDAP = "LDAP"

// The authentication context classes of SAMLAuthnCxt §3.4, for Session.AuthnContextClassRef,
// RequestedAuthnContext.AuthnContextClassRefs and DefaultAuthnContextEnforcer.Strength. The specification gives
// them no order of strength.
//
//nolint:gosec // G101: these are URIs of authentication context classes, not credentials.
const (
	// AuthnContextClassInternetProtocol is the authentication context class of SAMLAuthnCxt §3.4.1.
	AuthnContextClassInternetProtocol = "urn:oasis:names:tc:SAML:2.0:ac:classes:InternetProtocol"

	// AuthnContextClassInternetProtocolPassword is the authentication context class of SAMLAuthnCxt §3.4.2.
	AuthnContextClassInternetProtocolPassword = "urn:oasis:names:tc:SAML:2.0:ac:classes:InternetProtocolPassword"

	// AuthnContextClassKerberos is the authentication context class of SAMLAuthnCxt §3.4.3.
	AuthnContextClassKerberos = "urn:oasis:names:tc:SAML:2.0:ac:classes:Kerberos"

	// AuthnContextClassMobileOneFactorUnregistered is the authentication context class of SAMLAuthnCxt §3.4.4.
	AuthnContextClassMobileOneFactorUnregistered = "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileOneFactorUnregistered"

	// AuthnContextClassMobileTwoFactorUnregistered is the authentication context class of SAMLAuthnCxt §3.4.5.
	AuthnContextClassMobileTwoFactorUnregistered = "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorUnregistered"

	// AuthnContextClassMobileOneFactorContract is the authentication context class of SAMLAuthnCxt §3.4.6.
	AuthnContextClassMobileOneFactorContract = "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileOneFactorContract"

	// AuthnContextClassMobileTwoFactorContract is the authentication context class of SAMLAuthnCxt §3.4.7.
	AuthnContextClassMobileTwoFactorContract = "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract"

	// AuthnContextClassPassword is the authentication context class of SAMLAuthnCxt §3.4.8.
	AuthnContextClassPassword = "urn:oasis:names:tc:SAML:2.0:ac:classes:Password"

	// AuthnContextClassPasswordProtectedTransport is the authentication context class of SAMLAuthnCxt §3.4.9.
	AuthnContextClassPasswordProtectedTransport = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"

	// AuthnContextClassPreviousSession is the authentication context class of SAMLAuthnCxt §3.4.10.
	AuthnContextClassPreviousSession = "urn:oasis:names:tc:SAML:2.0:ac:classes:PreviousSession"

	// AuthnContextClassX509 is the authentication context class of SAMLAuthnCxt §3.4.11.
	AuthnContextClassX509 = "urn:oasis:names:tc:SAML:2.0:ac:classes:X509"

	// AuthnContextClassPGP is the authentication context class of SAMLAuthnCxt §3.4.12.
	AuthnContextClassPGP = "urn:oasis:names:tc:SAML:2.0:ac:classes:PGP"

	// AuthnContextClassSPKI is the authentication context class of SAMLAuthnCxt §3.4.13.
	AuthnContextClassSPKI = "urn:oasis:names:tc:SAML:2.0:ac:classes:SPKI"

	// AuthnContextClassXMLDSig is the authentication context class of SAMLAuthnCxt §3.4.14.
	AuthnContextClassXMLDSig = "urn:oasis:names:tc:SAML:2.0:ac:classes:XMLDSig"

	// AuthnContextClassSmartcard is the authentication context class of SAMLAuthnCxt §3.4.15.
	AuthnContextClassSmartcard = "urn:oasis:names:tc:SAML:2.0:ac:classes:Smartcard"

	// AuthnContextClassSmartcardPKI is the authentication context class of SAMLAuthnCxt §3.4.16.
	AuthnContextClassSmartcardPKI = "urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI"

	// AuthnContextClassSoftwarePKI is the authentication context class of SAMLAuthnCxt §3.4.17.
	AuthnContextClassSoftwarePKI = "urn:oasis:names:tc:SAML:2.0:ac:classes:SoftwarePKI"

	// AuthnContextClassTelephony is the authentication context class of SAMLAuthnCxt §3.4.18.
	AuthnContextClassTelephony = "urn:oasis:names:tc:SAML:2.0:ac:classes:Telephony"

	// AuthnContextClassNomadTelephony is the authentication context class of SAMLAuthnCxt §3.4.19.
	AuthnContextClassNomadTelephony = "urn:oasis:names:tc:SAML:2.0:ac:classes:NomadTelephony"

	// AuthnContextClassPersonalTelephony is the authentication context class of SAMLAuthnCxt §3.4.20. The schema
	// listing of that section spells the class PersonalizedTelephony.
	AuthnContextClassPersonalTelephony = "urn:oasis:names:tc:SAML:2.0:ac:classes:PersonalTelephony"

	// AuthnContextClassAuthenticatedTelephony is the authentication context class of SAMLAuthnCxt §3.4.21.
	AuthnContextClassAuthenticatedTelephony = "urn:oasis:names:tc:SAML:2.0:ac:classes:AuthenticatedTelephony"

	// AuthnContextClassSecureRemotePassword is the authentication context class of SAMLAuthnCxt §3.4.22.
	AuthnContextClassSecureRemotePassword = "urn:oasis:names:tc:SAML:2.0:ac:classes:SecureRemotePassword"

	// AuthnContextClassTLSClient is the authentication context class of SAMLAuthnCxt §3.4.23.
	AuthnContextClassTLSClient = "urn:oasis:names:tc:SAML:2.0:ac:classes:TLSClient"

	// AuthnContextClassTimeSyncToken is the authentication context class of SAMLAuthnCxt §3.4.24.
	AuthnContextClassTimeSyncToken = "urn:oasis:names:tc:SAML:2.0:ac:classes:TimeSyncToken"

	// AuthnContextClassUnspecified is the authentication context class of SAMLAuthnCxt §3.4.25.
	AuthnContextClassUnspecified = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified"
)

// attributeExtNamespace is the namespace of the XML attributes of the SAML V2.0 Attribute Extensions, and
// attributeExtPrefix the prefix they are marshalled with, which is the one their specification uses.
const (
	attributeExtNamespace = "urn:oasis:names:tc:SAML:attribute:ext"
	attributeExtPrefix    = "ext"
)

// nameStartChars are the NameStartChar of XML 1.0 §2.3, but for the colon.
var nameStartChars = &unicode.RangeTable{
	R16: []unicode.Range16{
		{Lo: 'A', Hi: 'Z', Stride: 1},
		{Lo: '_', Hi: '_', Stride: 1},
		{Lo: 'a', Hi: 'z', Stride: 1},
		{Lo: 0xC0, Hi: 0xD6, Stride: 1},
		{Lo: 0xD8, Hi: 0xF6, Stride: 1},
		{Lo: 0xF8, Hi: 0x2FF, Stride: 1},
		{Lo: 0x370, Hi: 0x37D, Stride: 1},
		{Lo: 0x37F, Hi: 0x1FFF, Stride: 1},
		{Lo: 0x200C, Hi: 0x200D, Stride: 1},
		{Lo: 0x2070, Hi: 0x218F, Stride: 1},
		{Lo: 0x2C00, Hi: 0x2FEF, Stride: 1},
		{Lo: 0x3001, Hi: 0xD7FF, Stride: 1},
		{Lo: 0xF900, Hi: 0xFDCF, Stride: 1},
		{Lo: 0xFDF0, Hi: 0xFFFD, Stride: 1},
	},
	R32: []unicode.Range32{
		{Lo: 0x10000, Hi: 0xEFFFF, Stride: 1},
	},
}

// Name ID formats.
const (
	UnspecifiedNameIDFormat  NameIDFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
	TransientNameIDFormat    NameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
	EmailAddressNameIDFormat NameIDFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	PersistentNameIDFormat   NameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
	EntityNameIDFormat       NameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"
)

// DefaultMaxIssueDelay is the MaxIssueDelay of an IdentityProvider or a ServiceProvider that doesn't set one.
const DefaultMaxIssueDelay = 90 * time.Second

// DefaultValidDuration is how long we assert that the SP metadata is valid.
const DefaultValidDuration = time.Hour * 24 * 2

// DefaultCacheDuration is how long we ask the IDP to cache the SP metadata.
const DefaultCacheDuration = time.Hour * 24 * 1

const (
	signatureRequired signatureRequirement = iota
	signatureNotRequired

	// signatureOfBinding is that the signature of the binding has verified, and covers the whole Response as one of its
	// own does.
	signatureOfBinding
)

// errSignatureElementNotPresent is returned by verifySignature, as it is, for an element without a signature.
var errSignatureElementNotPresent = responseFailure(ErrSignatureRequired, errors.New("signature element not present"))

// logoutResponseFormPolicy is the Content-Security-Policy of the page that posts a LogoutResponse. The hash is that of
// the script of the form that ServiceProvider.PostForm returns.
const logoutResponseFormPolicy = "default-src 'none'; script-src 'sha256-ae3F9sw3MnGNUqmT+7gdyojm/I6ukOUOr9mHRkJJvCU='"

// The defaults of a ServiceProviderMetadataQuery, where they differ from those of a ServiceProviderMetadataResolver.
const (
	// DefaultMetadataQueryRetryInterval is the time until a service provider is asked for again after it was not
	// found or the request failed.
	DefaultMetadataQueryRetryInterval = time.Minute

	// DefaultMetadataQueryFetchTimeout is the time the responder has to answer a request in full, which a user may be
	// waiting for.
	DefaultMetadataQueryFetchTimeout = 10 * time.Second

	// DefaultMetadataQueryMaxSize is the size of the largest answer that is read, which is the metadata of one entity.
	DefaultMetadataQueryMaxSize int64 = 4 << 20

	// DefaultMetadataQueryMaxEntities is the number of service providers that are kept.
	DefaultMetadataQueryMaxEntities = 1000

	// DefaultMetadataQueryMaxRequests is the number of requests that are made at the same time.
	DefaultMetadataQueryMaxRequests = 10
)

// metadataQueryAccept is the media type that the SAML profile of the Metadata Query Protocol §2.1 has a request ask for.
const metadataQueryAccept = "application/samlmetadata+xml"

// maxServiceProviderIDLength is the longest entity identifier that SAMLCore §8.3.6 allows, in characters. A service
// provider isn't held to the shorter one of SAML2Int, as maxEntityIDLength is for this identity provider.
const maxServiceProviderIDLength = 1024

// The defaults of a ServiceProviderMetadataResolver.
const (
	// DefaultMetadataMaxValidity is how far in the future the validUntil of metadata may be, see
	// MetadataSource.MaxValidity. It is how long a key that was withdrawn can still be used by someone who
	// replays the last metadata that had it, and it is what large federations publish.
	DefaultMetadataMaxValidity = 14 * 24 * time.Hour

	// DefaultMetadataMinRefreshInterval is the least time between two requests to a source.
	DefaultMetadataMinRefreshInterval = 5 * time.Minute

	// DefaultMetadataMaxRefreshInterval is the most time between two requests to a source.
	DefaultMetadataMaxRefreshInterval = 4 * time.Hour

	// DefaultMetadataRefreshJitter is the part of the time until a refresh that is random.
	DefaultMetadataRefreshJitter = 0.1

	// DefaultMetadataFetchTimeout is the time a source has to answer a request in full.
	DefaultMetadataFetchTimeout = time.Minute

	// DefaultMetadataMaxSize is the size of the largest document that is read, which allows for the aggregate of
	// a large federation.
	DefaultMetadataMaxSize int64 = 128 << 20
)

// errMetadataNotFound is returned when a server answers that there is nothing at the URL.
var errMetadataNotFound = errors.New("unexpected status 404 Not Found")

// maxServiceProviderEntityIDLength is the longest entity identifier of a service provider, in characters, which is the
// longest that the entityIDType of SAMLMeta §2.2.1 allows.
const maxServiceProviderEntityIDLength = 1024

// messageFormTemplate leaves an empty RelayState out of a form with a SimpleSignature, which covers the field if it is
// there. The policies of the pages that it is on have the hash of the script for each Parameter.
var messageFormTemplate = template.Must(template.New("saml-post-form").Parse(`` +
	`<form method="post" action="{{.URL}}" id="{{.Parameter}}Form"><div>` +
	`<input type="hidden" name="{{.Parameter}}" value="{{.Message}}" />` +
	`{{if or .RelayState (not .Signature.Signature)}}<input type="hidden" name="RelayState" value="{{.RelayState}}" />{{end}}` +
	`{{with .Signature}}{{if .Signature}}<input type="hidden" name="SigAlg" value="{{.SigAlg}}" />` +
	`<input type="hidden" name="Signature" value="{{.Signature}}" />{{end}}{{end}}` +
	`<input id="SAMLSubmitButton" type="submit" value="Submit" /></div>` +
	`</form>` +
	`<script type="text/javascript"{{if .Nonce}} nonce="{{.Nonce}}"{{end}}>document.getElementById('SAMLSubmitButton').style.visibility="hidden";` +
	`document.getElementById('{{.Parameter}}Form').submit();</script>`))

// These are variables so that they can be changed by tests.
var (
	// maxSOAPResponseSize limits the size of the answer to a message that the service provider sends over SOAP.
	maxSOAPResponseSize int64 = 10 * 1024 * 1024
	// defaultSOAPTimeout is used if neither HTTPClient nor [http.DefaultClient] has a timeout.
	defaultSOAPTimeout = 30 * time.Second
)

// The errors of this package. Each is a template: add what is known of the failure with WithDebugf, WithWrap
// and the other With methods, which return a copy.
var (
	// ErrServerError is a failure of the identity provider itself, such as of a store or of a signing key. It
	// is also what ToStatusError makes of an error that is not a StatusError.
	ErrServerError = &StatusError{
		ErrorField:         "server_error",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the request could not be processed",
		HTTPStatusField:    http.StatusInternalServerError,
	}

	// ErrNotImplemented is a request for something that this identity provider is not set up to do, such as a
	// query when there is no QuerySessionProvider.
	ErrNotImplemented = &StatusError{
		ErrorField:         "not_implemented",
		TopLevelField:      StatusResponder,
		SecondLevelField:   StatusRequestUnsupported,
		StatusMessageField: "the request is not supported by the identity provider",
		HTTPStatusField:    http.StatusNotImplemented,
	}

	// ErrMalformedRequest is a message that could not be read: it is too large, is not encoded as its binding
	// requires, is not the XML of the message that is expected, or has no usable ID or Issuer.
	ErrMalformedRequest = &StatusError{
		ErrorField:         "malformed_request",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the message could not be read",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrInvalidRequest is a request that was read, and verified where that is required, but lacks something
	// that its protocol requires, such as the Subject of a query.
	ErrInvalidRequest = &StatusError{
		ErrorField:         "invalid_request",
		TopLevelField:      StatusRequester,
		StatusMessageField: "the request is not valid",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrUnknownServiceProvider is a message whose Issuer is not a service provider that the
	// ServiceProviderProvider has current metadata for.
	ErrUnknownServiceProvider = &StatusError{
		ErrorField:         "unknown_service_provider",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the service provider is unknown",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrInvalidSignature is a message whose signature could not be verified with the keys in the metadata of
	// its issuer, or is not made as the bindings and the signature policy require.
	ErrInvalidSignature = &StatusError{
		ErrorField:         "invalid_signature",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the signature of the message could not be verified",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrSignatureRequired is a message that is not signed and must be.
	ErrSignatureRequired = &StatusError{
		ErrorField:         "signature_required",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the message must be signed",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrNoResponseEndpoint is a request that can't be answered, because the metadata of the service provider
	// has no endpoint that the response can be sent to: none that the request names, none with a supported
	// binding, or none that is secure.
	ErrNoResponseEndpoint = &StatusError{
		ErrorField:         "no_response_endpoint",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the service provider has no endpoint that the response can be sent to",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrRequestDenied is a request that the identity provider refuses, for a reason that has no error of its
	// own.
	ErrRequestDenied = &StatusError{
		ErrorField:         "request_denied",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the request was denied",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrRequestNotCurrent is a request that is older than it may be, or that was issued in the future, with
	// MaxClockSkew allowed for.
	ErrRequestNotCurrent = &StatusError{
		ErrorField:         "request_not_current",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the request has expired or is not yet valid",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrDestinationMismatch is a message whose Destination is not the endpoint that it was received at, or an
	// assertion whose Recipient is not the AcsURL of the service provider.
	ErrDestinationMismatch = &StatusError{
		ErrorField:         "destination_mismatch",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the message was sent to another destination than it names",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrReplayed is returned by ReplayStore.Consume when the key has already been consumed and has not yet
	// expired, and is the error of a request that is refused for that reason (SAMLSec §6.1.2).
	ErrReplayed = &StatusError{
		ErrorField:         "replayed",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the message has already been used",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrRequestUnsupported is a request that asks for something which this package does not support, such as
	// a principal identified with a BaseID, or which is not the message that the endpoint serves.
	ErrRequestUnsupported = &StatusError{
		ErrorField:         "request_unsupported",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestUnsupported,
		StatusMessageField: "the request is not supported",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrVersionMismatch is a request whose version is not 2.0, and is not a later or an earlier major version
	// either, which are ErrRequestVersionTooHigh and ErrRequestVersionTooLow.
	ErrVersionMismatch = &StatusError{
		ErrorField:         "version_mismatch",
		TopLevelField:      StatusVersionMismatch,
		StatusMessageField: "the version of the request is not supported",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrRequestVersionTooHigh is a request of a later major version than 2.
	ErrRequestVersionTooHigh = &StatusError{
		ErrorField:         "request_version_too_high",
		TopLevelField:      StatusVersionMismatch,
		SecondLevelField:   StatusRequestVersionTooHigh,
		StatusMessageField: "the version of the request is too high",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrRequestVersionTooLow is a request of an earlier major version than 2.
	ErrRequestVersionTooLow = &StatusError{
		ErrorField:         "request_version_too_low",
		TopLevelField:      StatusVersionMismatch,
		SecondLevelField:   StatusRequestVersionTooLow,
		StatusMessageField: "the version of the request is too low",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrUnsupportedBinding is an AuthnRequest whose ProtocolBinding is not one that the identity provider can
	// send the response with.
	ErrUnsupportedBinding = &StatusError{
		ErrorField:         "unsupported_binding",
		TopLevelField:      StatusResponder,
		SecondLevelField:   StatusUnsupportedBinding,
		StatusMessageField: "the response cannot be sent with the requested binding",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrInvalidNameIDPolicy is returned when the NameIDPolicy of a request cannot be satisfied.
	ErrInvalidNameIDPolicy = &StatusError{
		ErrorField:         "invalid_name_id_policy",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusInvalidNameIDPolicy,
		StatusMessageField: "the NameIDPolicy cannot be satisfied",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrUnknownPrincipal is returned by a NameIDManagementProvider or a NameIDMappingProvider which doesn't
	// recognize the principal that a request names, and is the error of every request whose principal is not
	// one that the requester shares with the identity provider.
	ErrUnknownPrincipal = &StatusError{
		ErrorField:         "unknown_principal",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusUnknownPrincipal,
		StatusMessageField: "the principal is unknown",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrInvalidAttribute is an AttributeQuery which lists an attribute with no Name, or the same one twice.
	ErrInvalidAttribute = &StatusError{
		ErrorField:         "invalid_attribute",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusInvalidAttrNameOrValue,
		StatusMessageField: "the request names an attribute that is not valid",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrTooManyResponses is a request for more than the identity provider returns in one response.
	ErrTooManyResponses = &StatusError{
		ErrorField:         "too_many_responses",
		TopLevelField:      StatusResponder,
		SecondLevelField:   StatusTooManyResponses,
		StatusMessageField: "the request asks for more than one response can hold",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrAuthnFailed is a request for which the principal could not be authenticated as it asks: with
	// ForceAuthn when the SessionProvider can't, or as the Subject that it names.
	ErrAuthnFailed = &StatusError{
		ErrorField:         "authn_failed",
		TopLevelField:      StatusResponder,
		SecondLevelField:   StatusAuthnFailed,
		StatusMessageField: "the principal could not be authenticated",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrNoPassive is a request with IsPassive for a principal that can't be authenticated passively.
	ErrNoPassive = &StatusError{
		ErrorField:         "no_passive",
		TopLevelField:      StatusResponder,
		SecondLevelField:   StatusNoPassive,
		StatusMessageField: "the principal cannot be authenticated passively",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrNoAuthnContext is a request whose RequestedAuthnContext the authentication of the session does not
	// satisfy.
	ErrNoAuthnContext = &StatusError{
		ErrorField:         "no_authn_context",
		TopLevelField:      StatusResponder,
		SecondLevelField:   StatusNoAuthnContext,
		StatusMessageField: "the requested authentication context cannot be satisfied",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrNoAvailableIDP is for an identity provider that proxies, when none of the identity providers that the
	// Scoping of the request lists is available.
	ErrNoAvailableIDP = &StatusError{
		ErrorField:         "no_available_idp",
		TopLevelField:      StatusResponder,
		SecondLevelField:   StatusNoAvailableIDP,
		StatusMessageField: "none of the identity providers that the request lists is available",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrNoSupportedIDP is for an identity provider that proxies, when it supports none of the identity
	// providers that the Scoping of the request lists.
	ErrNoSupportedIDP = &StatusError{
		ErrorField:         "no_supported_idp",
		TopLevelField:      StatusResponder,
		SecondLevelField:   StatusNoSupportedIDP,
		StatusMessageField: "none of the identity providers that the request lists is supported",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrProxyCountExceeded is for an identity provider that proxies, when the ProxyCount of the request does
	// not allow it to.
	ErrProxyCountExceeded = &StatusError{
		ErrorField:         "proxy_count_exceeded",
		TopLevelField:      StatusResponder,
		SecondLevelField:   StatusProxyCountExceeded,
		StatusMessageField: "the request does not allow the authentication to be proxied",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrRequiredAttributeUnavailable is returned by DefaultAssertionMaker when the service provider requires an
	// attribute, or a subject identifier, that can't be released to it.
	ErrRequiredAttributeUnavailable = &StatusError{
		ErrorField:         "required_attribute_unavailable",
		TopLevelField:      StatusResponder,
		StatusMessageField: "an attribute that the service provider requires cannot be released",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrLogoutNotFound is a LogoutResponse for a logout that is unknown, has expired, or has no request
	// outstanding.
	ErrLogoutNotFound = &StatusError{
		ErrorField:         "logout_not_found",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the logout that the response is for is not in progress",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrLogoutResponseUncorrelated is returned by IdpLogoutResponse.Validate for a response that is not the
	// answer to the outstanding request of the logout: one with another InResponseTo, or from another issuer.
	ErrLogoutResponseUncorrelated = &StatusError{
		ErrorField:         "logout_response_uncorrelated",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the response is not to the outstanding logout request",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrInvalidResponse is a response of another party that could not be accepted, such as the LogoutResponse
	// of a session participant whose signature is not valid.
	ErrInvalidResponse = &StatusError{
		ErrorField:         "invalid_response",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the response of the other party is not valid",
		HTTPStatusField:    http.StatusBadGateway,
	}

	// ErrResponseExpired is a response or an assertion that is older than MaxIssueDelay, or whose NotOnOrAfter has
	// passed, with MaxClockSkew allowed for. If it was just issued, the clocks of the two providers differ.
	ErrResponseExpired = &StatusError{
		ErrorField:         "response_expired",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the response has expired",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrResponseNotYetValid is a response or an assertion that was issued in the future, or whose NotBefore has not
	// been reached, with MaxClockSkew allowed for. The clocks of the two providers differ.
	ErrResponseNotYetValid = &StatusError{
		ErrorField:         "response_not_yet_valid",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the response is not valid yet",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrIssuerMismatch is a response, an assertion or an artifact of another issuer than the identity provider that
	// the service provider has the metadata of.
	ErrIssuerMismatch = &StatusError{
		ErrorField:         "issuer_mismatch",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the response is not from the identity provider",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrInResponseToMismatch is a response or an assertion that does not answer an outstanding request. It can be
	// one that the user started in another browser or went back to, or one that nobody asked for while
	// ServiceProviderConfig.AllowIDPInitiated is not set.
	ErrInResponseToMismatch = &StatusError{
		ErrorField:         "in_response_to_mismatch",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the response is not to an outstanding request",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrAudienceMismatch is an assertion whose AudienceRestriction does not have the service provider in it, or that
	// has none, or that ServiceProviderConfig.ValidateAudienceRestriction refused.
	ErrAudienceMismatch = &StatusError{
		ErrorField:         "audience_mismatch",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the assertion is not for the service provider",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrAuthnContextMismatch is an assertion that has no AuthnStatement which satisfies the RequestedAuthnContext of the
	// service provider, such as one for a password when it asks for a second factor.
	ErrAuthnContextMismatch = &StatusError{
		ErrorField:         "authn_context_mismatch",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the user did not authenticate in the way that the service provider requires",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrNameIDPolicyNotMet is an assertion whose identifier is not as the service provider requested: its Format is not
	// ServiceProviderConfig.AuthnNameIDFormat, or it is not encrypted although ServiceProviderConfig.EncryptNameID is set.
	ErrNameIDPolicyNotMet = &StatusError{
		ErrorField:         "name_id_policy_not_met",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the name identifier is not of the kind that the service provider requested",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrAuthnTooOld is an assertion of a user who authenticated longer ago than ServiceProviderConfig.MaxAuthnAge allows, or
	// MaxIssueDelay when ServiceProviderConfig.ForceAuthn is set without it, with MaxClockSkew allowed for.
	ErrAuthnTooOld = &StatusError{
		ErrorField:         "authn_too_old",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the user authenticated too long ago",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrDecryptionFailed is an encrypted assertion, or an encrypted part of one, that the service provider did not
	// decrypt: none of its keys can, or the algorithm is not one that it accepts.
	ErrDecryptionFailed = &StatusError{
		ErrorField:         "decryption_failed",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the assertion could not be decrypted",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrArtifactResolution is an artifact that could not be exchanged for the message it stands for: the metadata of
	// the identity provider has no usable endpoint for it, or the endpoint could not be reached or did not answer with
	// an HTTP status of 200.
	ErrArtifactResolution = &StatusError{
		ErrorField:         "artifact_resolution_failed",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the artifact could not be resolved",
		HTTPStatusField:    http.StatusBadGateway,
	}

	// ErrAttributeQuery is an attribute query that could not be sent or had no answer: the metadata of the identity
	// provider has no usable endpoint for it, or the endpoint could not be reached or did not answer with an HTTP status
	// of 200.
	ErrAttributeQuery = &StatusError{
		ErrorField:         "attribute_query_failed",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the attributes could not be queried",
		HTTPStatusField:    http.StatusBadGateway,
	}

	// ErrAuthnQuery is an authentication query that could not be sent or had no answer: the metadata of the identity
	// provider has no usable endpoint for it, or the endpoint could not be reached or did not answer with an HTTP status
	// of 200.
	ErrAuthnQuery = &StatusError{
		ErrorField:         "authn_query_failed",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the authentications could not be queried",
		HTTPStatusField:    http.StatusBadGateway,
	}

	// ErrAssertionIDRequest is an assertion ID request that could not be sent or had no answer: the metadata of the
	// identity provider has no usable endpoint for it, or the endpoint could not be reached or did not answer with an
	// HTTP status of 200.
	ErrAssertionIDRequest = &StatusError{
		ErrorField:         "assertion_id_request_failed",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the assertions could not be requested",
		HTTPStatusField:    http.StatusBadGateway,
	}

	// ErrUntrustedCertificate is a hint at why a message is refused with ErrInvalidSignature, which the error then
	// matches as well: the message names a certificate whose key is not one of those that the service provider trusts,
	// as it does when the identity provider has changed its key and the metadata that the service provider has of it is
	// old.
	//
	// Nothing has authenticated that certificate, as the signature is not valid, so anyone can cause this error. It is
	// for telling an operator to look at the metadata, and is never a reason to trust the certificate.
	ErrUntrustedCertificate = &StatusError{
		ErrorField:         "untrusted_certificate",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the message names a certificate that is not trusted",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrCertificateNotCurrent is why a message is refused with ErrInvalidSignature, which the error then matches as
	// well: the signature was made with the key of a certificate that the service provider trusts, but which has
	// expired or is not valid yet. See ServiceProviderConfig.IgnoreSigningCertificateValidityPeriod.
	//
	// A message that ServiceProviderConfig.SignatureVerifier refuses doesn't match this or ErrUntrustedCertificate, as only the
	// verifier knows why: its own error is in the chain of ErrInvalidSignature.
	ErrCertificateNotCurrent = &StatusError{
		ErrorField:         "certificate_not_current",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the certificate of the signature has expired or is not valid yet",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrReceivedStatus is the error that StatusErrorFromStatus returns for the status of another party.
	ErrReceivedStatus = &StatusError{
		ErrorField:         "received_status",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the other party answered with a status that is not success",
		HTTPStatusField:    http.StatusBadGateway,
	}
)

// maxReceivedDebugLength is how much of the StatusMessage, and of the StatusDetail, of another party is kept.
const maxReceivedDebugLength = 1024

// maxUntrustedValueLength is how much of a value that the other party chose freely, such as the Destination or the
// Issuer of a message that is not yet authenticated, is kept in a debug message or an Event. A request on the
// HTTP-Redirect binding is compressed, so without a limit a short query would put the whole of a 24 KiB request into
// the log, once for each place that names the value. It is the longest entity ID (SAMLMeta §2.2.1), so that the
// Issuer of a service provider is never cut.
const maxUntrustedValueLength = 1024

// StatusDetailDebugNamespace is the namespace of the Debug element, which holds the debug message of an error
// in the StatusDetail of a response when IdentityProviderConfig.ExposeDebug is set.
const StatusDetailDebugNamespace = "urn:authelia:saml:2.0:status-detail"

// statusCodePrefix is the prefix of the status codes of SAMLCore, which the formatted error leaves out.
const statusCodePrefix = "urn:oasis:names:tc:SAML:2.0:status:"

const timeFormat = "2006-01-02T15:04:05.999Z07:00"

// defaultMaxClockSkew is the MaxClockSkew of an IdentityProvider, a ServiceProvider, a MetadataVerifier or a
// ServiceProviderMetadataResolver that doesn't set one: how far the clock of another party may be behind or ahead.
// SAML2Int SDP-G01 requires a deployment to allow between three and five minutes.
const defaultMaxClockSkew = 3 * time.Minute

// RandReader is the [io.Reader] that produces cryptographically random
// bytes when they are need by the library. The default value is
// rand.Reader, but it can be replaced for testing.
var RandReader = rand.Reader
