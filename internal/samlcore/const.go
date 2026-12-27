// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"crypto"
	"encoding/asn1"
	"html/template"
	"slices"
	"sync"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/xmlenc"
)

// The form fields of a SimpleSignature, which are also the query parameters of the HTTP-Redirect binding.
const (
	SigAlgFormField    = "SigAlg"
	SignatureFormField = "Signature"
)

const (
	xmlencNamespace = "http://www.w3.org/2001/04/xmlenc#"

	// XmlencElementType is the Type of an EncryptedData which replaces an element, the only one SAMLCore §6.1
	// allows.
	XmlencElementType = "http://www.w3.org/2001/04/xmlenc#Element"

	// maxEncryptedKeys is the most EncryptedKey elements of an EncryptedData that are tried, so that an
	// encrypted element can't be made to cost an unbounded number of private key operations.
	//
	// ASVS v5.0.0-15.2.2: functionality that costs much has to be protected against overuse, here private key
	// operations.
	maxEncryptedKeys = 4
)

const (
	xmldsig11Namespace = "http://www.w3.org/2009/xmldsig11#"
)

// x509DigestHashes are the hashes of the X509Digest of XML Signature 1.1 §4.5.4.1 that are compared, by the
// identifier of the digest.
//
// ASVS v5.0.0-11.4.1: a legacy hash such as SHA-1 must not be used for signatures, HMAC, key derivation or random
// numbers. Here it only names a certificate that is already trusted.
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
//
// ASVS v5.0.0-11.4.1: a key is to be derived with an approved hash function, so SHA-1 is not accepted.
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
//
// ASVS v5.0.0-15.2.2: a compressed message has to be bounded in its uncompressed size, or a small request could use up
// the memory.
const flateUncompressLimit = 1024 * 1024

// MaxAuthnRequestSize is the largest decoded AuthnRequest that the identity provider will process.
// Real requests are a few kilobytes, including any signature and certificate, except that those of ML-DSA-87
// take about 18 KiB. Requests are parsed before any authentication, so this limit bounds the work an anonymous client
// can cause.
//
// ASVS v5.0.0-15.2.2: what an anonymous client can make the provider parse has to be bounded.
const MaxAuthnRequestSize = 24 * 1024

// MaxAuthnRequestBodySize is the largest HTTP POST body that the identity provider will read. It
// allows for a request of maxAuthnRequestSize whose base64 is entirely percent-encoded, with room
// for RelayState and any login form fields.
//
// ASVS v5.0.0-15.2.2: what an anonymous client can make the provider read has to be bounded.
const MaxAuthnRequestBodySize = 128 * 1024

// MaxAuthnRequestIDLength is the longest AuthnRequest ID that the identity provider will accept.
const MaxAuthnRequestIDLength = 256

// BearerSubjectConfirmationMethod is the only confirmation method of the assertions made here.
const BearerSubjectConfirmationMethod = "urn:oasis:names:tc:SAML:2.0:cm:bearer" //nolint:gosec // A SAML method identifier, not a credential.

// UnspecifiedNameIDFormat is the value that SAMLCore §3.4.1.1 gave for a format left open, which errata
// E84 corrects to the identifier that UnspecifiedNameIDFormat holds, as defined by SAMLCore §8.3.1. It is
// still accepted where it is found, as the 1.1 URI.
const UnspecifiedNameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified"

// oidExtensionKeyUsage is the identifier of the KeyUsage extension, from RFC 5280 §4.2.1.3.
var oidExtensionKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 15}

// NegotiatedDigestMethods are the digests that are negotiated with a service provider, as the signature methods of
// package sigverify are. SHA-1 is not among them, for the reason given there.
//
// ASVS v5.0.0-11.4.1, v5.0.0-11.4.3: a signature has to use an approved hash function with an output of at least 256
// bits, so SHA-1 is not negotiated.
var NegotiatedDigestMethods = []string{
	dsig.SHA256DigestMethod,
	dsig.SHA384DigestMethod,
	dsig.SHA512DigestMethod,
}

// ReplayKindArtifact is the kind of the key an artifact has in the ArtifactStore and the ReplayStore.
const ReplayKindArtifact = "artifact"

// The algorithms that transport or agree a key (XMLEnc §5.4, §5.5).
const (
	// AlgorithmRSAOAEPMGF1P is RSA-OAEP with MGF1 and SHA-1 as its mask generation function.
	AlgorithmRSAOAEPMGF1P = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"

	// AlgorithmRSAOAEP2009 is RSA-OAEP with a mask generation function that the message names.
	AlgorithmRSAOAEP2009 = "http://www.w3.org/2009/xmlenc11#rsa-oaep"
	algorithmRSAPKCS1v15 = "http://www.w3.org/2001/04/xmlenc#rsa-1_5"
	algorithmECDHES      = "http://www.w3.org/2009/xmlenc11#ECDH-ES"
)

// MlkemAlgorithms are the identifiers of the key encapsulation of ML-KEM, which the identity provider encrypts to a
// service provider with that registered such a key.
var MlkemAlgorithms = []string{xmlenc.MLKEM768Algorithm, xmlenc.MLKEM1024Algorithm}

// keyWrapAlgorithms are the symmetric key wrap algorithms this identity provider can wrap the key of an assertion with
// when it agrees the key with ECDH-ES, in the default order of samlidp.Config.KeyWrapMethods. XML Encryption 1.1 §5.1
// requires every implementation to support AES Key Wrap with a 128-bit and a 256-bit key, and the 256-bit one is first,
// as it is the stronger.
//
// DEFAULT MISS ASVS v5.0.0-11.3.2: only approved ciphers are to be used, and a key is to be wrapped with AES-256.
// AES-128 and AES-192 are accepted and used if the peer asks for them. Set samlidp.Config.KeyWrapMethods; samlsp.Config
// has no such setting.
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

// contentEncryptionCiphers are the block ciphers this identity provider can encrypt an assertion with, in the default
// order of samlidp.Config.ContentEncryptionMethods. Those in GCM mode are first, as SAML2Int SDP-ALG01 requires
// AES-128-GCM or AES-256-GCM to be used and CBC doesn't protect the integrity of what it encrypts (errata E93).
// AES-128-GCM is the first of them because XML Encryption 1.1 §5.1 requires every implementation to support it and
// leaves AES-256-GCM optional, so it is what a service provider which lists no algorithm is most likely to decrypt.
//
// DEFAULT MISS ASVS v5.0.0-11.3.2: only approved ciphers and modes are to be used, and AES-128, which is the first
// choice, and CBC are legacy. Set ContentEncryptionMethods to AES-256-GCM. What a service provider encrypts to the
// identity provider has no setting.
//
// ASVS v5.0.0-11.3.3: encrypted data has to be protected against modification, which CBC mode does not do, so the
// providers only use it where a signature covers the ciphertext, unless samlidp.Issuance.AllowUnsignedCBC is set.
var contentEncryptionCiphers = []xmlenc.BlockCipher{
	xmlenc.AES128GCM,
	xmlenc.AES192GCM,
	xmlenc.AES256GCM,
	xmlenc.AES128CBC,
	xmlenc.AES192CBC,
	xmlenc.AES256CBC,
}

// keyTransportAlgorithms are the key transport algorithms this identity provider can encrypt the key of an assertion
// with, in the default order of samlidp.Config.KeyTransportMethods. RSA-OAEP-MGF1P is first because XML Encryption §5.1
// requires every implementation to support it, and it is the key transport algorithm of SAML2Int SDP-ALG01.
var keyTransportAlgorithms = []string{
	AlgorithmRSAOAEPMGF1P,
	AlgorithmRSAOAEP2009,
}

// legacyContentEncryptionCiphers are the block ciphers that a service provider only decrypts with if
// samlsp.Config.ContentEncryptionMethods lists them, and that nothing is encrypted with.
//
// ASVS v5.0.0-11.3.2: a disallowed cipher such as 3DES must not be used, so it is refused unless a service provider
// lists it.
var legacyContentEncryptionCiphers = []xmlenc.BlockCipher{
	xmlenc.TripleDES,
}

// legacyKeyTransportAlgorithms are the key transport algorithms that a service provider only decrypts with if
// samlsp.Config.KeyTransportMethods lists them, and that nothing is encrypted with.
//
// ASVS v5.0.0-11.3.1: weak padding such as PKCS#1 v1.5 must not be used, so it is refused unless a service provider
// lists it.
var legacyKeyTransportAlgorithms = []string{
	algorithmRSAPKCS1v15,
}

// keyTransportDigests are the digests this identity provider can use for RSA-OAEP, in the default order of
// samlidp.Config.KeyTransportDigestMethods. SHA-1 is first because it is the default of XML Encryption §5.4.2, and so
// the digest a service provider which names none is certain to support, and the key transport digest of SAML2Int
// SDP-ALG01. SHA-384 has the identifier of RFC 9231 §2.1.3 and XML Signature 1.1, which implementations write, and that
// of XML Encryption 1.1 §5.8.3.
//
// DEFAULT MISS ASVS v5.0.0-11.4.1: only approved hash functions are to be used, and SHA-1, which is the first choice,
// is legacy and unsuitable for this. Set KeyTransportDigestMethods without it, and KeyTransportMethods without
// RSA-OAEP-MGF1P, whose MGF1 always uses it.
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

// keyTransportIdentifiers are the identifiers of the key transport and key agreement algorithms of XML Encryption §5.4
// and §5.5 and XML Encryption 1.1 §5.5 and §5.6, which the Metadata Profile for Algorithm Support §2.3 treats as one
// type, and the key encapsulation of draft-eastlake-rfc9231bis-xmlsec-uris-12 §3.6.9, including those this identity
// provider can't use.
var keyTransportIdentifiers = []string{
	algorithmRSAPKCS1v15,
	AlgorithmRSAOAEPMGF1P,
	AlgorithmRSAOAEP2009,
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
	//
	// MISS ASVS v5.0.0-11.2.3: a key needs at least 128 bits of security, which is 3072 bits for RSA, and a 2048-bit
	// key has 112. No setting raises this for the key of the entity itself.
	minimumEncryptionKeySize = 2048

	// maxDecryptionKeys is the most DecryptionKeys an entity can have. Each of them may cost a private
	// key operation for each EncryptedKey of a request, of which maxEncryptedKeys are tried.
	//
	// ASVS v5.0.0-15.2.2: functionality that costs much has to be protected against overuse, here private key
	// operations.
	maxDecryptionKeys = 4
)

// SamlAssertionNS is the namespace of SAML assertions and their content.
const SamlAssertionNS = "urn:oasis:names:tc:SAML:2.0:assertion"

// The local names of the requests of the assertion query and request protocol (SAMLCore §3.3) that are served.
const (
	AttributeQueryMessage     = "AttributeQuery"
	AuthnQueryMessage         = "AuthnQuery"
	AssertionIDRequestMessage = "AssertionIDRequest"
)

// ReplayKindLogoutRequest is the kind of the key a LogoutRequest has in the ReplayStore.
const ReplayKindLogoutRequest = "logoutrequest"

// defaultStoreMu is held while a default store is made. It is not a field of the provider, which may be copied.
var defaultStoreMu sync.Mutex

// rsaSignatureMethods and ecdsaSignatureMethods are every signature method that each type of key can sign with. Those
// of SHA-1 are only used when they are chosen.
var (
	rsaSignatureMethods   = slices.Concat(sigverify.NegotiatedRSASignatureMethods, []string{dsig.RSASHA1SignatureMethod})
	ecdsaSignatureMethods = slices.Concat(sigverify.NegotiatedECDSASignatureMethods, []string{dsig.ECDSASHA1SignatureMethod})
)

const (
	// SoapActorNext is the actor of a header block that is for the first node that processes the message (SOAP 1.1
	// §4.2.2).
	SoapActorNext = "http://schemas.xmlsoap.org/soap/actor/next"

	// SoapMaxMessageSize is the size of the largest message that is read from a request over SOAP.
	//
	// ASVS v5.0.0-15.2.2: what a client can make the provider read and parse has to be bounded.
	SoapMaxMessageSize = 64 << 10

	// SoapActionSAML is the SOAPAction of a SAML message (SAMLBind §3.2.3.1).
	SoapActionSAML = "http://www.oasis-open.org/committees/security"
)

const (
	// SoapFaultStringEnvelope is the faultstring of a fault for a request that is not a SOAP 1.1 envelope.
	SoapFaultStringEnvelope = "the request is not a SOAP 1.1 envelope"

	soapFaultStringMustUnderstand = "a header block that must be understood is not"

	// SoapFaultStringProcessing is the faultstring of a fault for a request that could not be processed.
	SoapFaultStringProcessing = "the request could not be processed"
)

// MessageFormTemplate leaves an empty RelayState out of a form with a SimpleSignature, which covers the field if it is
// there. The policies of the pages that it is on have the hash of the script for each Parameter.
//
// ASVS v5.0.0-1.2.1, v5.0.0-1.2.2, v5.0.0-1.2.3: output has to be encoded for where it goes in HTML, a URL or
// JavaScript, which html/template does. It also replaces a URL with an unsafe scheme such as javascript.
var MessageFormTemplate = template.Must(template.New("saml-post-form").Parse(`` +
	`<form method="post" action="{{.URL}}" id="{{.Parameter}}Form"><div>` +
	`<input type="hidden" name="{{.Parameter}}" value="{{.Message}}" />` +
	`{{if or .RelayState (not .Signature.Signature)}}<input type="hidden" name="RelayState" value="{{.RelayState}}" />{{end}}` +
	`{{with .Signature}}{{if .Signature}}<input type="hidden" name="SigAlg" value="{{.SigAlg}}" />` +
	`<input type="hidden" name="Signature" value="{{.Signature}}" />{{end}}{{end}}` +
	`<input id="SAMLSubmitButton" type="submit" value="Submit" /></div>` +
	`</form>` +
	`<script type="text/javascript"{{if .Nonce}} nonce="{{.Nonce}}"{{end}}>document.getElementById('SAMLSubmitButton').style.visibility="hidden";` +
	`document.getElementById('{{.Parameter}}Form').submit();</script>`))

// MaxSOAPResponseSize limits the size of the answer to a message that the service provider sends over SOAP.
//
// ASVS v5.0.0-15.2.2: what a peer can make the provider read and parse has to be bounded.
var MaxSOAPResponseSize int64 = 10 * 1024 * 1024

// MaxUntrustedValueLength is how much of a value that the other party chose freely, such as the Destination or the
// Issuer of a message that is not yet authenticated, is kept in a debug message or an Event. A request on the
// HTTP-Redirect binding is compressed, so without a limit a short query would put the whole of a 24 KiB request into
// the log, once for each place that names the value. It is the longest entity ID (SAMLMeta §2.2.1), so that the
// Issuer of a service provider is never cut.
//
// ASVS v5.0.0-1.3.3: untrusted input has to be trimmed if it is too long for where it goes, here a log.
const MaxUntrustedValueLength = 1024
