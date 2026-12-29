// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

// ResponseSigning is which parts of a successful Response of single sign-on the identity provider signs.
// One of them always is: SAMLProf §4.1.4.5 requires that the assertion or the Response is signed when it is
// delivered through the browser.
type ResponseSigning int

const (
	// SignResponseAndAssertion signs the Response and the Assertion in it. It is the default, and satisfies a
	// service provider which verifies either.
	//
	// ASVS v5.0.0-4.1.5: highly sensitive messages must have a digital signature of their own on top of the protection
	// of the transport, as both have by default.
	SignResponseAndAssertion ResponseSigning = iota

	// SignAssertion signs the Assertion and leaves the Response unsigned, for a service provider that can't
	// process a signed Response. A Response without an assertion, which reports an error, is still signed, and so
	// is one that carries ResponseExtensions, which the signature of the assertion doesn't cover, and one whose
	// assertion is encrypted with a block cipher in CBC mode, unless Issuance.AllowUnsignedCBC is set.
	//
	// ASVS v5.0.0-11.3.3: encrypted data must be protected against modification. CBC mode does not do that, so the
	// Response is then signed as well, unless Issuance.AllowUnsignedCBC is set.
	SignAssertion

	// SignResponse signs the Response, and the Assertion only if the metadata of the service provider sets
	// WantAssertionsSigned. That is what SAML2Int requires: SDP-IDP09, "successful responses MUST be directly
	// signed using a <ds:Signature> element within the <samlp:Response> element", and SDP-MD01, by which the
	// "optional signing of assertions via the WantAssertionsSigned flag" is taken from metadata alone.
	SignResponse
)

// SignatureKeyName is what the KeyInfo of an XML signature that the identity provider makes for a service provider
// names the key by, in a ds:KeyName beside the certificate (XML Signature §4.4.1), for a service provider that looks
// the key up by its name rather than by its certificate. A signature in the query string of the HTTP-Redirect binding
// has no KeyInfo, and so no KeyName. The KeyName is a hint: XML Signature leaves its meaning to the
// application, and a verifier that follows MetaIOP §2.6.1 trusts only the keys in metadata, as this library does.
type SignatureKeyName int

const (
	// NoSignatureKeyName sends no KeyName. It is the default.
	NoSignatureKeyName SignatureKeyName = iota

	// SignatureKeyNameKeyID sends the SigningKey.ID of the key, which must then not be empty.
	SignatureKeyNameKeyID

	// SignatureKeyNameCertificateSubject sends the subject of the certificate of the key, as the distinguished name
	// that [pkix.Name.String] writes, which follows RFC 2253, for a service provider such as AD FS that identifies a
	// key that way. The subject must then not be empty.
	SignatureKeyNameCertificateSubject
)

// AssertionEncryption is whether the identity provider encrypts an assertion as a whole, as an EncryptedAssertion
// (SAMLCore §2.3.4), for a service provider. It says nothing of the parts of an assertion that are encrypted on
// their own: an EncryptedID or an EncryptedAttribute is sent when the request or the ElementEncryptionPolicy asks
// for one, whatever this is.
type AssertionEncryption int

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
