// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

// ResponseSigning is which parts of a successful Response of single sign-on the identity provider signs.
// One of them always is: SAMLProf §4.1.4.5 requires that the assertion or the Response is signed when it is
// delivered through the browser.
type ResponseSigning int

// SignatureKeyName is what the KeyInfo of an XML signature that the identity provider makes for a service provider
// names the key by, in a ds:KeyName beside the certificate (XML Signature §4.4.1), for a service provider that looks
// the key up by its name rather than by its certificate. A signature in the query string of the HTTP-Redirect binding
// has no KeyInfo, and so no KeyName. The KeyName is a hint: XML Signature leaves its meaning to the
// application, and a verifier that follows MetaIOP §2.6.1 trusts only the keys in metadata, as this library does.
type SignatureKeyName int

// AssertionEncryption is whether the identity provider encrypts an assertion as a whole, as an EncryptedAssertion
// (SAMLCore §2.3.4), for a service provider. It says nothing of the parts of an assertion that are encrypted on
// their own: an EncryptedID or an EncryptedAttribute is sent when the request or the ElementEncryptionPolicy asks
// for one, whatever this is.
type AssertionEncryption int
