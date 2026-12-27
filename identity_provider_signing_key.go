// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"crypto"
	"crypto/x509"
)

// SigningKey is a key that the identity provider signs with, or only publishes, together with what belongs to it, so
// that a key is never used with the certificate of another.
type SigningKey struct {
	// ID names the key in Issuance.SigningKeyID, samlidp.ServiceProviderIssuance.SigningKeyID and Event.SigningKeyID.
	// It is chosen by the application, and is only sent as the KeyName of a signature for a service provider whose
	// Issuance.SignatureKeyName is SignatureKeyNameKeyID. It must differ from that of every other key, and may be empty
	// for a key that nothing needs to name.
	ID string

	// Signer is the private key, which is an RSA, ECDSA or ML-DSA key that may be in memory or in a hardware security
	// module. It may only be nil if PublishOnly is set.
	//
	// An ML-DSA key is only used for a service provider whose metadata lists its algorithm in an alg:SigningMethod, or
	// which an IssuancePolicy chooses it for, so the first key that signs can't be one. Its Sign is given the message
	// itself, with options whose HashFunc is zero, as that of an *mldsa.PrivateKey takes it.
	//
	// ASVS v5.0.0-13.3.3: cryptographic operations must be performed in an isolated security module. A crypto.Signer
	// lets the key stay in one, but nothing requires it.
	Signer crypto.Signer

	// Certificate is the certificate of the key, which the metadata publishes and every XML signature carries.
	Certificate *x509.Certificate

	// Intermediates are the certificates that follow Certificate in the KeyInfo of an XML signature. They are not
	// published, as the Metadata Interoperability Profile permits a single certificate in each KeyDescriptor.
	Intermediates []*x509.Certificate

	// SignatureMethods are the identifiers of the signature algorithms that the key is used with, such as
	// http://www.w3.org/2001/04/xmldsig-more#rsa-sha256, the preferred one first. No other is used with the key,
	// whatever the metadata of a service provider lists or an IssuancePolicy chooses.
	//
	// Empty means RSA with SHA-256, SHA-384 or SHA-512, or ECDSA with the hash matching the curve of the key or else
	// any of those three, or ML-DSA with the parameter set of the key, which has no other. An IssuancePolicy may then
	// also choose the one with SHA-1, which is otherwise only used if it is listed here.
	//
	// DEFAULT MISS ASVS v5.0.0-11.6.1: only approved algorithms may sign, and RSASSA-PKCS1-v1_5 is disallowed, but is
	// what an RSA key signs with. RSASSA-PSS is not implemented, so use an ECDSA key.
	//
	// ASVS v5.0.0-11.4.3: the hash of a signature must resist collisions with at least 256 bits. SHA-1 is not
	// negotiated, and is only used if it is listed here or an IssuancePolicy chooses it.
	//
	// ASVS v5.0.0-11.2.2: it must be possible to replace algorithms at any time, which a change of the list does for
	// each key.
	SignatureMethods []string

	// PublishOnly has the metadata publish the certificate without anything being signed with the key. It is for the
	// next key, until every service provider has refreshed the metadata, and for the previous one, until what it
	// signed can no longer be in flight.
	//
	// ASVS v5.0.0-11.2.2: it must be possible to replace keys, and publishing the next key before it is used lets that
	// happen without an interruption.
	PublishOnly bool
}
