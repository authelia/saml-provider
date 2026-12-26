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
	SignatureMethods []string

	// PublishOnly has the metadata publish the certificate without anything being signed with the key. It is for the
	// next key, until every service provider has refreshed the metadata, and for the previous one, until what it
	// signed can no longer be in flight.
	PublishOnly bool
}
