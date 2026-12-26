// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package sigverify

import (
	"crypto"
	"crypto/x509"
	"slices"

	"authelia.com/provider/saml/internal/dsig"
)

// NegotiatedRSASignatureMethods are the signature methods that are negotiated with a service provider for an RSA key.
// Those of SHA-1 are not among them: the Metadata Profile for Algorithm Support §2.6 warns that metadata can be used to
// step down to a weaker algorithm than the parties support, so a service provider is only signed for with SHA-1 when
// the operator chose it, in the SignatureMethods of a SigningKey or in an IssuancePolicy.
var NegotiatedRSASignatureMethods = dsig.SignatureMethods(func(method dsig.SignatureMethod) bool {
	return method.PublicKeyAlgorithm == x509.RSA && method.Hash != crypto.SHA1
})

// NegotiatedECDSASignatureMethods are those for an ECDSA key, as NegotiatedRSASignatureMethods are for an RSA key.
var NegotiatedECDSASignatureMethods = dsig.SignatureMethods(func(method dsig.SignatureMethod) bool {
	return method.PublicKeyAlgorithm == x509.ECDSA && method.Hash != crypto.SHA1
})

// DefaultSignatureMethods are the signature algorithms the identity provider accepts on what it receives when
// IdentityProviderConfig.SignatureMethods is empty: all that it can verify but those of SHA-1.
var DefaultSignatureMethods = slices.Concat(NegotiatedRSASignatureMethods, NegotiatedECDSASignatureMethods)

// DefaultDigestMethods are the digest algorithms the identity provider accepts in the signature of what it
// receives when IdentityProviderConfig.DigestMethods is empty: all that it can verify but SHA-1.
var DefaultDigestMethods = []string{
	dsig.SHA256DigestMethod,
	dsig.SHA384DigestMethod,
	dsig.SHA512DigestMethod,
}

// SHA1SignatureMethods and sha1DigestMethods can be verified, and are only accepted when they are listed.
var (
	SHA1SignatureMethods = dsig.SignatureMethods(func(method dsig.SignatureMethod) bool { return method.Hash == crypto.SHA1 })
	sha1DigestMethods    = []string{dsig.SHA1DigestMethod}
)

// mldsaSignatureMethods can be verified, and are only accepted when they are listed or from a service provider whose
// metadata has such a key.
var mldsaSignatureMethods = dsig.SignatureMethods(func(method dsig.SignatureMethod) bool { return method.PublicKeyAlgorithm == x509.MLDSA })

// SupportedSignatureMethods and SupportedDigestMethods are every algorithm that can be verified, which a list
// that is configured may name.
var (
	SupportedSignatureMethods = slices.Concat(DefaultSignatureMethods, SHA1SignatureMethods, mldsaSignatureMethods)
	SupportedDigestMethods    = slices.Concat(DefaultDigestMethods, sha1DigestMethods)
)
