// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"slices"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/sigverify"
)

// SigningKeySupportedMethods returns every signature method that the type of the key can sign with.
func SigningKeySupportedMethods(k saml.SigningKey) []string {
	switch public := k.Certificate.PublicKey.(type) {
	case *rsa.PublicKey:
		return rsaSignatureMethods
	case *ecdsa.PublicKey:
		return ecdsaSignatureMethods
	case *mldsa.PublicKey:
		return []string{dsig.MLDSASignatureMethod(public)}
	default:
		return nil
	}
}

// SigningKeyMethods returns the signature methods that are negotiated for the key, the preferred one first.
func SigningKeyMethods(k saml.SigningKey) []string {
	if len(k.SignatureMethods) != 0 {
		return k.SignatureMethods
	}

	if SigningKeyIsMLDSA(k) {
		return SigningKeySupportedMethods(k)
	}

	public, ok := k.Certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return sigverify.NegotiatedRSASignatureMethods
	}

	preferred := dsig.DefaultECDSASignatureMethod(public)

	return append([]string{preferred}, slices.DeleteFunc(slices.Clone(sigverify.NegotiatedECDSASignatureMethods), func(method string) bool {
		return method == preferred
	})...)
}

// SigningKeyIsMLDSA returns whether the key is an ML-DSA key.
func SigningKeyIsMLDSA(k saml.SigningKey) bool {
	_, ok := k.Certificate.PublicKey.(*mldsa.PublicKey)

	return ok
}

// SigningKeyBits returns the size of the key as an alg:SigningMethod bounds it: the modulus of an RSA key, the size of
// the curve of an ECDSA key, and that of the public key of an ML-DSA key, which its algorithm fixes.
func SigningKeyBits(k saml.SigningKey) int {
	switch public := k.Certificate.PublicKey.(type) {
	case *rsa.PublicKey:
		return public.N.BitLen()
	case *ecdsa.PublicKey:
		return public.Curve.Params().BitSize
	case *mldsa.PublicKey:
		return public.Parameters().PublicKeySize() * 8
	default:
		return 0
	}
}

// NegotiateSigningKey returns the first of the methods that the service provider lists which one of keys can sign with,
// and the index of the first such key. It returns false if there is none.
//
// ASVS v5.0.0-9.1.2: only algorithms on an allowlist may create a token, so what the peer lists only chooses among
// those that are allowed for a key.
func NegotiateSigningKey(listed []saml.SigningMethod, keys []saml.SigningKey) (index int, method string, ok bool) {
	for _, candidate := range listed {
		index = slices.IndexFunc(keys, func(key saml.SigningKey) bool {
			return slices.Contains(SigningKeyMethods(key), candidate.Algorithm) && signingMethodAllows(candidate, SigningKeyBits(key))
		})
		if index >= 0 {
			return index, candidate.Algorithm, true
		}
	}

	return 0, "", false
}
