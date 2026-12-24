// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"slices"
)

// SignatureMethod is a signature algorithm of XML Signature that can be signed and verified with.
type SignatureMethod struct {
	// Identifier is the URI that names the algorithm in a SignatureMethod, and in the SigAlg of a signature on the
	// HTTP-Redirect binding.
	Identifier string

	// PublicKeyAlgorithm is the type of the key that signs with the algorithm.
	PublicKeyAlgorithm x509.PublicKeyAlgorithm

	// Hash is the hash of what is signed. It is zero for ML-DSA, which signs the message itself.
	Hash crypto.Hash

	// Algorithm is the algorithm under the name that crypto/x509 gives it.
	Algorithm x509.SignatureAlgorithm
}

// signatureMethods is every signature method, those for an RSA key and then those for an ECDSA key, each from the
// weakest hash, and then those for an ML-DSA key from the weakest parameter set.
var signatureMethods = []SignatureMethod{
	{RSASHA1SignatureMethod, x509.RSA, crypto.SHA1, x509.SHA1WithRSA},
	{RSASHA256SignatureMethod, x509.RSA, crypto.SHA256, x509.SHA256WithRSA},
	{RSASHA384SignatureMethod, x509.RSA, crypto.SHA384, x509.SHA384WithRSA},
	{RSASHA512SignatureMethod, x509.RSA, crypto.SHA512, x509.SHA512WithRSA},
	{ECDSASHA1SignatureMethod, x509.ECDSA, crypto.SHA1, x509.ECDSAWithSHA1},
	{ECDSASHA256SignatureMethod, x509.ECDSA, crypto.SHA256, x509.ECDSAWithSHA256},
	{ECDSASHA384SignatureMethod, x509.ECDSA, crypto.SHA384, x509.ECDSAWithSHA384},
	{ECDSASHA512SignatureMethod, x509.ECDSA, crypto.SHA512, x509.ECDSAWithSHA512},
	{MLDSA44SignatureMethod, x509.MLDSA, 0, x509.MLDSA44},
	{MLDSA65SignatureMethod, x509.MLDSA, 0, x509.MLDSA65},
	{MLDSA87SignatureMethod, x509.MLDSA, 0, x509.MLDSA87},
}

// mldsaParameters is the parameter set of the keys that each signature method of ML-DSA is for.
var mldsaParameters = map[string]mldsa.Parameters{
	MLDSA44SignatureMethod: mldsa.MLDSA44(),
	MLDSA65SignatureMethod: mldsa.MLDSA65(),
	MLDSA87SignatureMethod: mldsa.MLDSA87(),
}

// MLDSASignatureMethod returns the identifier of the one signature method of an ML-DSA key.
func MLDSASignatureMethod(public *mldsa.PublicKey) string {
	method, _ := lookupSignatureMethod(func(method SignatureMethod) bool { return method.IsFor(public) })

	return method.Identifier
}

// IsFor returns whether the key of public signs with the method: whether it is of its type and, for ML-DSA, of its
// parameter set.
func (m SignatureMethod) IsFor(public crypto.PublicKey) bool {
	if key, ok := public.(*mldsa.PublicKey); ok && key != nil {
		parameters, ok := mldsaParameters[m.Identifier]

		return ok && parameters == key.Parameters()
	}

	return m.PublicKeyAlgorithm != x509.MLDSA && m.PublicKeyAlgorithm == PublicKeyAlgorithm(public)
}

// digestHash returns the hash of the DigestMethod of a Reference when none is chosen: that of the signature method, or
// for ML-DSA, which has none, the one that is as strong against collisions as the parameter set.
func (m SignatureMethod) digestHash() crypto.Hash {
	switch m.Identifier {
	case MLDSA44SignatureMethod:
		return crypto.SHA256
	case MLDSA65SignatureMethod:
		return crypto.SHA384
	case MLDSA87SignatureMethod:
		return crypto.SHA512
	default:
		return m.Hash
	}
}

// SignatureMethods returns the identifier of every signature method for which keep returns true, in the order of
// signatureMethods.
func SignatureMethods(keep func(SignatureMethod) bool) []string {
	var identifiers []string

	for _, method := range signatureMethods {
		if keep(method) {
			identifiers = append(identifiers, method.Identifier)
		}
	}

	return identifiers
}

// LookupSignatureMethod returns the signature method whose identifier is identifier, and whether there is one.
func LookupSignatureMethod(identifier string) (SignatureMethod, bool) {
	return lookupSignatureMethod(func(method SignatureMethod) bool { return method.Identifier == identifier })
}

func lookupSignatureMethod(match func(SignatureMethod) bool) (SignatureMethod, bool) {
	if i := slices.IndexFunc(signatureMethods, match); i >= 0 {
		return signatureMethods[i], true
	}

	return SignatureMethod{}, false
}

// PublicKeyAlgorithm returns the type of the public key, or x509.UnknownPublicKeyAlgorithm if it is of a type that
// can't sign with any signature method.
func PublicKeyAlgorithm(public crypto.PublicKey) x509.PublicKeyAlgorithm {
	switch public.(type) {
	case *rsa.PublicKey:
		return x509.RSA
	case *ecdsa.PublicKey:
		return x509.ECDSA
	case *mldsa.PublicKey:
		return x509.MLDSA
	default:
		return x509.UnknownPublicKeyAlgorithm
	}
}

// DefaultSignatureMethod returns the identifier of the signature method that the key of public signs with when none is
// chosen: RSA with SHA-256 for an RSA key, and for an ECDSA key that of DefaultECDSASignatureMethod. It is empty for a
// key of another type, which includes an ML-DSA key, as its identifiers are those of a draft that few support.
func DefaultSignatureMethod(public crypto.PublicKey) string {
	switch public := public.(type) {
	case *rsa.PublicKey:
		return RSASHA256SignatureMethod
	case *ecdsa.PublicKey:
		return DefaultECDSASignatureMethod(public)
	default:
		return ""
	}
}
