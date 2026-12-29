// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"authelia.com/provider/saml/internal/rsakey"
)

// ecdsaSignature is the DER structure crypto.Signer and x509.Certificate.CheckSignature use.
type ecdsaSignature struct {
	R, S *big.Int
}

// ecdsaFieldSize returns the size of r and s in a signature, which is the size of the base point
// order of the curve in bytes.
func ecdsaFieldSize(public *ecdsa.PublicKey) int {
	return (public.Curve.Params().N.BitLen() + 7) / 8
}

// ecdsaDERToRaw converts a DER signature to the r||s form required by XML Signature 1.1 §6.4.3,
// where each value is padded to the size of the curve.
func ecdsaDERToRaw(public *ecdsa.PublicKey, der []byte) ([]byte, error) {
	var signature ecdsaSignature
	rest, err := asn1.Unmarshal(der, &signature)
	if err != nil {
		return nil, fmt.Errorf("invalid ECDSA signature from signer: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("invalid ECDSA signature from signer: trailing data")
	}

	size := ecdsaFieldSize(public)
	for _, value := range []*big.Int{signature.R, signature.S} {
		if value.Sign() <= 0 || value.BitLen() > size*8 {
			return nil, errors.New("invalid ECDSA signature from signer: value out of range")
		}
	}

	raw := make([]byte, 2*size)
	signature.R.FillBytes(raw[:size])
	signature.S.FillBytes(raw[size:])
	return raw, nil
}

// ecdsaRawToDER converts an r||s signature to DER. Any other length is rejected, which includes DER
// signatures, because XML Signature does not allow them.
func ecdsaRawToDER(public *ecdsa.PublicKey, raw []byte) ([]byte, error) {
	size := ecdsaFieldSize(public)
	if len(raw) != 2*size {
		return nil, fmt.Errorf("invalid ECDSA signature length %d, expected %d", len(raw), 2*size)
	}
	return asn1.Marshal(ecdsaSignature{
		R: new(big.Int).SetBytes(raw[:size]),
		S: new(big.Int).SetBytes(raw[size:]),
	})
}

// VerifyECDSA verifies a signature over digest, which is r||s with each value of the size of the curve (XML Signature
// 1.1 §6.4.3). With acceptDER it may instead be the DER of an Ecdsa-Sig-Value (RFC 3279 §2.2.3), which XML Signature
// doesn't allow and some implementations write. A signature of the length of r||s is read as that first, as a DER
// signature with small values can have the same length. Either way it is only valid if the key made it.
func VerifyECDSA(public *ecdsa.PublicKey, digest, signature []byte, acceptDER bool) error {
	der, err := ecdsaRawToDER(public, signature)
	if err == nil && ecdsa.VerifyASN1(public, digest, der) {
		return nil
	}

	if acceptDER && ecdsa.VerifyASN1(public, digest, signature) {
		return nil
	}

	if err != nil {
		return err
	}

	return errors.New("ECDSA verification failure")
}

// Verify verifies a decoded SignatureValue, or a signature of a binding, over signed against the public key, which is that of a certificate or one
// that is trusted without a certificate, such as the key of a ds:KeyValue. The signature algorithm must be one for
// the type of the key: RSASSA-PKCS1-v1_5 for an RSA key (XML Signature §6.4.2), and ECDSA for an elliptic curve
// key, whose signature is r||s (XML Signature 1.1 §6.4.3), or as well in DER if acceptDER is set. An ML-DSA key must be of
// the parameter set of the algorithm, and its signature is over signed itself with an empty context string. An RSA
// key longer than rsakey.MaximumSize verifies nothing.
//
// ASVS v5.0.0-11.2.1: industry-validated implementations are to be used for cryptographic operations, and each
// verification is that of the standard library.
func Verify(public crypto.PublicKey, method SignatureMethod, signed, signature []byte, acceptDER bool) error {
	algorithm, hash := method.Algorithm, method.Hash

	if key, ok := public.(*mldsa.PublicKey); ok {
		if !method.IsFor(key) {
			return fmt.Errorf("cannot verify signature: algorithm %s is not the one for an %s key", algorithm, key.Parameters())
		}

		return mldsa.Verify(key, signed, signature, nil)
	}

	// ASVS v5.0.0-9.1.2: an algorithm must not be used with a key of another type, which would confuse the two.
	if !method.IsFor(public) {
		return fmt.Errorf("cannot verify signature: algorithm %s is not one for a key of type %T", algorithm, public)
	}

	if !hash.Available() {
		return fmt.Errorf("cannot verify signature: algorithm %s is not supported", algorithm)
	}

	h := hash.New()
	h.Write(signed)
	digest := h.Sum(nil)

	switch public := public.(type) {
	case *rsa.PublicKey:
		// crypto/rsa works in proportion to the square of the size of the key before it looks at the signature.
		if err := rsakey.Check(public); err != nil {
			return fmt.Errorf("cannot verify signature: %w", err)
		}

		// MISS ASVS v5.0.0-11.6.1: only approved signature algorithms are to be used, and RSASSA-PKCS1-v1_5 is
		// disallowed. RSASSA-PSS isn't implemented.
		return rsa.VerifyPKCS1v15(public, hash, digest, signature)
	case *ecdsa.PublicKey:
		return VerifyECDSA(public, digest, signature, acceptDER)
	default:
		return fmt.Errorf("cannot verify signature: unsupported public key type %T", public)
	}
}

// DefaultECDSASignatureMethod returns the signature method whose hash matches the strength of the
// curve of the key.
//
// ASVS v5.0.0-11.4.3, v5.0.0-11.6.1: a signature has to use an approved algorithm and a hash function with an output of
// at least 256 bits.
func DefaultECDSASignatureMethod(public *ecdsa.PublicKey) string {
	switch size := public.Curve.Params().N.BitLen(); {
	case size <= 256:
		return ECDSASHA256SignatureMethod
	case size <= 384:
		return ECDSASHA384SignatureMethod
	default:
		return ECDSASHA512SignatureMethod
	}
}
