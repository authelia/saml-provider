package samlidp

import (
	"crypto"
	"crypto/mlkem"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/base64binary"
)

// parseMLKEMPublicKey returns the key of der, a SubjectPublicKeyInfo, as an *[mlkem.EncapsulationKey768] or an
// *[mlkem.EncapsulationKey1024] (RFC 9935). It returns nil if der is one of any other key, and an error if it is not a
// SubjectPublicKeyInfo or the ML-KEM key in it is not valid.
//
// ASVS v5.0.0-11.2.1, v5.0.0-11.6.2: key exchange must use an approved algorithm from a validated implementation;
// crypto/mlkem checks the key against FIPS 203.
func parseMLKEMPublicKey(der []byte) (crypto.Encapsulator, error) {
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}

	rest, err := asn1.Unmarshal(der, &info)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot parse SubjectPublicKeyInfo: %w", errUnreadableKey, err)
	}

	is768, is1024 := info.Algorithm.Algorithm.Equal(oidMLKEM768), info.Algorithm.Algorithm.Equal(oidMLKEM1024)
	if !is768 && !is1024 {
		return nil, nil
	}

	// RFC 9935 §3 has the parameters be absent.
	if len(rest) != 0 || len(info.Algorithm.Parameters.FullBytes) != 0 || info.PublicKey.BitLength%8 != 0 {
		return nil, fmt.Errorf("%w: cannot parse ML-KEM public key: it is not a SubjectPublicKeyInfo of RFC 9935", errUnreadableKey)
	}

	if is768 {
		key, err := mlkem.NewEncapsulationKey768(info.PublicKey.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: cannot parse ML-KEM public key: %w", errUnreadableKey, err)
		}

		return key, nil
	}

	key, err := mlkem.NewEncapsulationKey1024(info.PublicKey.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot parse ML-KEM public key: %w", errUnreadableKey, err)
	}

	return key, nil
}

// mlkemKeyValueOf returns the first ML-KEM key that keyInfo gives as a dsig11:DEREncodedKeyValue (XML Signature 1.1
// §4.5.9), or nil if there is none. One that holds a key of another type is passed over, as is one that is empty, and
// one that can't be read is an error.
func mlkemKeyValueOf(k saml.KeyInfo) (crypto.Encapsulator, error) {
	for _, value := range k.DEREncodedKeyValues {
		der, err := base64binary.Decode(value)
		if err != nil {
			return nil, fmt.Errorf("%w: cannot decode DEREncodedKeyValue: %w", errUnreadableKey, err)
		}

		if len(der) == 0 {
			continue
		}

		if key, err := parseMLKEMPublicKey(der); key != nil || err != nil {
			return key, err
		}
	}

	return nil, nil
}
