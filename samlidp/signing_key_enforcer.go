package samlidp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/rsakey"
)

// ServiceProviderSigningKey is a key of a service provider that the identity provider is about to verify a signature
// with, as its metadata gives it: as a certificate, as a bare key in a ds:KeyValue, or as both (MetaIOP §2.5.1).
type ServiceProviderSigningKey struct {
	// Certificate is the certificate that the KeyDescriptor holds, or nil when it gives the key only as a
	// ds:KeyValue.
	Certificate *x509.Certificate

	// PublicKey is the key that the signature is verified with: that of Certificate, or else of the ds:RSAKeyValue. It
	// is never nil when a SigningKeyEnforcer is asked.
	PublicKey crypto.PublicKey
}

// SigningKeyEnforcer is an interface used by Provider to decide whether a signature may be verified with a key in the
// metadata of a service provider, which allows the decision to differ for each service provider. The default
// implementation is DefaultSigningKeyEnforcer, which is used if no SigningKeyEnforcer is specified. It is not asked
// about the SigningKeys of the identity provider.
type SigningKeyEnforcer interface {
	// EnforceSigningKey returns an error if key, which is one that serviceProvider may sign with by its metadata, must
	// not be trusted for the message of ctx. The key then verifies nothing, as if the metadata didn't have it, and the
	// other keys of the service provider are still tried. A signature that none of them verifies is refused, and the
	// error is in the debug message of that refusal.
	//
	// It is asked about every key before a signature on any binding is verified, but not about the validity period of a
	// certificate, for which there is Config.IgnoreSigningCertificateValidityPeriod. TLSClientCertificateAuthenticator
	// asks it as well, about the keys that a service provider may use for TLS.
	EnforceSigningKey(ctx context.Context, serviceProvider *saml.EntityDescriptor, key ServiceProviderSigningKey) error
}

// DefaultSigningKeyEnforcer is the default SigningKeyEnforcer. With no options set it refuses an RSA key shorter than
// DefaultMinimumRSAKeySize and an elliptic curve key on a curve of fewer than DefaultMinimumECKeySize bits, which are
// the smallest that SAML2Int allows a deployment to use (SDP-MD06 and SDP-MD07), whether the metadata gives the key as
// a certificate or as a ds:KeyValue. Whoever finds the private key of a weak one can sign as the service provider. It
// also refuses an RSA key longer than MaximumRSAKeySize, which no option changes.
//
// A smaller key is only trusted if the option for its type is set lower, which is for every service provider. To trust
// the key of one service provider only, write a SigningKeyEnforcer that asks a DefaultSigningKeyEnforcer with that
// option for the service provider, and one without it for every other.
type DefaultSigningKeyEnforcer struct {
	// MinimumRSAKeySize is the shortest RSA key that is trusted, in bits. Defaults to DefaultMinimumRSAKeySize. It may
	// be set lower to trust legacy keys, or higher to be stricter. crypto/rsa verifies nothing with a key shorter than
	// 1024 bits whatever this is set to, unless GODEBUG has rsa1024min=0.
	MinimumRSAKeySize int

	// MinimumECKeySize is the size in bits of the smallest curve of an elliptic curve key that is trusted. Defaults to
	// DefaultMinimumECKeySize. It may be set to 224 to trust a key on P-224, or higher to be stricter.
	MinimumECKeySize int
}

// EnforceSigningKey implements SigningKeyEnforcer.
//
// ASVS v5.0.0-9.1.3: the key that validates a token must be trusted; one of the metadata that is too small, too large
// or of another type is not.
func (e DefaultSigningKeyEnforcer) EnforceSigningKey(_ context.Context, _ *saml.EntityDescriptor, key ServiceProviderSigningKey) error {
	switch public := key.PublicKey.(type) {
	case *rsa.PublicKey:
		if size, minimum := public.N.BitLen(), e.minimumKeySize(x509.RSA); size < minimum {
			return fmt.Errorf("the RSA key is %d-bit, shorter than the minimum of %d bits", size, minimum)
		}

		return rsakey.Check(public)
	case *ecdsa.PublicKey:
		if size, minimum := public.Curve.Params().BitSize, e.minimumKeySize(x509.ECDSA); size < minimum {
			return fmt.Errorf("the elliptic curve key is on a %d-bit curve, smaller than the minimum of %d bits", size, minimum)
		}
	case *mldsa.PublicKey:
		// Every parameter set of FIPS 204 is stronger than the smallest RSA key that is trusted.
		return nil
	default:
		return errors.New("the key is not an RSA, elliptic curve or ML-DSA public key")
	}

	return nil
}

// minimumKeySize returns the size in bits of the smallest key of the type that is trusted, or 0 for another type.
func (e DefaultSigningKeyEnforcer) minimumKeySize(algorithm x509.PublicKeyAlgorithm) int {
	switch algorithm {
	case x509.RSA:
		if e.MinimumRSAKeySize > 0 {
			return e.MinimumRSAKeySize
		}

		// DEFAULT MISS ASVS v5.0.0-11.2.3: keys must have at least 128 bits of security; RSA with 2048 bits has 112.
		// Set MinimumRSAKeySize to 3072.
		return saml.DefaultMinimumRSAKeySize
	case x509.ECDSA:
		if e.MinimumECKeySize > 0 {
			return e.MinimumECKeySize
		}

		// ASVS v5.0.0-11.2.3: keys must have at least 128 bits of security, which a curve of 256 bits has.
		return saml.DefaultMinimumECKeySize
	default:
		return 0
	}
}

// signingKeyEnforcer returns the SigningKeyEnforcer of the identity provider, or the default.
func (idp *Provider) signingKeyEnforcer(ctx context.Context) SigningKeyEnforcer {
	if enforcer := idp.Config.GetSigningKeyEnforcer(ctx); enforcer != nil {
		return enforcer
	}

	return DefaultSigningKeyEnforcer{}
}

var (
	_ SigningKeyEnforcer = DefaultSigningKeyEnforcer{}
)
