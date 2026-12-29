// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/base64binary"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
)

// signaturePolicy returns the algorithms that the identity provider accepts on a signature of the service provider
// whose metadata is given, or an error if it is configured with an algorithm it can't verify. The methods of
// SignatureVerificationConfigProvider are asked with a context which carries the metadata, which
// ServiceProviderFromContext returns. A nil metadata is for what no service provider signed, such as the algorithms
// that the metadata of the identity provider lists.
//
// ASVS v5.0.0-9.1.2, v5.0.0-11.4.1, v5.0.0-11.4.3: only algorithms on an allowlist may verify a signature, with a hash
// that resists collisions. What SignatureMethods and DigestMethods don't list is refused, and SHA-1 is not in their
// defaults.
//
// DEFAULT MISS ASVS v5.0.0-11.6.1: only approved signature algorithms may be used. The default list accepts RSA with
// PKCS#1 v1.5 padding, which ASVS disallows, so SignatureMethods has to be set to the ECDSA ones.
func (idp *Provider) signaturePolicy(ctx context.Context, metadata *saml.EntityDescriptor) (*sigverify.Policy, error) {
	if metadata != nil {
		ctx = context.WithValue(ctx, serviceProviderContextKey{}, metadata)
	}

	policy, err := sigverify.NewPolicy("samlidp.Config", idp.Config.GetSignatureMethods(ctx), idp.Config.GetDigestMethods(ctx), idp.Config.GetRequireExclusiveCanonicalization(ctx))
	if err != nil {
		return nil, err
	}

	policy.IgnoreCertificateValidityPeriod = idp.Config.GetIgnoreSigningCertificateValidityPeriod(ctx)
	policy.AcceptDERSignatures = idp.Config.GetAcceptDERSignatures(ctx)
	policy.Clock = idp.Config.GetClock(ctx)

	if metadata != nil {
		if len(idp.Config.GetSignatureMethods(ctx)) == 0 {
			policy.SignatureMethods = slices.Concat(policy.SignatureMethods, registeredMLDSAMethods(metadata))
		}

		enforcer := idp.signingKeyEnforcer(ctx)

		policy.EnforceKey = func(key sigverify.Key) error {
			return enforcer.EnforceSigningKey(ctx, metadata, serviceProviderKeyOf(key))
		}
	}

	return policy, nil
}

// registeredMLDSAMethods returns the signature method of each ML-DSA signing key in the metadata of a service provider.
// Registering such a key is what opts in to ML-DSA, for that service provider alone.
//
// ASVS v5.0.0-11.2.2: post-quantum algorithms must be able to take over. A service provider opts in to ML-DSA by
// registering such a key.
func registeredMLDSAMethods(metadata *saml.EntityDescriptor) []string {
	// Whoever verifies a signature reads the keys too, and reports the error.
	keys, err := serviceProviderSigningKeys(metadata)
	if err != nil {
		return nil
	}

	var methods []string

	for _, key := range keys {
		if public, ok := key.PublicKey.(*mldsa.PublicKey); ok {
			if method := dsig.MLDSASignatureMethod(public); !slices.Contains(methods, method) {
				methods = append(methods, method)
			}
		}
	}

	return methods
}

// serviceProviderContextKey is the key of the metadata of the service provider in the context that
// SignatureVerificationConfigProvider is asked with.
type serviceProviderContextKey struct{}

// ServiceProviderFromContext returns the metadata of the service provider whose message the identity provider
// verifies the signature of, or nil if there is none. It is set in the context that the methods of
// SignatureVerificationConfigProvider are asked with for every message that a service provider signs: an
// AuthnRequest on any binding, including that of the Enhanced Client or Proxy profile, a LogoutRequest or
// LogoutResponse on the front or the back channel, a ManageNameIDRequest or ManageNameIDResponse, a
// NameIDMappingRequest, an ArtifactResolve, and the requests of the assertion query and request protocol. It is
// the metadata of the Issuer of the message, which the identity provider looked up to find the keys that the
// signature is verified with (SAMLMeta §2.4.1.1), so that the algorithms that are accepted can differ for each
// service provider, such as to accept RSA-SHA1 from one that can sign with nothing else.
//
// The metadata of the identity provider lists the algorithms that are given for a context without a service
// provider (Metadata Profile for Algorithm Support §2.4), as it is the same for every service provider. One that
// is accepted from some service providers only is therefore not listed unless it is in those lists too.
func ServiceProviderFromContext(ctx context.Context) *saml.EntityDescriptor {
	metadata, _ := ctx.Value(serviceProviderContextKey{}).(*saml.EntityDescriptor)

	return metadata
}

// verifyAuthnRequestSignature verifies any signature on the request, and returns an error if there is
// none and one is required. ServiceProviderMetadata must be set. An error that is not a StatusError is
// ErrInvalidSignature to the caller.
//
// It sets requestEl to the element of the request, which is the content that the signature covers if there is one.
// An enveloped signature covers the element that it verifies (HTTP-POST, and the SOAP binding of the Enhanced
// Client or Proxy profile, whose message is taken out of its envelope first). The signature of the HTTP-Redirect
// binding is over the SAMLRequest parameter as it was received (SAMLBind §3.4.4.1), so it covers every byte that
// RequestBuffer was inflated from, and the whole of the document. That of the HTTP-POST-SimpleSign binding is over
// RequestBuffer itself.
//
// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: a signature must be validated before the contents are accepted, with keys from a
// trusted source. Any signature must be valid under a key in the registered metadata, whatever the KeyInfo of the
// request says.
//
//nolint:gocyclo // Complexity is inherent to the specification being implemented.
func (req *AuthnRequest) verifyAuthnRequestSignature() error {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(req.RequestBuffer); err != nil {
		return err
	}

	if doc.Root() == nil {
		return errors.New("request has no root element")
	}

	req.requestEl = doc.Root()

	signatureEl, err := samlcore.FindChild(doc.Root(), "http://www.w3.org/2000/09/xmldsig#", "Signature")
	if err != nil {
		return err
	}

	detached := samlcore.DetachedSignature{RedirectQuery: req.RedirectQuery, Simple: req.SimpleSignature, Message: req.RequestBuffer, RelayState: req.RelayState}

	if !detached.Present() && signatureEl == nil {
		// DEFAULT MISS ASVS v5.0.0-4.1.5: messages that pass through several systems should have their own signature. A
		// request without one is accepted unless WantAuthnRequestsSigned is set or the metadata has
		// AuthnRequestsSigned.
		if req.IDP.Config.GetWantAuthnRequestsSigned(samlcore.RequestContext(req.HTTPRequest)) || req.serviceProviderSignsAuthnRequests() {
			return saml.ErrSignatureRequired.WithDebug("request is not signed")
		}

		return nil
	}

	keys, err := req.serviceProviderSigningKeys()
	if err != nil {
		return saml.ErrServerError.WithDebugError(err)
	}

	if len(keys) == 0 {
		return errors.New("request is signed but the service provider has no signing key")
	}

	// A list that can't be used is a fault of the identity provider, and not of the requester.
	policy, err := req.IDP.signaturePolicy(samlcore.RequestContext(req.HTTPRequest), req.serviceProviderMetadata)
	if err != nil {
		return saml.ErrServerError.WithDebugError(err)
	}

	if err := detached.Verify("SAMLRequest", keys, policy); err != nil {
		return fmt.Errorf("invalid request signature: %w", err)
	}

	if signatureEl != nil {
		verified, err := sigverify.VerifyEnveloped(doc.Root(), keys, policy)
		if err != nil {
			return fmt.Errorf("invalid request signature: %w", err)
		}

		if err := req.useVerifiedRequest(verified); err != nil {
			return err
		}

		req.requestEl = verified
	}

	// SAMLBind §3.4.5.2 and §3.5.5.2 and SimpleSign §2.4 require this of a signed message on the browser bindings. The
	// value is checked against the SSO URL later, by checkRequestStage. The SOAP binding has no such rule, and a
	// request of the Enhanced Client or Proxy profile is signed before its destination is known (see
	// checkRequestStage).
	if req.Request.Destination == "" && req.binding != saml.SOAPBinding {
		return errors.New("signed request has no destination")
	}

	req.requestAuthenticated = true

	return nil
}

// useVerifiedRequest replaces Request with the content that the signature covers, and repeats the
// trust checks that were made on the original.
//
// The original can't be trusted even with a valid signature. Exclusive canonicalization drops unused
// namespace declarations, so xmlns:IssueInstant="..." doesn't change the digest, while encoding/xml
// matches attributes on their local name in any namespace and would read it as the IssueInstant.
//
// ASVS v5.0.0-1.5.3, v5.0.0-9.1.1: parsers must agree on the data, and only what is signed may be accepted. The request
// is read again from the element that the signature covers, and the original is dropped.
func (req *AuthnRequest) useVerifiedRequest(verified *etree.Element) error {
	serviceProviderID := req.Request.Issuer.Value

	req.Request = saml.AuthnRequest{}
	if err := samlcore.UnmarshalElement(verified, &req.Request); err != nil {
		return err
	}

	if err := req.checkTrust(); err != nil {
		return err
	}

	if req.Request.Issuer.Value != serviceProviderID {
		return errors.New("signed request has a different issuer")
	}

	return nil
}

// serviceProviderSignsAuthnRequests returns true if any SPSSODescriptor declares that its requests
// are signed. All are considered because the descriptor in use is selected by the ACS in the request,
// which must not be able to avoid the signature.
//
// ASVS v5.0.0-2.2.2: a control must not rely on what the client chooses. Every descriptor is looked at, so that the
// endpoint in the request can't avoid the signature.
func (req *AuthnRequest) serviceProviderSignsAuthnRequests() bool {
	for _, descriptor := range req.serviceProviderMetadata.SPSSODescriptors {
		if descriptor.AuthnRequestsSigned != nil && *descriptor.AuthnRequestsSigned {
			return true
		}
	}

	return false
}

// serviceProviderKeyOf returns the key as a SigningKeyEnforcer is asked about it.
func serviceProviderKeyOf(k sigverify.Key) ServiceProviderSigningKey {
	return ServiceProviderSigningKey{Certificate: k.Certificate, PublicKey: k.PublicKey}
}

// serviceProviderSigningKeys returns the keys that the service provider may sign with.
func (req *AuthnRequest) serviceProviderSigningKeys() ([]sigverify.Key, error) {
	return serviceProviderSigningKeys(req.serviceProviderMetadata)
}

// serviceProviderSigningKeys returns the keys that a service provider may sign with, according to its metadata:
// those of every KeyDescriptor of its SPSSODescriptors whose use is signing, or which has no use and so is for
// both signing and encryption (SAMLMeta §2.4.1.1).
//
// MetaIOP §2.6.1 requires the two representations of a key that are read to be supported, and they are read as
// they are for an encryption key (see keyDescriptorEncryptionKey): the X509Certificates of the descriptor, and if
// none of them holds a certificate the first ds:KeyValue with an RSAKeyValue. When there are both they must
// represent the same key (MetaIOP §2.5.1), and the certificate is the one used. A KeyValue which holds anything
// but an RSAKeyValue, such as a DSAKeyValue or an ECKeyValue, gives no key that can be used and is passed over, as
// is a descriptor which only names its key with a KeyName.
//
// A certificate or an RSAKeyValue which is present and can't be parsed is an error instead, as the metadata is
// then broken rather than merely of no use. A ds:KeyValue has no validity period and no key usage that could be
// checked. The size of a key is not checked here, but by the SigningKeyEnforcer when the key is used.
//
// ASVS v5.0.0-9.1.3: keys must come from trusted sources that are configured for the issuer. They are those of the
// registered metadata of the service provider alone.
func serviceProviderSigningKeys(metadata *saml.EntityDescriptor) ([]sigverify.Key, error) {
	var keys []sigverify.Key

	for _, descriptor := range metadata.SPSSODescriptors {
		for _, keyDescriptor := range descriptor.KeyDescriptors {
			if keyDescriptor.Use != "signing" && keyDescriptor.Use != "" {
				continue
			}

			certificates, err := keyDescriptorSigningCertificates(&keyDescriptor)
			if err != nil {
				return nil, err
			}

			if len(certificates) != 0 {
				keys = append(keys, sigverify.CertificateKeys(certificates)...)

				continue
			}

			public, err := keyDescriptorSigningKeyValue(&keyDescriptor)
			if err != nil {
				return nil, err
			}

			if public != nil {
				keys = append(keys, sigverify.Key{PublicKey: public})
			}
		}
	}

	return keys, nil
}

// keyDescriptorSigningCertificates returns the certificates of keyDescriptor that the service provider may sign
// with. An X509Certificate that is empty holds none.
func keyDescriptorSigningCertificates(keyDescriptor *saml.KeyDescriptor) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate

	for _, certificate := range keyDescriptor.KeyInfo.X509Data.X509Certificates {
		der, err := base64binary.Decode(certificate.Data)
		if err != nil {
			return nil, fmt.Errorf("cannot decode service provider certificate: %w", err)
		}
		// samlsp.Provider.Metadata concatenates any intermediates after the certificate. Those aren't what the service
		// provider signs with, and must not become trusted signers.
		//
		// ASVS v5.0.0-9.1.3: keys must come from trusted sources. Only the first certificate is trusted, and not the
		// authorities that issued it.
		parsed, err := x509.ParseCertificates(der)
		if err != nil {
			return nil, fmt.Errorf("cannot parse service provider certificate: %w", err)
		}

		if len(parsed) != 0 {
			certificates = append(certificates, parsed[0])
		}
	}

	return certificates, nil
}

// keyDescriptorSigningKeyValue returns the key of the first ds:KeyValue of keyDescriptor which holds an
// RSAKeyValue, or nil if there is none.
func keyDescriptorSigningKeyValue(keyDescriptor *saml.KeyDescriptor) (*rsa.PublicKey, error) {
	for _, keyValue := range keyDescriptor.KeyInfo.KeyValues {
		if keyValue.RSAKeyValue == nil {
			continue
		}

		public, err := keyValue.RSAKeyValue.PublicKey()
		if err != nil {
			return nil, fmt.Errorf("cannot parse service provider key value: %w", err)
		}

		return public, nil
	}

	return nil, nil
}
