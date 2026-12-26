// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/base64binary"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlutil"
)

// signaturePolicy is the algorithms that a signature is accepted with, and whether its canonicalization must be
// exclusive, which is the RequireExclusiveCanonicalization of dsig.ValidationContext.
type signaturePolicy struct {
	signatureMethods []string
	digestMethods    []string

	requireExclusiveCanonicalization bool

	// ignoreCertificateValidityPeriod is whether the key of a certificate that is expired or not yet valid
	// verifies a signature.
	ignoreCertificateValidityPeriod bool

	// acceptDERSignatures is whether an ECDSA signature may be in DER, as well as the r||s of XML Signature.
	acceptDERSignatures bool

	// clock gives the time that a certificate must be valid at, which is that of the system if it is nil.
	clock Clock

	// enforceKey returns an error for a key that must not verify a signature. Nil allows every key.
	enforceKey func(key signatureVerificationKey) error
}

// allowedKeys returns the keys that may verify a signature, and the error for the first that may not, if there is one.
func (policy *signaturePolicy) allowedKeys(keys []signatureVerificationKey) (allowed []signatureVerificationKey, refused error) {
	if policy.enforceKey == nil {
		return keys, nil
	}

	for _, key := range keys {
		if err := policy.enforceKey(key); err == nil {
			allowed = append(allowed, key)
		} else if refused == nil {
			refused = fmt.Errorf("refusing a signing key in the metadata: %w", err)
		}
	}

	return allowed, refused
}

// withRefusedKey returns err, the error of a signature that no key verified, with refused, the error of allowedKeys, which
// is nil if there is none.
func withRefusedKey(err, refused error) error {
	if refused == nil {
		return err
	}

	return fmt.Errorf("%w (%w)", err, refused)
}

// newSignaturePolicy returns the policy of the lists of signature and digest methods, and of
// requireExclusiveCanonicalization, which are the fields of the type named owner. An empty list means the default,
// and an algorithm that can't be verified is an error.
func newSignaturePolicy(owner string, signatureMethods, digestMethods []string, requireExclusiveCanonicalization bool) (*signaturePolicy, error) {
	policy := &signaturePolicy{
		signatureMethods:                 defaultSignatureMethods,
		digestMethods:                    defaultDigestMethods,
		requireExclusiveCanonicalization: requireExclusiveCanonicalization,
	}

	if len(signatureMethods) != 0 {
		for _, algorithm := range signatureMethods {
			if !slices.Contains(supportedSignatureMethods, algorithm) {
				return nil, fmt.Errorf("%s.SignatureMethods: unsupported algorithm %q", owner, algorithm)
			}
		}

		policy.signatureMethods = signatureMethods
	}

	if len(digestMethods) != 0 {
		for _, algorithm := range digestMethods {
			if !slices.Contains(supportedDigestMethods, algorithm) {
				return nil, fmt.Errorf("%s.DigestMethods: unsupported algorithm %q", owner, algorithm)
			}
		}

		policy.digestMethods = digestMethods
	}

	return policy, nil
}

// acceptsSignatureAlgorithms returns an error unless the policy allows the SignatureMethod of sigEl, an XML
// signature, and the DigestMethod of each of its References. It is for a signature that is verified by other means
// than dsig, which holds a ValidationContext to the policy itself.
func (policy *signaturePolicy) acceptsSignatureAlgorithms(sigEl *etree.Element) error {
	signedInfoEl, err := xmlutil.FindOneChild(sigEl, xmlutil.XMLDSigNamespace, "SignedInfo")
	if err != nil {
		return err
	}

	methodEl, err := xmlutil.FindOneChild(signedInfoEl, xmlutil.XMLDSigNamespace, "SignatureMethod")
	if err != nil {
		return err
	}

	if algorithm := methodEl.SelectAttrValue("Algorithm", ""); !slices.Contains(policy.signatureMethods, algorithm) {
		return fmt.Errorf("signature method %s is not allowed", algorithm)
	}

	referenceEls, err := xmlutil.FindChildren(signedInfoEl, xmlutil.XMLDSigNamespace, "Reference")
	if err != nil {
		return err
	}

	for _, referenceEl := range referenceEls {
		digestEl, err := xmlutil.FindOneChild(referenceEl, xmlutil.XMLDSigNamespace, "DigestMethod")
		if err != nil {
			return err
		}

		if algorithm := digestEl.SelectAttrValue("Algorithm", ""); !slices.Contains(policy.digestMethods, algorithm) {
			return fmt.Errorf("digest method %s is not allowed", algorithm)
		}
	}

	return nil
}

// signaturePolicy returns the algorithms that the identity provider accepts on a signature of the service provider
// whose metadata is given, or an error if it is configured with an algorithm it can't verify. The methods of
// SignatureVerificationConfigProvider are asked with a context which carries the metadata, which
// ServiceProviderFromContext returns. A nil metadata is for what no service provider signed, such as the algorithms
// that the metadata of the identity provider lists.
func (idp *IdentityProvider) signaturePolicy(ctx context.Context, metadata *EntityDescriptor) (*signaturePolicy, error) {
	if metadata != nil {
		ctx = context.WithValue(ctx, serviceProviderContextKey{}, metadata)
	}

	policy, err := newSignaturePolicy("IdentityProviderConfig", idp.Config.GetSignatureMethods(ctx), idp.Config.GetDigestMethods(ctx), idp.Config.GetRequireExclusiveCanonicalization(ctx))
	if err != nil {
		return nil, err
	}

	policy.ignoreCertificateValidityPeriod = idp.Config.GetIgnoreSigningCertificateValidityPeriod(ctx)
	policy.acceptDERSignatures = idp.Config.GetAcceptDERSignatures(ctx)
	policy.clock = idp.Config.GetClock(ctx)

	if metadata != nil {
		if len(idp.Config.GetSignatureMethods(ctx)) == 0 {
			policy.signatureMethods = slices.Concat(policy.signatureMethods, registeredMLDSAMethods(metadata))
		}

		enforcer := idp.signingKeyEnforcer(ctx)

		policy.enforceKey = func(key signatureVerificationKey) error {
			return enforcer.EnforceSigningKey(ctx, metadata, key.serviceProviderKey())
		}
	}

	return policy, nil
}

// registeredMLDSAMethods returns the signature method of each ML-DSA signing key in the metadata of a service provider.
// Registering such a key is what opts in to ML-DSA, for that service provider alone.
func registeredMLDSAMethods(metadata *EntityDescriptor) []string {
	// Whoever verifies a signature reads the keys too, and reports the error.
	keys, err := serviceProviderSigningKeys(metadata)
	if err != nil {
		return nil
	}

	var methods []string

	for _, key := range keys {
		if public, ok := key.publicKey.(*mldsa.PublicKey); ok {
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
func ServiceProviderFromContext(ctx context.Context) *EntityDescriptor {
	metadata, _ := ctx.Value(serviceProviderContextKey{}).(*EntityDescriptor)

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
//nolint:gocyclo // Complexity is inherent to the specification being implemented.
func (req *IdpAuthnRequest) verifyAuthnRequestSignature() error {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(req.RequestBuffer); err != nil {
		return err
	}

	if doc.Root() == nil {
		return errors.New("request has no root element")
	}

	req.requestEl = doc.Root()

	signatureEl, err := findChild(doc.Root(), "http://www.w3.org/2000/09/xmldsig#", "Signature")
	if err != nil {
		return err
	}

	detached := detachedSignature{redirectQuery: req.RedirectQuery, simple: req.SimpleSignature, message: req.RequestBuffer, relayState: req.RelayState}

	if !detached.present() && signatureEl == nil {
		if req.IDP.Config.GetWantAuthnRequestsSigned(requestContext(req.HTTPRequest)) || req.serviceProviderSignsAuthnRequests() {
			return ErrSignatureRequired.WithDebug("request is not signed")
		}

		return nil
	}

	keys, err := req.serviceProviderSigningKeys()
	if err != nil {
		return ErrServerError.WithDebugError(err)
	}

	if len(keys) == 0 {
		return errors.New("request is signed but the service provider has no signing key")
	}

	// A list that can't be used is a fault of the identity provider, and not of the requester.
	policy, err := req.IDP.signaturePolicy(requestContext(req.HTTPRequest), req.serviceProviderMetadata)
	if err != nil {
		return ErrServerError.WithDebugError(err)
	}

	if err := detached.verify("SAMLRequest", keys, policy); err != nil {
		return fmt.Errorf("invalid request signature: %w", err)
	}

	if signatureEl != nil {
		verified, err := verifyEnvelopedSignature(doc.Root(), keys, policy)
		if err != nil {
			return fmt.Errorf("invalid request signature: %w", err)
		}

		if err := req.useVerifiedRequest(verified); err != nil {
			return err
		}

		req.requestEl = verified
	}

	// SAMLBind §3.4.5.2 and §3.5.5.2 and SimpleSign §2.4 require this of a signed message on the browser bindings. The value is
	// checked against the SSO URL later, by checkRequestStage. The SOAP binding has no such rule, and a request of
	// the Enhanced Client or Proxy profile is signed before its destination is known (see checkRequestStage).
	if req.Request.Destination == "" && req.binding != SOAPBinding {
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
func (req *IdpAuthnRequest) useVerifiedRequest(verified *etree.Element) error {
	serviceProviderID := req.Request.Issuer.Value

	req.Request = AuthnRequest{}
	if err := unmarshalElement(verified, &req.Request); err != nil {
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
func (req *IdpAuthnRequest) serviceProviderSignsAuthnRequests() bool {
	for _, descriptor := range req.serviceProviderMetadata.SPSSODescriptors {
		if descriptor.AuthnRequestsSigned != nil && *descriptor.AuthnRequestsSigned {
			return true
		}
	}

	return false
}

// signatureVerificationKey is a key that a signature is verified with.
type signatureVerificationKey struct {
	// certificate is the certificate that the key was given in, or nil for a key that was given only as a
	// ds:KeyValue. There is then no validity period to check.
	certificate *x509.Certificate

	// publicKey is the key: that of certificate, or else of the ds:RSAKeyValue. It is never nil.
	publicKey crypto.PublicKey
}

// validAt returns true if now is within the validity period of the certificate of the key. A key that was given
// as a ds:KeyValue has no certificate, and so no validity period.
func (k signatureVerificationKey) validAt(now time.Time) bool {
	return k.certificate == nil || (!now.Before(k.certificate.NotBefore) && !now.After(k.certificate.NotAfter))
}

// serviceProviderKey returns the key as a SigningKeyEnforcer is asked about it.
func (k signatureVerificationKey) serviceProviderKey() ServiceProviderSigningKey {
	return ServiceProviderSigningKey{Certificate: k.certificate, PublicKey: k.publicKey}
}

// certificateVerificationKeys returns the keys of the certificates, for those who only trust certificates.
func certificateVerificationKeys(certificates []*x509.Certificate) []signatureVerificationKey {
	keys := make([]signatureVerificationKey, 0, len(certificates))

	for _, certificate := range certificates {
		keys = append(keys, signatureVerificationKey{certificate: certificate, publicKey: certificate.PublicKey})
	}

	return keys
}

// serviceProviderSigningKeys returns the keys that the service provider may sign with.
func (req *IdpAuthnRequest) serviceProviderSigningKeys() ([]signatureVerificationKey, error) {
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
func serviceProviderSigningKeys(metadata *EntityDescriptor) ([]signatureVerificationKey, error) {
	var keys []signatureVerificationKey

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
				keys = append(keys, certificateVerificationKeys(certificates)...)

				continue
			}

			public, err := keyDescriptorSigningKeyValue(&keyDescriptor)
			if err != nil {
				return nil, err
			}

			if public != nil {
				keys = append(keys, signatureVerificationKey{publicKey: public})
			}
		}
	}

	return keys, nil
}

// keyDescriptorSigningCertificates returns the certificates of keyDescriptor that the service provider may sign
// with. An X509Certificate that is empty holds none.
func keyDescriptorSigningCertificates(keyDescriptor *KeyDescriptor) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate

	for _, certificate := range keyDescriptor.KeyInfo.X509Data.X509Certificates {
		der, err := base64binary.Decode(certificate.Data)
		if err != nil {
			return nil, fmt.Errorf("cannot decode service provider certificate: %w", err)
		}
		// ServiceProvider.Metadata concatenates any intermediates after the certificate. Those
		// aren't what the service provider signs with, and must not become trusted signers.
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
func keyDescriptorSigningKeyValue(keyDescriptor *KeyDescriptor) (*rsa.PublicKey, error) {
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

// verifyEnvelopedSignature verifies the signature on el with any of the keys, and returns the content that it
// covers. They are tried in turn. A signature made with a signature method that the policy doesn't list, or with a
// Reference whose digest method it doesn't list, is refused as one that doesn't verify is.
//
// A key verifies a signature whatever the KeyInfo of the signature holds: MetaIOP §2.6.1 has the key be what is
// trusted, and a certificate that the signer put in its signature says nothing that the metadata didn't. A key that
// has a certificate only does so while that certificate is valid, unless the policy ignores its validity period. A key
// that the policy doesn't allow is not tried.
func verifyEnvelopedSignature(el *etree.Element, keys []signatureVerificationKey, policy *signaturePolicy) (*etree.Element, error) {
	allowed, refused := policy.allowedKeys(keys)

	// Without a key nothing is verified, which must never be taken for a signature that is valid.
	err := errors.New("no key is allowed to verify the signature")

	for _, key := range allowed {
		var certificates []*x509.Certificate
		if key.certificate != nil {
			certificates = []*x509.Certificate{key.certificate}
		}

		validationContext, detached, contextErr := signatureValidationContext(el, certificates, policy)
		if contextErr != nil {
			return nil, contextErr
		}

		var verified *etree.Element

		if key.certificate != nil {
			verified, err = validationContext.Validate(detached)
		} else {
			verified, err = validationContext.ValidateWithKey(detached, key.publicKey)
		}

		if err == nil {
			return verified, nil
		}
	}

	return nil, withRefusedKey(err, refused)
}

// redirectParameters returns the undecoded values of the parameters which take part in a signature.
//
// The keys are decoded to match, and a repeat is an error, because [url.Values] also decodes the keys
// and returns the first value. Otherwise SAML%52equest=forged placed before the signed parameter
// would be the request that is processed, while this signature is checked over the signed one.
func redirectParameters(rawQuery string) (map[string]string, error) {
	parameters := map[string]string{}

	for _, pair := range strings.Split(rawQuery, "&") {
		rawKey, value, _ := strings.Cut(pair, "=")

		key, err := url.QueryUnescape(rawKey)
		if err != nil {
			return nil, errors.New("malformed query parameter")
		}

		switch key {
		case "SAMLRequest", "SAMLResponse", "RelayState", "SigAlg", "Signature":
			if _, repeated := parameters[key]; repeated {
				return nil, fmt.Errorf("repeated %s parameter", key)
			}

			parameters[key] = value
		}
	}

	return parameters, nil
}

// verifyRedirectSignature verifies the signature of the HTTP-Redirect binding. As SAMLBind §3.4.4.1
// requires, it covers the parameters as they were received rather than a new encoding of their values. A SigAlg
// that the policy doesn't list is refused as a signature that doesn't verify is. The digest methods of the policy
// have no part in it, as the signature is over the query itself and there is no Reference.
func verifyRedirectSignature(rawQuery, messageParameter string, keys []signatureVerificationKey, policy *signaturePolicy) error {
	parameters, err := redirectParameters(rawQuery)
	if err != nil {
		return err
	}

	for _, key := range []string{messageParameter, "SigAlg", "Signature"} {
		if _, ok := parameters[key]; !ok {
			return fmt.Errorf("missing %s parameter", key)
		}
	}

	signed := messageParameter + "=" + parameters[messageParameter]
	if relayState, ok := parameters["RelayState"]; ok {
		signed += "&RelayState=" + relayState
	}

	signed += "&SigAlg=" + parameters["SigAlg"]

	algorithm, err := url.QueryUnescape(parameters["SigAlg"])
	if err != nil {
		return errors.New("malformed SigAlg parameter")
	}

	encodedSignature, err := url.QueryUnescape(parameters["Signature"])
	if err != nil {
		return errors.New("malformed Signature parameter")
	}

	return verifyDetachedSignature(signed, algorithm, encodedSignature, keys, policy)
}

// verifyDetachedSignature verifies a signature over signed that is not an XML signature, with its algorithm and its
// value in base64, which may be wrapped. An algorithm that the policy doesn't list is refused.
func verifyDetachedSignature(signed, algorithm, encodedSignature string, keys []signatureVerificationKey, policy *signaturePolicy) error {
	method, ok := dsig.LookupSignatureMethod(algorithm)
	if !ok {
		return errors.New("unsupported signature algorithm")
	}

	if !slices.Contains(policy.signatureMethods, algorithm) {
		return fmt.Errorf("signature method %s is not allowed", algorithm)
	}

	signature, err := base64binary.Decode(encodedSignature)
	if err != nil {
		return errors.New("malformed Signature parameter")
	}

	now := timeutil.Now(policy.clock)
	allowed, refused := policy.allowedKeys(keys)

	for _, key := range allowed {
		if !policy.ignoreCertificateValidityPeriod && !key.validAt(now) {
			continue
		}

		if dsig.Verify(key.publicKey, method, []byte(signed), signature, policy.acceptDERSignatures) == nil {
			return nil
		}
	}

	return withRefusedKey(errors.New("no currently valid key verifies the signature"), refused)
}
