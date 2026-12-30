// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package sigverify

import (
	"crypto"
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

// Policy is the algorithms that a signature is accepted with, and whether its canonicalization must be
// exclusive, which is the RequireExclusiveCanonicalization of dsig.ValidationContext.
type Policy struct {
	SignatureMethods []string
	DigestMethods    []string

	RequireExclusiveCanonicalization bool

	// ignoreCertificateValidityPeriod is whether the key of a certificate that is expired or not yet valid
	// verifies a signature.
	IgnoreCertificateValidityPeriod bool

	// acceptDERSignatures is whether an ECDSA signature may be in DER, as well as the r||s of XML Signature.
	AcceptDERSignatures bool

	// clock gives the time that a certificate must be valid at, which is that of the system if it is nil.
	Clock timeutil.Clock

	// enforceKey returns an error for a key that must not verify a signature. Nil allows every key.
	EnforceKey func(key Key) error

	// Detached, if it isn't nil, decides about a signature over signed that is not an XML signature, once its algorithm is
	// known to be allowed. verify verifies it with the keys, as is done without Detached.
	Detached func(signed, algorithm string, signature []byte, verify func() error) error
}

// allowedKeys returns the keys that may verify a signature, and the error for the first that may not, if there is one.
func (policy *Policy) allowedKeys(keys []Key) (allowed []Key, refused error) {
	if policy.EnforceKey == nil {
		return keys, nil
	}

	for _, key := range keys {
		if err := policy.EnforceKey(key); err == nil {
			allowed = append(allowed, key)
		} else if refused == nil {
			refused = fmt.Errorf("refusing a signing key in the metadata: %w", err)
		}
	}

	return allowed, refused
}

// AllowedCertificates returns the certificates whose keys may verify a signature. If there are none, the error is that of
// the first that may not. It is for a caller that doesn't use VerifyEnveloped, which leaves the others out itself, as does
// VerifyDetached.
func (policy *Policy) AllowedCertificates(certificates []*x509.Certificate) ([]*x509.Certificate, error) {
	keys, refused := policy.allowedKeys(CertificateKeys(certificates))
	if len(keys) == 0 && refused != nil {
		return nil, refused
	}

	allowed := make([]*x509.Certificate, 0, len(keys))
	for _, key := range keys {
		allowed = append(allowed, key.Certificate)
	}

	return allowed, nil
}

// withRefusedKey returns err, the error of a signature that no key verified, with refused, the error of allowedKeys,
// which is nil if there is none.
func withRefusedKey(err, refused error) error {
	if refused == nil {
		return err
	}

	return fmt.Errorf("%w (%w)", err, refused)
}

// NewPolicy returns the policy of the lists of signature and digest methods, and of
// requireExclusiveCanonicalization, which are the fields of the type named owner. An empty list means the default,
// and an algorithm that can't be verified is an error.
func NewPolicy(owner string, signatureMethods, digestMethods []string, requireExclusiveCanonicalization bool) (*Policy, error) {
	policy := &Policy{
		SignatureMethods:                 DefaultSignatureMethods,
		DigestMethods:                    DefaultDigestMethods,
		RequireExclusiveCanonicalization: requireExclusiveCanonicalization,
	}

	if len(signatureMethods) != 0 {
		for _, algorithm := range signatureMethods {
			if !slices.Contains(SupportedSignatureMethods, algorithm) {
				return nil, fmt.Errorf("%s.SignatureMethods: unsupported algorithm %q", owner, algorithm)
			}
		}

		policy.SignatureMethods = signatureMethods
	}

	if len(digestMethods) != 0 {
		for _, algorithm := range digestMethods {
			if !slices.Contains(SupportedDigestMethods, algorithm) {
				return nil, fmt.Errorf("%s.DigestMethods: unsupported algorithm %q", owner, algorithm)
			}
		}

		policy.DigestMethods = digestMethods
	}

	return policy, nil
}

// AcceptsSignatureAlgorithms returns an error unless the policy allows the SignatureMethod of sigEl, an XML
// signature, and the DigestMethod of each of its References. It is for a signature that is verified by other means
// than dsig, which holds a ValidationContext to the policy itself.
func (policy *Policy) AcceptsSignatureAlgorithms(sigEl *etree.Element) error {
	signedInfoEl, err := xmlutil.FindOneChild(sigEl, xmlutil.XMLDSigNamespace, "SignedInfo")
	if err != nil {
		return err
	}

	methodEl, err := xmlutil.FindOneChild(signedInfoEl, xmlutil.XMLDSigNamespace, "SignatureMethod")
	if err != nil {
		return err
	}

	if algorithm := methodEl.SelectAttrValue("Algorithm", ""); !slices.Contains(policy.SignatureMethods, algorithm) {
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

		if algorithm := digestEl.SelectAttrValue("Algorithm", ""); !slices.Contains(policy.DigestMethods, algorithm) {
			return fmt.Errorf("digest method %s is not allowed", algorithm)
		}
	}

	return nil
}

// Key is a key that a signature is verified with.
type Key struct {
	// certificate is the certificate that the key was given in, or nil for a key that was given only as a
	// ds:KeyValue. There is then no validity period to check.
	Certificate *x509.Certificate

	// publicKey is the key: that of certificate, or else of the ds:RSAKeyValue. It is never nil.
	PublicKey crypto.PublicKey
}

// ValidAt returns true if now is within the validity period of the certificate of the key. A key that was given
// as a ds:KeyValue has no certificate, and so no validity period.
func (k Key) ValidAt(now time.Time) bool {
	return k.Certificate == nil || (!now.Before(k.Certificate.NotBefore) && !now.After(k.Certificate.NotAfter))
}

// CertificateKeys returns the keys of the certificates, for those who only trust certificates.
func CertificateKeys(certificates []*x509.Certificate) []Key {
	keys := make([]Key, 0, len(certificates))

	for _, certificate := range certificates {
		keys = append(keys, Key{Certificate: certificate, PublicKey: certificate.PublicKey})
	}

	return keys
}

// VerifyEnveloped verifies the signature on el with any of the keys, and returns the content that it
// covers. They are tried in turn. A signature made with a signature method that the policy doesn't list, or with a
// Reference whose digest method it doesn't list, is refused as one that doesn't verify is.
//
// A key verifies a signature whatever the KeyInfo of the signature holds: MetaIOP §2.6.1 has the key be what is
// trusted, and a certificate that the signer put in its signature says nothing that the metadata didn't. A key that
// has a certificate only does so while that certificate is valid, unless the policy ignores its validity period. A key
// that the policy doesn't allow is not tried.
func VerifyEnveloped(el *etree.Element, keys []Key, policy *Policy) (*etree.Element, error) {
	allowed, refused := policy.allowedKeys(keys)

	// Without a key nothing is verified, which must never be taken for a signature that is valid.
	err := errors.New("no key is allowed to verify the signature")

	for _, key := range allowed {
		var certificates []*x509.Certificate
		if key.Certificate != nil {
			certificates = []*x509.Certificate{key.Certificate}
		}

		validationContext, detached, contextErr := ValidationContext(el, certificates, policy)
		if contextErr != nil {
			return nil, contextErr
		}

		var verified *etree.Element

		if key.Certificate != nil {
			verified, err = validationContext.Validate(detached)
		} else {
			verified, err = validationContext.ValidateWithKey(detached, key.PublicKey)
		}

		if err == nil {
			return verified, nil
		}
	}

	return nil, withRefusedKey(err, refused)
}

// RedirectParameters returns the undecoded values of the parameters which take part in a signature.
//
// The keys are decoded to match, and a repeat is an error, because [url.Values] also decodes the keys
// and returns the first value. Otherwise SAML%52equest=forged placed before the signed parameter
// would be the request that is processed, while this signature is checked over the signed one.
func RedirectParameters(rawQuery string) (map[string]string, error) {
	parameters := map[string]string{}

	for pair := range strings.SplitSeq(rawQuery, "&") {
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

// VerifyRedirect verifies the signature of the HTTP-Redirect binding. As SAMLBind §3.4.4.1
// requires, it covers the parameters as they were received rather than a new encoding of their values. A SigAlg
// that the policy doesn't list is refused as a signature that doesn't verify is. The digest methods of the policy
// have no part in it, as the signature is over the query itself and there is no Reference.
func VerifyRedirect(rawQuery, messageParameter string, keys []Key, policy *Policy) error {
	parameters, err := RedirectParameters(rawQuery)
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

	return VerifyDetached(signed, algorithm, encodedSignature, keys, policy)
}

// VerifyDetached verifies a signature over signed that is not an XML signature, with its algorithm and its
// value in base64, which may be wrapped. An algorithm that the policy doesn't list is refused.
func VerifyDetached(signed, algorithm, encodedSignature string, keys []Key, policy *Policy) error {
	method, ok := dsig.LookupSignatureMethod(algorithm)
	if !ok {
		return errors.New("unsupported signature algorithm")
	}

	if !slices.Contains(policy.SignatureMethods, algorithm) {
		return fmt.Errorf("signature method %s is not allowed", algorithm)
	}

	signature, err := base64binary.Decode(encodedSignature)
	if err != nil {
		return errors.New("malformed Signature parameter")
	}

	verify := func() error { return policy.verifyDetached(signed, method, signature, keys) }
	if policy.Detached != nil {
		return policy.Detached(signed, algorithm, signature, verify)
	}

	return verify()
}

// verifyDetached verifies the signature over signed with the keys that the policy allows and that are valid now.
func (policy *Policy) verifyDetached(signed string, method dsig.SignatureMethod, signature []byte, keys []Key) error {
	now := timeutil.Now(policy.Clock)
	allowed, refused := policy.allowedKeys(keys)

	for _, key := range allowed {
		if !policy.IgnoreCertificateValidityPeriod && !key.ValidAt(now) {
			continue
		}

		if dsig.Verify(key.PublicKey, method, []byte(signed), signature, policy.AcceptDERSignatures) == nil {
			return nil
		}
	}

	return withRefusedKey(errors.New("no currently valid key verifies the signature"), refused)
}
