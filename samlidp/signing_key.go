// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlutil"
)

// signingKeyAllows returns whether the key may be used with the signature method when it was chosen, and not
// negotiated.
//
// ASVS v5.0.0-9.1.2: tokens may only be created with allowlisted algorithms; a method that the key is not configured
// for, or is of another type, is refused.
func signingKeyAllows(k saml.SigningKey, method string) bool {
	if len(k.SignatureMethods) != 0 {
		return slices.Contains(k.SignatureMethods, method)
	}

	return slices.Contains(samlcore.SigningKeySupportedMethods(k), method)
}

// checkSigningKey returns an error unless the key can do what it is configured for. The error names its fields as those
// of field.
//
// MISS ASVS v5.0.0-11.2.3: keys must have at least 128 bits of security; an RSA signing key of fewer than 3072 bits is
// not refused.
func checkSigningKey(k saml.SigningKey, field string) error {
	if k.Certificate == nil {
		return fmt.Errorf("%s.Certificate is not set", field)
	}

	supported := samlcore.SigningKeySupportedMethods(k)
	if supported == nil {
		return fmt.Errorf("%s.Certificate: the certificate has no RSA, ECDSA or ML-DSA key", field)
	}

	if err := checkSigningKeySize(k.Certificate.PublicKey); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}

	for i, cert := range k.Intermediates {
		if cert == nil {
			return fmt.Errorf("%s.Intermediates[%d] is nil", field, i)
		}
	}

	for _, method := range k.SignatureMethods {
		if !slices.Contains(supported, method) {
			return fmt.Errorf("%s.SignatureMethods: %q is not a signature method of an %s key", field, method, k.Certificate.PublicKeyAlgorithm)
		}
	}

	// A typed nil, such as the *[rsa.PrivateKey] of a failed parse, would panic when it is signed with.
	if samlcore.IsNilPrivateKey(k.Signer) {
		if k.PublishOnly {
			return nil
		}

		return fmt.Errorf("%s.Signer is not set", field)
	}

	if public, ok := k.Certificate.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !public.Equal(k.Signer.Public()) {
		return fmt.Errorf("%s.Signer: the private key is not that of the certificate", field)
	}

	return nil
}

// CheckSigningKeys returns an error unless SigningKeys are valid: at least one of them signs, no two have the same ID,
// the first that signs is not an ML-DSA key, and each has a certificate with an RSA, ECDSA or ML-DSA key, the private
// key of that certificate unless it is PublishOnly, and only SignatureMethods for its type of key. The validity period
// of a certificate is not checked.
//
// An identity provider with keys that are not valid signs nothing and serves no metadata, so an application should call
// this when it is configured.
func (idp *Provider) CheckSigningKeys(ctx context.Context) error {
	_, err := activeSigningKeys(idp.Config.GetSigningKeys(ctx))

	return err
}

// activeSigningKeys returns the keys of configured, which are SigningKeys, that the identity provider signs with, the
// default one first, or an error if any of configured is not valid. There is at least one if there is no error.
func activeSigningKeys(configured []saml.SigningKey) ([]saml.SigningKey, error) {
	active := make([]saml.SigningKey, 0, len(configured))
	ids := make(map[string]struct{}, len(configured))

	for i, key := range configured {
		field := fmt.Sprintf("samlidp.Config.SigningKeys[%d]", i)

		if err := checkSigningKey(key, field); err != nil {
			return nil, err
		}

		if key.ID != "" {
			if _, ok := ids[key.ID]; ok {
				return nil, fmt.Errorf("%s.ID: another key has the ID %q", field, key.ID)
			}

			ids[key.ID] = struct{}{}
		}

		if key.PublishOnly {
			continue
		}

		// The first key signs for every service provider that lists no algorithm, and few support this one.
		if len(active) == 0 && samlcore.SigningKeyIsMLDSA(key) {
			return nil, fmt.Errorf("%s: the first key that signs can't be an ML-DSA key, as it signs for service providers that don't list the algorithm", field)
		}

		active = append(active, key)
	}

	if len(active) == 0 {
		return nil, errors.New("the identity provider has no signing key: samlidp.Config.SigningKeys has none that signs")
	}

	return active, nil
}

// publishedSigningCertificates returns the certificates of keys, which are SigningKeys, that the metadata publishes for
// signing: those of the keys that sign, the default one first, and then those of the keys that are only published, each
// once.
func publishedSigningCertificates(keys []saml.SigningKey) []*x509.Certificate {
	var published []*x509.Certificate

	for _, publishOnly := range []bool{false, true} {
		for _, key := range keys {
			if key.PublishOnly != publishOnly || key.Certificate == nil || slices.ContainsFunc(published, key.Certificate.Equal) {
				continue
			}

			published = append(published, key.Certificate)
		}
	}

	return published
}

// signingExchange holds the keys that everything which answers one request is signed with. They are read from the
// configuration once, so that a change of it can't have the parts of one answer signed with different keys.
type signingExchange struct {
	loaded bool

	// configured is every one of SigningKeys, and keys is those that sign.
	configured []saml.SigningKey
	keys       []saml.SigningKey
	err        error

	// keyID is the ID of the key that last made a signature.
	keyID string
}

// exchangeOf returns the signingExchange that field, a field of a request, holds, which it makes if there is none.
func exchangeOf(field **signingExchange) *signingExchange {
	if *field == nil {
		*field = &signingExchange{}
	}

	return *field
}

// signedWith returns the ID of the key that the exchange was last signed with, which is empty if there is none.
func (e *signingExchange) signedWith() string {
	if e == nil {
		return ""
	}

	return e.keyID
}

// signingKeys returns what activeSigningKeys returned for the SigningKeys when it was first called for the exchange.
func (e *signingExchange) signingKeys(ctx context.Context, idp *Provider) ([]saml.SigningKey, error) {
	if !e.loaded {
		e.configured = idp.Config.GetSigningKeys(ctx)
		e.keys, e.err = activeSigningKeys(e.configured)
		e.loaded = true
	}

	return e.keys, e.err
}

// exchangeSigner signs with a key of an exchange, and records in the exchange that it did. A key that was selected but
// failed to sign, such as one in a hardware security module that can't be reached, is not recorded.
type exchangeSigner struct {
	crypto.Signer
	exchange *signingExchange
	keyID    string
}

// Sign implements [crypto.Signer].
func (s exchangeSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	signature, err := s.Signer.Sign(rand, digest, opts)
	if err != nil {
		return nil, err
	}

	s.exchange.keyID = s.keyID

	return signature, nil
}

// selectSigningKey returns issuance, which the policy gave for req, with the key that it is signed with, its ID and the
// signature method. It returns an error if the issuance chose a key or a method that can't be used, rather than sign
// with another than was chosen. The keys are those of the exchange, or keysErr is why there are none, which is only
// returned when it is signed, unless the issuance chose something.
//
// The note is why the method was not negotiated, for a key that the issuance chose without a method, and is empty
// otherwise.
//
// ASVS v5.0.0-16.5.3: a failure must not fall open; a chosen key or method that can't be used is an error, and nothing
// else is signed with.
func selectSigningKey(req IssuanceRequest, issuance Issuance, keys []saml.SigningKey, keysErr error) (selected Issuance, note string, err error) {
	defaults := req.Defaults
	chosen := issuance.SignatureMethod != "" && issuance.SignatureMethod != defaults.SignatureMethod

	if keysErr != nil {
		if chosen || issuance.SigningKeyID != "" {
			return Issuance{}, "", keysErr
		}

		issuance.SignatureMethod = defaults.SignatureMethod

		return issuance, "", nil
	}

	switch {
	case issuance.SigningKeyID != "":
		i := slices.IndexFunc(keys, func(key saml.SigningKey) bool { return key.ID == issuance.SigningKeyID })
		if i < 0 {
			return Issuance{}, "", fmt.Errorf("SigningKeyID %q is not the ID of a key that the identity provider signs with", issuance.SigningKeyID)
		}

		issuance.signingKey = i

		if issuance.SignatureMethod == "" {
			issuance.SignatureMethod, note = signatureMethodFor(req, keys[i])
		}

		if !signingKeyAllows(keys[i], issuance.SignatureMethod) {
			return Issuance{}, "", fmt.Errorf("the signing key %q can't be used with the signature method %q", issuance.SigningKeyID, issuance.SignatureMethod)
		}
	case chosen:
		i := slices.IndexFunc(keys, func(key saml.SigningKey) bool { return signingKeyAllows(key, issuance.SignatureMethod) })
		if i < 0 {
			return Issuance{}, "", fmt.Errorf("the identity provider has no signing key that can be used with the signature method %q", issuance.SignatureMethod)
		}

		issuance.signingKey = i
	default:
		issuance.signingKey, issuance.SignatureMethod = defaults.signingKey, defaults.SignatureMethod
	}

	issuance.SigningKeyID = keys[issuance.signingKey].ID

	return issuance, note, nil
}

// signatureMethodFor returns the method that key signs with for the service provider of req: the first that its
// metadata lists and the key can be used with, or else the one the key prefers, with the reason if the metadata lists
// some.
func signatureMethodFor(req IssuanceRequest, key saml.SigningKey) (method, note string) {
	if req.ServiceProviderMetadata == nil {
		return samlcore.SigningKeyMethods(key)[0], ""
	}

	listed := req.ServiceProviderMetadata.SigningMethods(algorithmRole(req))
	if len(listed) == 0 {
		return samlcore.SigningKeyMethods(key)[0], ""
	}

	if _, method, ok := samlcore.NegotiateSigningKey(listed, []saml.SigningKey{key}); ok {
		return method, ""
	}

	return samlcore.SigningKeyMethods(key)[0], describeSigningFallback(listed, []saml.SigningKey{key}, samlcore.SigningKeyMethods(key)[0])
}

// defaultSigningContext returns a context which signs with the default key of the exchange and the method that the key
// prefers. It signs what is for no service provider in particular, which is the metadata, and what is for one that
// isn't known. Every other message is signed with signingContextFor, or with the Issuance of its request.
func (idp *Provider) defaultSigningContext(ctx context.Context, exchange *signingExchange) (*dsig.SigningContext, error) {
	var issuance Issuance

	if keys, err := exchange.signingKeys(ctx, idp); err == nil {
		issuance.SignatureMethod = samlcore.SigningKeyMethods(keys[0])[0]
	}

	return idp.issuanceSigningContext(ctx, issuance, exchange)
}

// issuanceSigningContext returns a context which signs with the key, the signature method and the digest method of an
// issuance that is complete, as issuance and AuthnRequest.Issuance return it for the same exchange. Every message that
// the identity provider signs has its entity ID as the Issuer, so this is also where an invalid entity ID is refused.
func (idp *Provider) issuanceSigningContext(ctx context.Context, issuance Issuance, exchange *signingExchange) (*dsig.SigningContext, error) {
	if err := idp.checkEntityID(ctx); err != nil {
		return nil, err
	}

	keys, err := exchange.signingKeys(ctx, idp)
	if err != nil {
		return nil, fmt.Errorf("cannot sign: %w", err)
	}

	key := keys[issuance.signingKey]

	// The chain is the certificate of the key and its intermediates.
	certificates := make([][]byte, 0, 1+len(key.Intermediates))
	certificates = append(certificates, key.Certificate.Raw)

	for _, cert := range key.Intermediates {
		certificates = append(certificates, cert.Raw)
	}

	signingContext, err := dsig.NewSigningContext(exchangeSigner{Signer: key.Signer, exchange: exchange, keyID: key.ID}, certificates)
	if err != nil {
		return nil, err
	}

	if signingContext.KeyName, err = signatureKeyName(issuance.SignatureKeyName, key); err != nil {
		return nil, err
	}

	signingContext.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList(xmlutil.CanonicalizerPrefixList)
	if err := signingContext.SetSignatureMethod(issuance.SignatureMethod); err != nil {
		return nil, err
	}

	if issuance.DigestMethod != "" {
		if err := signingContext.SetDigestMethod(issuance.DigestMethod); err != nil {
			return nil, err
		}
	}

	return signingContext, nil
}

// signingContextFor returns a context which signs a message for the service provider with that metadata, with the key,
// SignatureMethod and DigestMethod that the IssuancePolicy gives for it, which are those negotiated from the algorithms
// its metadata lists unless the policy chose others. The metadata is nil when the service provider isn't known, and the
// default key is then used.
func (idp *Provider) signingContextFor(r *http.Request, metadata *saml.EntityDescriptor) (*dsig.SigningContext, error) {
	return idp.exchangeSigningContext(r, metadata, &signingExchange{})
}

// exchangeSigningContext is signingContextFor for a message of an exchange.
func (idp *Provider) exchangeSigningContext(r *http.Request, metadata *saml.EntityDescriptor, exchange *signingExchange) (*dsig.SigningContext, error) {
	if metadata == nil {
		return idp.defaultSigningContext(samlcore.RequestContext(r), exchange)
	}

	issuance, err := idp.issuance(IssuanceRequest{HTTPRequest: r, ServiceProviderMetadata: metadata, signing: exchange})
	if err != nil {
		return nil, err
	}

	return idp.issuanceSigningContext(samlcore.RequestContext(r), issuance, exchange)
}

// signingContext returns a context which signs a part of the response to the request as issuance, which Issuance
// returned, has it.
func (req *AuthnRequest) signingContext(issuance Issuance) (*dsig.SigningContext, error) {
	return req.IDP.issuanceSigningContext(samlcore.RequestContext(req.HTTPRequest), issuance, exchangeOf(&req.signing))
}

// signatureKeyName returns the KeyName that a signature with key carries, or an error if what name says can't be
// sent.
func signatureKeyName(name saml.SignatureKeyName, key saml.SigningKey) (string, error) {
	switch name {
	case saml.SignatureKeyNameKeyID:
		if key.ID == "" {
			return "", errors.New("cannot name the signing key by its ID: the key has no ID")
		}

		return key.ID, nil
	case saml.SignatureKeyNameCertificateSubject:
		subject := key.Certificate.Subject.String()
		if subject == "" {
			return "", errors.New("cannot name the signing key by the subject of its certificate: the subject is empty")
		}

		return subject, nil
	case saml.NoSignatureKeyName:
		return "", nil
	default:
		return "", fmt.Errorf("unknown SignatureKeyName %d", name)
	}
}
