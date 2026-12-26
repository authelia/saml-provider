// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"authelia.com/provider/saml/internal/rsakey"
	"authelia.com/provider/saml/xmlenc"
)

// keyTransportDigest is a digest this identity provider can use for RSA-OAEP, with the MGF1 mask generation
// function of the same hash (XML Encryption 1.1 §5.5.2).
type keyTransportDigest struct {
	method xmlenc.DigestMethod
	hash   crypto.Hash
	mgf    string

	// alternate is the digest with the other identifier that a specification gives it, or nil if it has only one. It
	// is written to a peer that names it, as that may be the only one it knows, and otherwise method is.
	alternate xmlenc.DigestMethod
}

// named returns the digest with the identifier algorithm if that is its alternate, and otherwise with its usual one.
func (d keyTransportDigest) named(algorithm string) xmlenc.DigestMethod {
	if d.alternate != nil && d.alternate.Algorithm() == algorithm {
		return d.alternate
	}

	return d.method
}

// encryptionPolicy is what the IdentityProvider allows assertions to be encrypted with, in its order of preference.
type encryptionPolicy struct {
	content       []xmlenc.BlockCipher
	keyTransports []string
	digests       []keyTransportDigest
	keyWraps      []xmlenc.KeyWrap

	// keyEncapsulations are the algorithms of mlkemAlgorithms that are allowed.
	keyEncapsulations []string
}

// encryptionPolicy returns the algorithms the identity provider allows, or an error if it is configured with an
// algorithm it does not support.
func (idp *IdentityProvider) encryptionPolicy(ctx context.Context) (*encryptionPolicy, error) {
	listed := idp.Config.GetKeyTransportMethods(ctx)
	isMLKEM := func(algorithm string) bool { return slices.Contains(mlkemAlgorithms, algorithm) }
	keyTransports := slices.DeleteFunc(slices.Clone(listed), isMLKEM)

	// The list is also what the identity provider accepts and publishes for its own key, which ML-KEM isn't for.
	if len(listed) != 0 && len(keyTransports) == 0 {
		return nil, errors.New("IdentityProviderConfig.KeyTransportMethods: lists ML-KEM and no algorithm for an RSA key")
	}

	policy, err := newEncryptionPolicy("IdentityProviderConfig", false, idp.Config.GetContentEncryptionMethods(ctx), keyTransports, idp.Config.GetKeyTransportDigestMethods(ctx), idp.Config.GetKeyWrapMethods(ctx))
	if err != nil {
		return nil, err
	}

	if len(listed) == 0 {
		policy.keyEncapsulations = mlkemAlgorithms

		return policy, nil
	}

	policy.keyEncapsulations = slices.DeleteFunc(slices.Clone(listed), func(algorithm string) bool { return !isMLKEM(algorithm) })

	return policy, nil
}

// allowsKeyEncapsulation returns whether the policy allows encrypting to an ML-KEM key of the algorithm, which is always
// done with AES-256-GCM.
func (policy *encryptionPolicy) allowsKeyEncapsulation(algorithm string) bool {
	return slices.Contains(policy.keyEncapsulations, algorithm) && slices.ContainsFunc(policy.content, isMLKEMContentEncryption)
}

// encryptionChoice is the algorithms that are chosen for one that is encrypted to, where an empty one is not chosen:
// those of an Issuance, for what the identity provider encrypts, and none, for what the service provider does.
type encryptionChoice struct {
	ContentEncryptionMethod  string
	KeyTransportMethod       string
	KeyWrapMethod            string
	KeyTransportDigestMethod string
	KeyTransportMGF          string
}

// encryptionChoiceOf returns the algorithms that issuance chooses to encrypt with.
func encryptionChoiceOf(issuance Issuance) encryptionChoice {
	return encryptionChoice{
		ContentEncryptionMethod:  issuance.ContentEncryptionMethod,
		KeyTransportMethod:       issuance.KeyTransportMethod,
		KeyWrapMethod:            issuance.KeyWrapMethod,
		KeyTransportDigestMethod: issuance.KeyTransportDigestMethod,
		KeyTransportMGF:          issuance.KeyTransportMGF,
	}
}

// allowsKeyEncapsulation returns whether what is chosen, if anything is, is what is encrypted with to an ML-KEM key of
// the algorithm.
func (choice encryptionChoice) allowsKeyEncapsulation(algorithm string) bool {
	return (choice.KeyTransportMethod == "" || choice.KeyTransportMethod == algorithm) &&
		(choice.ContentEncryptionMethod == "" || choice.ContentEncryptionMethod == xmlenc.AES256GCM.Algorithm())
}

// isMLKEMContentEncryption returns whether cipher is the one that content is encrypted with for an ML-KEM key.
func isMLKEMContentEncryption(cipher xmlenc.BlockCipher) bool {
	return cipher.Algorithm() == xmlenc.AES256GCM.Algorithm()
}

// newEncryptionPolicy returns the policy of the lists of content encryption, key transport, key transport digest
// and key wrap algorithms, which are the fields of the type named owner. An empty list means every supported
// algorithm of its kind, in the order of contentEncryptionCiphers, keyTransportAlgorithms, keyTransportDigests and
// keyWrapAlgorithms, and an algorithm that is not supported is an error. With legacy, those of
// legacyContentEncryptionCiphers and legacyKeyTransportAlgorithms may be listed too, which are only for decryption.
func newEncryptionPolicy(owner string, legacy bool, content, keyTransports, digests, keyWraps []string) (*encryptionPolicy, error) {
	policy := &encryptionPolicy{
		content:       contentEncryptionCiphers,
		keyTransports: keyTransportAlgorithms,
		digests:       keyTransportDigests,
		keyWraps:      keyWrapAlgorithms,
	}

	ciphers, transports := contentEncryptionCiphers, keyTransportAlgorithms
	if legacy {
		ciphers, transports = slices.Concat(ciphers, legacyContentEncryptionCiphers), slices.Concat(transports, legacyKeyTransportAlgorithms)
	}

	if len(content) != 0 {
		policy.content = nil

		for _, algorithm := range content {
			i := slices.IndexFunc(ciphers, func(c xmlenc.BlockCipher) bool { return c.Algorithm() == algorithm })
			if i < 0 {
				return nil, fmt.Errorf("%s.ContentEncryptionMethods: unsupported algorithm %q", owner, algorithm)
			}

			policy.content = append(policy.content, ciphers[i])
		}
	}

	if len(keyTransports) != 0 {
		policy.keyTransports = nil

		for _, algorithm := range keyTransports {
			if !slices.Contains(transports, algorithm) {
				return nil, fmt.Errorf("%s.KeyTransportMethods: unsupported algorithm %q", owner, algorithm)
			}

			policy.keyTransports = append(policy.keyTransports, algorithm)
		}
	}

	if len(digests) != 0 {
		policy.digests = nil

		for _, algorithm := range digests {
			digest, ok := lookupKeyTransportDigest(keyTransportDigests, algorithm)
			if !ok {
				return nil, fmt.Errorf("%s.KeyTransportDigestMethods: unsupported algorithm %q", owner, algorithm)
			}

			policy.digests = append(policy.digests, digest)
		}
	}

	if len(keyWraps) != 0 {
		policy.keyWraps = nil

		for _, algorithm := range keyWraps {
			i := slices.IndexFunc(keyWrapAlgorithms, func(w xmlenc.KeyWrap) bool { return w.Algorithm() == algorithm })
			if i < 0 {
				return nil, fmt.Errorf("%s.KeyWrapMethods: unsupported algorithm %q", owner, algorithm)
			}

			policy.keyWraps = append(policy.keyWraps, keyWrapAlgorithms[i])
		}
	}

	return policy, nil
}

// isEncryptableKey reports whether the identity provider can encrypt to the public key: an RSA key, by RSA-OAEP,
// or an elliptic curve key on P-256, P-384 or P-521, by ECDH-ES. An ML-KEM key, which crypto/x509 doesn't read, is not
// one of these. See ServiceProviderEncryptionKey.
func isEncryptableKey(public crypto.PublicKey) bool {
	switch public := public.(type) {
	case *rsa.PublicKey:
		return public != nil && public.N != nil
	case *ecdsa.PublicKey:
		if public == nil {
			return false
		}

		switch public.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
			return true
		}
	}

	return false
}

// lookupKeyTransportDigest returns the digest of digests with the identifier algorithm, which may be legacy
// or its alternate.
func lookupKeyTransportDigest(digests []keyTransportDigest, algorithm string) (keyTransportDigest, bool) {
	if standard, ok := legacyDigestIdentifiers[algorithm]; ok {
		algorithm = standard
	}

	for _, digest := range digests {
		if digest.named(algorithm).Algorithm() == algorithm {
			return digest, true
		}
	}

	return keyTransportDigest{}, false
}

// assertionEncrypter returns the encrypter for an assertion to the service provider, with the algorithms that
// the IssuancePolicy chose for it, and otherwise those negotiated from the EncryptionMethods of its encryption
// key. What the policy chose is used whatever the key lists, as the policy is how the operator says what the
// metadata doesn't, or says wrongly.
//
// The Metadata Profile for Algorithm Support §2.5 requires a metadata consumer to use the intersection of the
// algorithms and parameters it and its peer support, and to select the first the peer lists that it supports,
// for each type of algorithm. If the service provider lists algorithms of a type and none of them can be used,
// this fails rather than choose one the service provider might not support, or send the assertion unencrypted.
// If it lists none of a type, §2.5 leaves the choice to the identity provider, which uses the first one it allows.
func (req *IdpAuthnRequest) assertionEncrypter(issuance Issuance, key crypto.PublicKey) (xmlenc.Encrypter, error) {
	policy, err := req.IDP.encryptionPolicy(requestContext(req.HTTPRequest))
	if err != nil {
		return nil, err
	}

	var methods []EncryptionMethod
	if keyDescriptor, _, _ := req.selectSPEncryptionKey(issuance); keyDescriptor != nil {
		methods = keyDescriptor.EncryptionMethods
	}

	encrypter, err := policy.encrypterFor(methods, encryptionChoiceOf(issuance), key)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", req.serviceProviderMetadata.EntityID, err)
	}

	return encrypter, nil
}

// encrypterFor returns the encrypter for key, whose KeyDescriptor lists methods, with the content encryption, the
// key transport and the key wrap that choice has, and those that it doesn't choose negotiated from methods
// as encrypter does. A key transport is used for an RSA key, ECDH-ES with a key wrap for an elliptic curve key, and key
// encapsulation for an ML-KEM key.
// It returns an error if what choice has is not supported, the policy doesn't allow it, or it can't be used
// with the key. A nil key checks only what choice has.
func (policy *encryptionPolicy) encrypterFor(methods []EncryptionMethod, choice encryptionChoice, key crypto.PublicKey) (xmlenc.Encrypter, error) {
	// Every choice is checked before anything is negotiated, so that what is refused doesn't depend on the
	// metadata of the service provider or the type of its key.
	chosen, err := policy.chosenEncryption(choice)
	if err != nil {
		return nil, err
	}

	if algorithm, ok := xmlenc.MLKEMAlgorithm(key); ok {
		return policy.keyEncapsulation(methods, choice, algorithm)
	}

	if key != nil && slices.Contains(mlkemAlgorithms, choice.KeyTransportMethod) {
		return nil, fmt.Errorf("the key encapsulation method %q needs an ML-KEM key", choice.KeyTransportMethod)
	}

	content := chosen.content
	if content == nil {
		if content, err = policy.contentEncryption(methods); err != nil {
			return nil, err
		}
	}

	agreement := choice.KeyTransportMethod == algorithmECDHES

	switch key.(type) {
	case *ecdsa.PublicKey:
		if choice.KeyTransportMethod != "" && !agreement {
			return nil, fmt.Errorf("the key transport method %q can't encrypt to an elliptic curve key", choice.KeyTransportMethod)
		}

		return policy.keyAgreement(methods, agreement, content, chosen.keyWrap)
	case nil:
		return nil, nil
	}

	if agreement {
		return nil, fmt.Errorf("the key agreement method %q needs an elliptic curve key", algorithmECDHES)
	}

	encrypter := chosen.keyTransport
	if encrypter == nil {
		negotiated, err := policy.keyTransport(methods)
		if err != nil {
			return nil, err
		}

		encrypter = &negotiated
	}

	encrypter.BlockCipher = content

	return *encrypter, nil
}

// keyEncapsulation returns the encrypter for an ML-KEM key of the algorithm, whose KeyDescriptor lists methods. It has no
// choice of algorithms, so it returns an error if choice has others, if the policy doesn't allow them, or if methods
// lists some of their type but not them (Metadata Profile for Algorithm Support §2.5).
func (policy *encryptionPolicy) keyEncapsulation(methods []EncryptionMethod, choice encryptionChoice, algorithm string) (xmlenc.Encrypter, error) {
	content := xmlenc.AES256GCM.Algorithm()

	if !choice.allowsKeyEncapsulation(algorithm) {
		return nil, fmt.Errorf("the key transport method %q and content encryption method %q can't encrypt to an ML-KEM key, which needs %q and %q",
			choice.KeyTransportMethod, choice.ContentEncryptionMethod, algorithm, content)
	}

	if !policy.allowsKeyEncapsulation(algorithm) {
		return nil, fmt.Errorf("IdentityProviderConfig.KeyTransportMethods or ContentEncryptionMethods doesn't allow %q with %q", algorithm, content)
	}

	for _, required := range []struct {
		algorithm string
		size      int
		sameType  []string
	}{
		{algorithm, 0, keyTransportIdentifiers},
		{content, xmlenc.AES256GCM.KeySize() * 8, contentEncryptionIdentifiers},
	} {
		listed := slices.ContainsFunc(methods, func(m EncryptionMethod) bool { return slices.Contains(required.sameType, m.Algorithm) })
		if listed && !slices.ContainsFunc(methods, func(m EncryptionMethod) bool {
			return m.Algorithm == required.algorithm && (m.KeySize == 0 || required.size == 0 || m.KeySize == required.size)
		}) {
			return nil, fmt.Errorf("the encryption key is an ML-KEM key and doesn't list %q", required.algorithm)
		}
	}

	return xmlenc.MLKEM{}, nil
}

// chosenEncryption is what an Issuance chooses to encrypt with: each is nil when it chooses none.
type chosenEncryption struct {
	content      xmlenc.BlockCipher
	keyWrap      xmlenc.KeyWrap
	keyTransport *xmlenc.RSA
}

// chosenEncryption returns the algorithms that choice has, or an error which says what of them is not
// supported or not allowed.
func (policy *encryptionPolicy) chosenEncryption(choice encryptionChoice) (chosen chosenEncryption, err error) {
	if choice.ContentEncryptionMethod != "" {
		if chosen.content, err = policy.chosenContentEncryption(choice.ContentEncryptionMethod); err != nil {
			return chosen, err
		}
	}

	if choice.KeyWrapMethod != "" {
		if chosen.keyWrap, err = policy.chosenKeyWrap(choice.KeyWrapMethod); err != nil {
			return chosen, err
		}
	}

	if choice.KeyTransportMethod == algorithmECDHES && (choice.KeyTransportDigestMethod != "" || choice.KeyTransportMGF != "") {
		return chosen, fmt.Errorf("the key agreement method %q has no KeyTransportDigestMethod or KeyTransportMGF", algorithmECDHES)
	}

	if slices.Contains(mlkemAlgorithms, choice.KeyTransportMethod) {
		if choice.KeyTransportDigestMethod != "" || choice.KeyTransportMGF != "" {
			return chosen, fmt.Errorf("the key encapsulation method %q has no KeyTransportDigestMethod or KeyTransportMGF", choice.KeyTransportMethod)
		}

		if !policy.allowsKeyEncapsulation(choice.KeyTransportMethod) {
			return chosen, fmt.Errorf("the key encapsulation method %q is not one of IdentityProviderConfig.KeyTransportMethods, or its content encryption %q not one of ContentEncryptionMethods",
				choice.KeyTransportMethod, xmlenc.AES256GCM.Algorithm())
		}

		return chosen, nil
	}

	chosen.keyTransport, err = policy.chosenRSAKeyTransport(choice)

	return chosen, err
}

// chosenRSAKeyTransport returns the encrypter for the RSA key transport that choice has, nil if it has
// none or ECDH-ES, or an error which says what of it is not supported or not allowed.
func (policy *encryptionPolicy) chosenRSAKeyTransport(choice encryptionChoice) (*xmlenc.RSA, error) {
	switch choice.KeyTransportMethod {
	case algorithmECDHES:
		return nil, nil
	case "":
		if choice.KeyTransportDigestMethod != "" || choice.KeyTransportMGF != "" {
			return nil, errors.New("a KeyTransportDigestMethod or KeyTransportMGF without a KeyTransportMethod")
		}

		return nil, nil
	}

	encrypter, err := policy.chosenKeyTransport(choice)
	if err != nil {
		return nil, err
	}

	return &encrypter, nil
}

// keyAgreement returns the ECDH-ES encrypter of content, whose key is wrapped with keyWrap, or with the key wrap
// negotiated from methods if that is nil. Unless chosen says that the IssuancePolicy chose ECDH-ES, methods must
// list it if they list any key transport or key agreement algorithm, as the Metadata Profile for Algorithm Support
// §2.5 has them taken as one type.
func (policy *encryptionPolicy) keyAgreement(methods []EncryptionMethod, chosen bool, content xmlenc.BlockCipher, keyWrap xmlenc.KeyWrap) (xmlenc.Encrypter, error) {
	if !chosen {
		listed := slices.ContainsFunc(methods, func(m EncryptionMethod) bool { return slices.Contains(keyTransportIdentifiers, m.Algorithm) })
		if listed && !slices.ContainsFunc(methods, func(m EncryptionMethod) bool { return m.Algorithm == algorithmECDHES }) {
			return nil, fmt.Errorf("the encryption key is an elliptic curve key and lists no key agreement algorithm the identity provider allows")
		}
	}

	if keyWrap == nil {
		var err error

		if keyWrap, err = policy.keyWrap(methods); err != nil {
			return nil, err
		}
	}

	return xmlenc.ECDHES{BlockCipher: content, KeyWrap: keyWrap, DigestMethod: xmlenc.SHA256}, nil
}

// chosenKeyWrap returns the key wrap with the identifier algorithm, or an error if there is none or the policy
// doesn't allow it.
func (policy *encryptionPolicy) chosenKeyWrap(algorithm string) (xmlenc.KeyWrap, error) {
	if !slices.ContainsFunc(keyWrapAlgorithms, func(w xmlenc.KeyWrap) bool { return w.Algorithm() == algorithm }) {
		return nil, fmt.Errorf("unsupported key wrap method %q", algorithm)
	}

	for _, keyWrap := range policy.keyWraps {
		if keyWrap.Algorithm() == algorithm {
			return keyWrap, nil
		}
	}

	return nil, fmt.Errorf("the key wrap method %q is not one of IdentityProviderConfig.KeyWrapMethods", algorithm)
}

// keyWrap returns the first key wrap of methods that the policy allows, or the first the policy allows if methods
// lists none.
func (policy *encryptionPolicy) keyWrap(methods []EncryptionMethod) (xmlenc.KeyWrap, error) {
	listed := false

	for _, method := range methods {
		if !slices.Contains(keyWrapIdentifiers, method.Algorithm) {
			continue
		}

		listed = true

		for _, keyWrap := range policy.keyWraps {
			// The key size of these algorithms is fixed by the algorithm, so one that lists another can't be met.
			if keyWrap.Algorithm() == method.Algorithm && (method.KeySize == 0 || method.KeySize == keyWrap.KeySize()*8) {
				return keyWrap, nil
			}
		}
	}

	if listed {
		return nil, fmt.Errorf("the encryption key lists no key wrap algorithm the identity provider allows")
	}

	return policy.keyWraps[0], nil
}

// chosenContentEncryption returns the block cipher with the identifier algorithm, or an error if there is none or
// the policy doesn't allow it.
func (policy *encryptionPolicy) chosenContentEncryption(algorithm string) (xmlenc.BlockCipher, error) {
	if !slices.ContainsFunc(contentEncryptionCiphers, func(c xmlenc.BlockCipher) bool { return c.Algorithm() == algorithm }) {
		return nil, fmt.Errorf("unsupported content encryption method %q", algorithm)
	}

	for _, cipher := range policy.content {
		if cipher.Algorithm() == algorithm {
			return cipher, nil
		}
	}

	return nil, fmt.Errorf("the content encryption method %q is not one of IdentityProviderConfig.ContentEncryptionMethods", algorithm)
}

// chosenKeyTransport returns an encrypter for the key transport of choice, which is read as the EncryptionMethod
// of a key that names the same is, or an error which says what of it is not supported or not allowed.
func (policy *encryptionPolicy) chosenKeyTransport(choice encryptionChoice) (xmlenc.RSA, error) {
	method := EncryptionMethod{Algorithm: choice.KeyTransportMethod}

	if !slices.Contains(keyTransportAlgorithms, method.Algorithm) {
		return xmlenc.RSA{}, fmt.Errorf("unsupported key transport method %q", method.Algorithm)
	}

	if !slices.Contains(policy.keyTransports, method.Algorithm) {
		return xmlenc.RSA{}, fmt.Errorf("the key transport method %q is not one of IdentityProviderConfig.KeyTransportMethods", method.Algorithm)
	}

	digestAlgorithm := keyTransportDigests[0].method.Algorithm()

	if choice.KeyTransportDigestMethod != "" {
		digestAlgorithm = choice.KeyTransportDigestMethod
		method.DigestMethod = &DigestMethod{Algorithm: digestAlgorithm}
	}

	if _, ok := lookupKeyTransportDigest(keyTransportDigests, digestAlgorithm); !ok {
		return xmlenc.RSA{}, fmt.Errorf("unsupported key transport digest method %q", digestAlgorithm)
	}

	if _, ok := lookupKeyTransportDigest(policy.digests, digestAlgorithm); !ok {
		return xmlenc.RSA{}, fmt.Errorf("the key transport digest method %q is not one of IdentityProviderConfig.KeyTransportDigestMethods", digestAlgorithm)
	}

	mgfAlgorithm := keyTransportDigests[0].mgf

	if choice.KeyTransportMGF != "" {
		mgfAlgorithm = choice.KeyTransportMGF
		method.MGF = &MGF{Algorithm: mgfAlgorithm}
	}

	hasMGF := func(digests []keyTransportDigest) bool {
		return slices.ContainsFunc(digests, func(d keyTransportDigest) bool { return d.mgf == mgfAlgorithm })
	}

	switch {
	case method.Algorithm == algorithmRSAOAEPMGF1P:
		if mgfAlgorithm != keyTransportDigests[0].mgf {
			return xmlenc.RSA{}, fmt.Errorf("the key transport method %q has no other mask generation function than %q", method.Algorithm, keyTransportDigests[0].mgf)
		}
	case !hasMGF(keyTransportDigests):
		return xmlenc.RSA{}, fmt.Errorf("unsupported key transport mask generation function %q", mgfAlgorithm)
	case !hasMGF(policy.digests):
		return xmlenc.RSA{}, fmt.Errorf("the hash of the key transport mask generation function %q is not one of IdentityProviderConfig.KeyTransportDigestMethods", mgfAlgorithm)
	}

	encrypter, ok := policy.keyTransportFor(method)
	if !ok {
		return xmlenc.RSA{}, fmt.Errorf("the key transport method %q can't be used with its parameters", method.Algorithm)
	}

	return encrypter, nil
}

// contentEncryption returns the first block cipher of methods that the policy allows, or the first the policy
// allows if methods lists none.
func (policy *encryptionPolicy) contentEncryption(methods []EncryptionMethod) (xmlenc.BlockCipher, error) {
	listed := false

	for _, method := range methods {
		if !slices.Contains(contentEncryptionIdentifiers, method.Algorithm) {
			continue
		}

		listed = true

		for _, cipher := range policy.content {
			// The key size of these ciphers is fixed by the algorithm, so one that lists another can't be met.
			if cipher.Algorithm() == method.Algorithm && (method.KeySize == 0 || method.KeySize == cipher.KeySize()*8) {
				return cipher, nil
			}
		}
	}

	if listed {
		return nil, fmt.Errorf("the encryption key lists no content encryption algorithm the identity provider allows")
	}

	return policy.content[0], nil
}

// keyTransport returns an encrypter for the first key transport algorithm of methods that the policy allows
// with its parameters, or for the first the policy allows if methods lists none.
func (policy *encryptionPolicy) keyTransport(methods []EncryptionMethod) (xmlenc.RSA, error) {
	listed := false

	for _, method := range methods {
		if !slices.Contains(keyTransportIdentifiers, method.Algorithm) {
			continue
		}

		listed = true

		if encrypter, ok := policy.keyTransportFor(method); ok {
			return encrypter, nil
		}
	}

	if listed {
		return xmlenc.RSA{}, fmt.Errorf("the encryption key lists no key transport algorithm the identity provider allows with the parameters it gives")
	}

	return policy.defaultKeyTransport(), nil
}

// defaultKeyTransport returns an encrypter for the first key transport algorithm the policy allows, with its first
// digest as the digest and, for XML Encryption 1.1 RSA-OAEP, the hash of the mask generation function.
func (policy *encryptionPolicy) defaultKeyTransport() xmlenc.RSA {
	var encrypter xmlenc.RSA
	if policy.keyTransports[0] == algorithmRSAOAEP2009 {
		encrypter = xmlenc.OAEP_SHA256()
		encrypter.MGFHash = policy.digests[0].hash
	} else {
		encrypter = xmlenc.OAEP()
	}

	encrypter.DigestMethod = policy.digests[0].method

	return encrypter
}

// keyTransportFor returns an encrypter for method, if the policy allows its algorithm and parameters. A digest or
// mask generation function the method does not name is the default of its algorithm, SHA-1 and MGF1 with SHA-1
// (XML Encryption §5.4.2 and XML Encryption 1.1 §5.5.2), as that may be all the service provider supports, so
// the method is not allowed if the policy excludes SHA-1. An OAEP label is not supported, so a method which names
// one is not allowed.
func (policy *encryptionPolicy) keyTransportFor(method EncryptionMethod) (xmlenc.RSA, bool) {
	if !slices.Contains(policy.keyTransports, method.Algorithm) || method.OAEPParams != "" {
		return xmlenc.RSA{}, false
	}

	digestAlgorithm := keyTransportDigests[0].method.Algorithm()
	if method.DigestMethod != nil {
		digestAlgorithm = method.DigestMethod.Algorithm
	}

	digest, ok := lookupKeyTransportDigest(policy.digests, digestAlgorithm)
	if !ok {
		return xmlenc.RSA{}, false
	}

	var encrypter xmlenc.RSA

	switch method.Algorithm {
	case algorithmRSAOAEPMGF1P:
		// XML Encryption §5.4.2 fixes the mask generation function to MGF1 with SHA-1.
		if method.MGF != nil && method.MGF.Algorithm != keyTransportDigests[0].mgf {
			return xmlenc.RSA{}, false
		}

		encrypter = xmlenc.OAEP()
	case algorithmRSAOAEP2009:
		mgfAlgorithm := keyTransportDigests[0].mgf
		if method.MGF != nil {
			mgfAlgorithm = method.MGF.Algorithm
		}

		i := slices.IndexFunc(policy.digests, func(d keyTransportDigest) bool { return d.mgf == mgfAlgorithm })
		if i < 0 {
			return xmlenc.RSA{}, false
		}

		encrypter = xmlenc.OAEP_SHA256()
		encrypter.MGFHash = policy.digests[i].hash
	default:
		return xmlenc.RSA{}, false
	}

	encrypter.DigestMethod = digest.named(digestAlgorithm)

	return encrypter, true
}

// DecryptionKey is a key pair that an identity provider or a service provider decrypts with: an RSA key of at least
// 2048 bits, or for an identity provider also an elliptic curve key on P-256, P-384 or P-521, and the certificate that
// its peer encrypted to. See IdentityProviderConfig.DecryptionKeys and ServiceProviderConfig.DecryptionKeys.
type DecryptionKey struct {
	// Certificate is the certificate of Key. Nothing but its key and, if it has the extension, its key usage is
	// looked at, so it may have expired.
	Certificate *x509.Certificate

	// Key is the private key: an *rsa.PrivateKey or another crypto.Decrypter for an RSA key, and an
	// *ecdsa.PrivateKey, an *ecdh.PrivateKey or another xmlenc.KeyAgreer for an elliptic curve key. See
	// IdentityProviderConfig.EncryptionKey.
	Key crypto.PrivateKey
}

// decryptionKey is a key pair that an entity decrypts with.
type decryptionKey struct {
	// certificate is the certificate of key, which the KeyInfo of an EncryptedKey is compared with. It is nil
	// when the entity has none for the key.
	certificate *x509.Certificate

	// key is a crypto.Decrypter for an RSA key, or for an elliptic curve key an *ecdsa.PrivateKey or an
	// xmlenc.KeyAgreer, which a key is agreed with by ECDH-ES.
	key crypto.PrivateKey
}

// agreesKeys reports whether the key is an elliptic curve key, which a key is agreed with by ECDH-ES, rather than
// an RSA key, which decrypts a key that was transported to it.
func (k decryptionKey) agreesKeys() bool {
	switch k.key.(type) {
	case *ecdsa.PrivateKey, xmlenc.KeyAgreer:
		return true
	}

	return false
}

// CheckEncryptionKeys returns an error unless EncryptionCertificate, EncryptionKey and DecryptionKeys are valid:
// each certificate has its private key and the other way round, the key is an RSA key of at least 2048 bits or an
// elliptic curve key on P-256, P-384 or P-521, the private key is that of the certificate, and the certificate
// allows key encipherment for an RSA key, or key agreement for an elliptic curve key, if it has a key usage
// extension. The validity period of a certificate is not checked. There are no more than four DecryptionKeys. The key
// of EncryptionCertificate must not be one that the metadata publishes for signing.
//
// An identity provider with keys that are not valid publishes no encryption key, serves no metadata and decrypts
// nothing, so an application should call this when it is configured.
func (idp *IdentityProvider) CheckEncryptionKeys(ctx context.Context) error {
	_, _, err := idp.encryptionKeys(ctx)

	return err
}

// encryptionKeys returns the key that the metadata of the identity provider publishes for encryption, which is
// nil if it has none, and every key that it decrypts with, the published one first.
//
// The published key is EncryptionCertificate and EncryptionKey. A key that the identity provider signs with is never
// used in its place, and is refused as it, so that one key is not used for both.
func (idp *IdentityProvider) encryptionKeys(ctx context.Context) (published *decryptionKey, keys []decryptionKey, err error) {
	if err = idp.checkEncryptionKeyIsSeparate(ctx); err != nil {
		return nil, nil, err
	}

	return encryptionKeyConfig{
		owner:          "IdentityProviderConfig",
		certificate:    idp.Config.GetEncryptionCertificate(ctx),
		key:            idp.Config.GetEncryptionKey(ctx),
		decryptionKeys: idp.Config.GetDecryptionKeys(ctx),
	}.keys()
}

// checkEncryptionKeyIsSeparate returns an error if the key of EncryptionCertificate is one that the metadata publishes
// for signing. DecryptionKeys may hold one, which is how a key that was published for both is retired.
func (idp *IdentityProvider) checkEncryptionKeyIsSeparate(ctx context.Context) error {
	encryption := idp.Config.GetEncryptionCertificate(ctx)
	if encryption == nil {
		return nil
	}

	for _, signing := range publishedSigningCertificates(idp.Config.GetSigningKeys(ctx)) {
		if bytes.Equal(signing.RawSubjectPublicKeyInfo, encryption.RawSubjectPublicKeyInfo) {
			return errors.New("IdentityProviderConfig.EncryptionCertificate: the key is also a signing key, and must be a separate one")
		}
	}

	return nil
}

// encryptionKeyConfig is how an entity is configured with the keys that it is encrypted to.
type encryptionKeyConfig struct {
	// owner is the type that the fields which an error names are of.
	owner string

	// certificate, key and decryptionKeys are its EncryptionCertificate, EncryptionKey and DecryptionKeys.
	certificate    *x509.Certificate
	key            crypto.PrivateKey
	decryptionKeys []DecryptionKey

	// fallback returns the key that is used when certificate and key are not set, if there is one. It may be nil. Only
	// the size of an RSA key is checked, see checkFallback.
	fallback func() (decryptionKey, bool)

	// rsaOnly refuses elliptic curve keys, for an entity that doesn't agree keys with ECDH-ES.
	rsaOnly bool
}

// keys returns the key that is published for encryption, which is nil if there is none, and every key that is
// decrypted with, the published one first. A key pair that isn't valid is an error, and nothing takes its place.
func (c encryptionKeyConfig) keys() (published *decryptionKey, keys []decryptionKey, err error) {
	switch hasCertificate, hasKey := c.certificate != nil, !isNilPrivateKey(c.key); {
	case hasCertificate != hasKey:
		return nil, nil, fmt.Errorf("%s.EncryptionCertificate and EncryptionKey must be set together", c.owner)
	case hasCertificate:
		if err = c.check(c.certificate, c.key, "EncryptionCertificate", "EncryptionKey"); err != nil {
			return nil, nil, err
		}

		keys = append(keys, decryptionKey{certificate: c.certificate, key: c.key})
	case c.fallback != nil:
		if key, ok := c.fallback(); ok {
			if err = c.checkFallback(key); err != nil {
				return nil, nil, err
			}

			keys = append(keys, key)
		}
	}

	hasPublished := len(keys) != 0

	if len(c.decryptionKeys) > maxDecryptionKeys {
		// The keys that repeat count too, so that the limit doesn't depend on what the keys are.
		return nil, nil, fmt.Errorf("%s.DecryptionKeys: more than %d keys", c.owner, maxDecryptionKeys)
	}

	for i, pair := range c.decryptionKeys {
		field := fmt.Sprintf("DecryptionKeys[%d]", i)

		if pair.Certificate == nil || isNilPrivateKey(pair.Key) {
			return nil, nil, fmt.Errorf("%s.%s: the certificate and the key must both be set", c.owner, field)
		}

		if err = c.check(pair.Certificate, pair.Key, field, field); err != nil {
			return nil, nil, err
		}

		// A key may be listed while it is also the published one, so that the two can be changed in any order.
		if slices.ContainsFunc(keys, func(k decryptionKey) bool { return k.certificate.Equal(pair.Certificate) }) {
			continue
		}

		keys = append(keys, decryptionKey{certificate: pair.Certificate, key: pair.Key})
	}

	if hasPublished {
		published = &keys[0]
	}

	return published, keys, nil
}

// checkFallback returns an error if key, which is the fallback, or the key of its certificate is an RSA key longer than
// MaximumRSAKeySize. Nothing else about it is checked, as it is the Key and Certificate of the entity, which are for
// signing.
func (c encryptionKeyConfig) checkFallback(key decryptionKey) error {
	if err := rsakey.CheckPrivate(key.key); err != nil {
		return fmt.Errorf("%s.Key: %w", c.owner, err)
	}

	if key.certificate != nil {
		if err := rsakey.Check(key.certificate.PublicKey); err != nil {
			return fmt.Errorf("%s.Certificate: %w", c.owner, err)
		}
	}

	return nil
}

// check returns an error unless cert and key are a key pair that the entity can be encrypted to. The errors name the
// field of the entity that the certificate or the key is in.
func (c encryptionKeyConfig) check(cert *x509.Certificate, key crypto.PrivateKey, certificateField, keyField string) error {
	certificateField, keyField = c.owner+"."+certificateField, c.owner+"."+keyField

	if _, ok := cert.PublicKey.(*rsa.PublicKey); c.rsaOnly && !ok {
		return fmt.Errorf("%s: the certificate must have an RSA key", certificateField)
	}

	return checkEncryptionKeyPair(cert, key, certificateField, keyField)
}

// isNilPrivateKey returns whether key is nil, or a typed nil, such as a nil *[rsa.PrivateKey] or a nil pointer to a
// custom [crypto.Signer], which is not nil as an interface, and panics when it is used, such as by its Public method.
// A failed parse can return one, such as the *[rsa.PrivateKey] of [x509.ParsePKCS1PrivateKey].
func isNilPrivateKey(key crypto.PrivateKey) bool {
	if key == nil {
		return true
	}

	switch v := reflect.ValueOf(key); v.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Map, reflect.Func, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}

// allowsKeyAgreement returns whether cert may be used for key agreement: it has no key usage extension, or one with
// keyAgreement, the usage of ECDH (RFC 5280 §4.2.1.3).
func allowsKeyAgreement(cert *x509.Certificate) bool {
	return !hasKeyUsageExtension(cert) || cert.KeyUsage&x509.KeyUsageKeyAgreement != 0
}

// allowsKeyEncipherment returns whether cert may be used to encrypt keys to: it has no key usage extension, or
// one with keyEncipherment, the usage of RSA key transport (RFC 5280 §4.2.1.3).
func allowsKeyEncipherment(cert *x509.Certificate) bool {
	return cert.KeyUsage == 0 || cert.KeyUsage&x509.KeyUsageKeyEncipherment != 0
}

// checkEncryptionKeyPair returns an error unless cert and key are a key pair that an entity can be encrypted to. The
// errors name the fields that the certificate and the key are in.
func checkEncryptionKeyPair(cert *x509.Certificate, key crypto.PrivateKey, certificateField, keyField string) error {
	switch public := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return checkRSAEncryptionKeyPair(cert, public, key, certificateField, keyField)
	case *ecdsa.PublicKey:
		return checkECEncryptionKeyPair(cert, public, key, certificateField, keyField)
	default:
		return fmt.Errorf("%s: the certificate has neither an RSA nor an elliptic curve key", certificateField)
	}
}

// checkRSAEncryptionKeyPair is checkEncryptionKeyPair for a certificate with an RSA key.
func checkRSAEncryptionKeyPair(cert *x509.Certificate, public *rsa.PublicKey, key crypto.PrivateKey, certificateField, keyField string) error {
	if bits := public.N.BitLen(); bits < minimumEncryptionKeySize {
		return fmt.Errorf("%s: the RSA key has %d bits, which is fewer than %d", certificateField, bits, minimumEncryptionKeySize)
	}

	if err := rsakey.Check(public); err != nil {
		return fmt.Errorf("%s: %w", certificateField, err)
	}

	if !allowsKeyEncipherment(cert) {
		return fmt.Errorf("%s: the key usage of the certificate does not include key encipherment", certificateField)
	}

	decrypter, ok := key.(crypto.Decrypter)
	if !ok {
		return fmt.Errorf("%s: the private key of an RSA certificate must be a crypto.Decrypter", keyField)
	}

	if private, ok := decrypter.Public().(*rsa.PublicKey); !ok || !private.Equal(public) {
		return fmt.Errorf("%s: the private key is not that of the certificate", keyField)
	}

	return nil
}

// checkECEncryptionKeyPair is checkEncryptionKeyPair for a certificate with an elliptic curve key.
func checkECEncryptionKeyPair(cert *x509.Certificate, public *ecdsa.PublicKey, key crypto.PrivateKey, certificateField, keyField string) error {
	if !isEncryptableKey(public) {
		return fmt.Errorf("%s: the elliptic curve key is not on P-256, P-384 or P-521", certificateField)
	}

	if !allowsKeyAgreement(cert) {
		return fmt.Errorf("%s: the key usage of the certificate does not include key agreement", certificateField)
	}

	publicECDH, err := public.ECDH()
	if err != nil {
		return fmt.Errorf("%s: %w", certificateField, err)
	}

	var private crypto.PublicKey

	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		private = k.Public()
	case xmlenc.KeyAgreer:
		private = k.Public()
	default:
		return fmt.Errorf("%s: the private key of an elliptic curve certificate must be an *ecdsa.PrivateKey or an xmlenc.KeyAgreer", keyField)
	}

	switch p := private.(type) {
	case *ecdsa.PublicKey:
		if p.Equal(public) {
			return nil
		}
	case *ecdh.PublicKey:
		if p.Equal(publicECDH) {
			return nil
		}
	}

	return fmt.Errorf("%s: the private key is not that of the certificate", keyField)
}

// encryptionKeyDescriptor returns the KeyDescriptor which publishes the encryption key of the identity provider,
// with the algorithms it accepts, if it has a key and its keys and algorithms are valid. Each key must be in its
// own KeyDescriptor with a single certificate (Metadata Interoperability Profile §2.5.1), and a consumer may
// encrypt to any encryption key it finds (§2.6.1), so only the one key is published, and never one of
// DecryptionKeys.
func (idp *IdentityProvider) encryptionKeyDescriptor(ctx context.Context) (KeyDescriptor, bool) {
	published, _, err := idp.encryptionKeys(ctx)
	if err != nil || published == nil {
		return KeyDescriptor{}, false
	}

	methods := idp.encryptionMethods(ctx)
	if methods == nil {
		return KeyDescriptor{}, false
	}

	return KeyDescriptor{
		Use: "encryption",
		KeyInfo: KeyInfo{
			X509Data: X509Data{
				X509Certificates: []X509Certificate{
					{Data: base64.StdEncoding.EncodeToString(published.certificate.Raw)},
				},
			},
		},
		EncryptionMethods: methods,
	}, true
}

// encryptionMethods returns the EncryptionMethods of the encryption key in the metadata of the identity provider
// (SAMLMeta §2.4.1.1), which are the algorithms it accepts an EncryptedID to be encrypted with, or nil if it has
// no key to decrypt with or its algorithms are misconfigured. See encryptionPolicy.encryptionMethods.
func (idp *IdentityProvider) encryptionMethods(ctx context.Context) []EncryptionMethod {
	published, _, err := idp.encryptionKeys(ctx)
	if err != nil || published == nil {
		return nil
	}

	policy, err := idp.encryptionPolicy(ctx)
	if err != nil {
		return nil
	}

	return policy.encryptionMethods(published.agreesKeys())
}

// encryptionMethods returns the EncryptionMethods of an encryption key in metadata (SAMLMeta §2.4.1.1), which are
// the algorithms that the policy accepts: for an elliptic curve key, which agreesKeys, ECDH-ES and the key wraps,
// and for an RSA key the key transports. A peer that follows the Metadata Profile for Algorithm Support §2.5 uses
// the first of each type that it supports, so the block ciphers in GCM mode, which protect the integrity of what
// they encrypt, come before those in CBC mode, which don't (errata E93), and the legacy algorithms are the last. A key transport algorithm states its
// digest and mask generation function only when the default of SHA-1 isn't accepted.
func (policy *encryptionPolicy) encryptionMethods(agreesKeys bool) []EncryptionMethod {
	var gcm, cbc, legacy []EncryptionMethod

	for _, cipher := range policy.content {
		method := EncryptionMethod{Algorithm: cipher.Algorithm()}

		switch {
		case strings.HasSuffix(method.Algorithm, "-gcm"):
			gcm = append(gcm, method)
		case slices.ContainsFunc(legacyContentEncryptionCiphers, func(c xmlenc.BlockCipher) bool { return c.Algorithm() == method.Algorithm }):
			legacy = append(legacy, method)
		default:
			cbc = append(cbc, method)
		}
	}

	methods := slices.Concat(gcm, cbc, legacy)

	// An elliptic curve key agrees a key by ECDH-ES, with ConcatKDF and the key wraps that are accepted, and no
	// key is transported to it.
	if agreesKeys {
		methods = append(methods, EncryptionMethod{Algorithm: algorithmECDHES})

		for _, keyWrap := range policy.keyWraps {
			methods = append(methods, EncryptionMethod{Algorithm: keyWrap.Algorithm()})
		}

		return methods
	}

	_, sha1 := lookupKeyTransportDigest(policy.digests, keyTransportDigests[0].method.Algorithm())

	isLegacy := func(algorithm string) bool { return slices.Contains(legacyKeyTransportAlgorithms, algorithm) }
	keyTransports := slices.Clone(policy.keyTransports)
	slices.SortStableFunc(keyTransports, func(a, b string) int {
		switch {
		case isLegacy(a) == isLegacy(b):
			return 0
		case isLegacy(a):
			return 1
		default:
			return -1
		}
	})

	for _, algorithm := range keyTransports {
		method := EncryptionMethod{Algorithm: algorithm}

		// RSA PKCS #1 v1.5 has no digest.
		if !sha1 && !isLegacy(algorithm) {
			method.DigestMethod = &DigestMethod{Algorithm: policy.digests[0].method.Algorithm()}

			if algorithm == algorithmRSAOAEP2009 {
				method.MGF = &MGF{Algorithm: policy.digests[0].mgf}
			}
		}

		methods = append(methods, method)
	}

	return methods
}

// elementDecrypter returns the decrypter of the elements which are encrypted to the identity provider, with the
// key that its metadata publishes and then its DecryptionKeys. It only accepts the algorithms that the identity
// provider allows. If the keys are not valid it decrypts with none of them.
func (idp *IdentityProvider) elementDecrypter(ctx context.Context) (elementDecrypter, error) {
	policy, err := idp.encryptionPolicy(ctx)
	if err != nil {
		return elementDecrypter{}, err
	}

	_, keys, err := idp.encryptionKeys(ctx)
	if err != nil {
		return elementDecrypter{}, err
	}

	return elementDecrypter{keys: keys, recipient: idp.entityID(ctx), policy: policy}, nil
}

// ownRequest returns a request of the identity provider's own making, with ctx, to its LogoutURL, for what is done
// for a request where there is none: the HTTPRequest of an IssuanceRequest or of an enforcer, and the request that
// NameIDManagementProvider.SPProvidedID is given during BackChannelLogout. It has no body, client or headers.
//
// Its context is marked as that of such a request, so that logoutPeerRequest makes another one in the context of a
// participant, to the LogoutURL of that context, rather than keep the URL of this one.
func (idp *IdentityProvider) ownRequest(ctx context.Context) (*http.Request, error) {
	ctx = context.WithValue(ctx, ownRequestContextKey{}, true)

	return http.NewRequestWithContext(ctx, http.MethodGet, urlString(idp.Config.GetLogoutURL(ctx)), nil) //nolint:gosec // G704: the request is never sent, and its URL is the identity provider's own LogoutURL.
}

// ownRequestContextKey marks the context of a request that ownRequest made.
type ownRequestContextKey struct{}

// serviceProviderElementEncrypter returns the encrypter of elements to a service provider outside an
// AuthnRequest, such as of the NameID of a LogoutRequest: to the encryption key of the first of its
// SPSSODescriptors that has one, which the EncryptionKeyEnforcer accepts as for an assertion. The enforcer
// is given a request of the identity provider's own making, to its logout URL, as the HTTP request in which a
// logout continues is not one from the service provider that is encrypted to.
func (idp *IdentityProvider) serviceProviderElementEncrypter(ctx context.Context, metadata *EntityDescriptor) (*elementEncrypter, error) {
	r, err := idp.ownRequest(ctx)
	if err != nil {
		return nil, err
	}

	for i := range metadata.SPSSODescriptors {
		req := &IdpAuthnRequest{
			IDP:                     idp,
			HTTPRequest:             r,
			serviceProviderMetadata: metadata,
			spSSODescriptor:         &metadata.SPSSODescriptors[i],
			Now:                     idp.now(ctx),
		}

		if req.spEncryptionKeyDescriptor() == nil {
			continue
		}

		return req.elementEncrypter()
	}

	return nil, fmt.Errorf("the service provider %q has no encryption key", metadata.EntityID)
}
