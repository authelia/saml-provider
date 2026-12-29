// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Modified by the Authelia authors from github.com/russellhaering/goxmldsig. See README.md.

package dsig

import (
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha1"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/rsakey"
)

type SigningContext struct {
	// Hash is the hash of the SignatureMethod. It is zero for ML-DSA, which signs the message itself.
	Hash crypto.Hash

	// DigestHash is the hash of the DigestMethod of the Reference, when it differs from that of the
	// SignatureMethod. Zero means Hash, or for ML-DSA the hash that is as strong as the parameter set of the key.
	DigestHash crypto.Hash

	// This field will be nil and unused if the SigningContext is created with
	// NewSigningContext
	KeyStore X509KeyStore

	// KeyName is put in a KeyName in the KeyInfo of the signature, before the X509Data, unless it is empty.
	KeyName string

	IdAttribute   string
	Prefix        string
	Canonicalizer Canonicalizer

	// KeyStore is mutually exclusive with signer and certs
	signer crypto.Signer
	certs  [][]byte
}

func NewDefaultSigningContext(ks X509KeyStore) *SigningContext {
	return &SigningContext{
		Hash:          crypto.SHA256,
		KeyStore:      ks,
		IdAttribute:   DefaultIdAttr,
		Prefix:        DefaultPrefix,
		Canonicalizer: MakeC14N11Canonicalizer(),
	}
}

// NewSigningContext creates a new signing context with the given signer and certificate chain.
// Note that e.g. rsa.PrivateKey implements the crypto.Signer interface.
// The certificate chain is a slice of ASN.1 DER-encoded X.509 certificates.
// A SigningContext created with this function should not use the KeyStore field.
// It will return error if passed a nil crypto.Signer
//
// ASVS v5.0.0-11.4.1, v5.0.0-11.4.3: a signature has to use an approved hash function with an output of at least 256
// bits, so the default is SHA-256.
func NewSigningContext(signer crypto.Signer, certs [][]byte) (*SigningContext, error) {
	if signer == nil {
		return nil, errors.New("signer cannot be nil for NewSigningContext")
	}
	ctx := &SigningContext{
		Hash:          crypto.SHA256,
		IdAttribute:   DefaultIdAttr,
		Prefix:        DefaultPrefix,
		Canonicalizer: MakeC14N11Canonicalizer(),

		signer: signer,
		certs:  certs,
	}
	return ctx, nil
}

func (ctx *SigningContext) getPublicKeyAlgorithm() x509.PublicKeyAlgorithm {
	if ctx.KeyStore != nil {
		return x509.RSA
	}

	return PublicKeyAlgorithm(ctx.signer.Public())
}

// signsWith returns whether the key of the context is one for method.
func (ctx *SigningContext) signsWith(method SignatureMethod) bool {
	if ctx.KeyStore != nil {
		return method.PublicKeyAlgorithm == x509.RSA
	}

	return method.IsFor(ctx.signer.Public())
}

// signatureMethod returns the method that the context signs with, which is the zero value if there is none.
func (ctx *SigningContext) signatureMethod() SignatureMethod {
	method, _ := lookupSignatureMethod(func(method SignatureMethod) bool { return method.Hash == ctx.Hash && ctx.signsWith(method) })

	return method
}

func (ctx *SigningContext) SetSignatureMethod(algorithmID string) error {
	method, ok := LookupSignatureMethod(algorithmID)
	if !ok {
		return fmt.Errorf("unknown SignatureMethod: %s", algorithmID)
	}

	if !ctx.signsWith(method) {
		return fmt.Errorf("SignatureMethod %s is incompatible with %s key", algorithmID, ctx.getPublicKeyAlgorithm())
	}

	ctx.Hash = method.Hash

	return nil
}

// SetDigestMethod sets the DigestMethod of the Reference to the algorithm with that identifier, which is
// otherwise the digest of the SignatureMethod.
func (ctx *SigningContext) SetDigestMethod(algorithmID string) error {
	hash, ok := digestAlgorithmsByIdentifier[algorithmID]
	if !ok {
		return fmt.Errorf("unknown DigestMethod: %s", algorithmID)
	}

	ctx.DigestHash = hash

	return nil
}

// digestHash returns the hash of the DigestMethod.
func (ctx *SigningContext) digestHash() crypto.Hash {
	return cmp.Or(ctx.DigestHash, ctx.signatureMethod().digestHash(), ctx.Hash)
}

// digest returns the digest of el for its Reference, with the hash of the DigestMethod.
func (ctx *SigningContext) digest(el *etree.Element) ([]byte, error) {
	canonical, err := ctx.Canonicalizer.Canonicalize(el)
	if err != nil {
		return nil, err
	}

	hash := ctx.digestHash().New()
	hash.Write(canonical)

	return hash.Sum(nil), nil
}

// sign returns the signature of message with the SignatureMethod: of its hash, or for ML-DSA of message itself, with an
// empty context string.
func (ctx *SigningContext) sign(message []byte) ([]byte, error) {
	if ctx.signatureMethod().PublicKeyAlgorithm == x509.MLDSA {
		return ctx.signer.Sign(rand.Reader, message, crypto.Hash(0))
	}

	hash := ctx.Hash.New()
	hash.Write(message)

	return ctx.signDigest(hash.Sum(nil))
}

func (ctx *SigningContext) signDigest(digest []byte) ([]byte, error) {
	if ctx.KeyStore != nil {
		key, _, err := ctx.KeyStore.GetKeyPair()
		if err != nil {
			return nil, err
		}

		if err = rsakey.CheckPrivate(key); err != nil {
			return nil, err
		}

		// MISS ASVS v5.0.0-11.6.1: only approved signature algorithms are to be used, and RSASSA-PKCS1-v1_5 is
		// disallowed. RSASSA-PSS isn't implemented.
		rawSignature, err := rsa.SignPKCS1v15(rand.Reader, key, ctx.Hash, digest)
		if err != nil {
			return nil, err
		}

		return rawSignature, nil
	} else {
		if err := rsakey.Check(ctx.signer.Public()); err != nil {
			return nil, err
		}

		// MISS ASVS v5.0.0-11.6.1: only approved signature algorithms are to be used, and with an RSA key this is
		// RSASSA-PKCS1-v1_5, which is disallowed. It is ECDSA, which is approved, with an elliptic curve key.
		rawSignature, err := ctx.signer.Sign(rand.Reader, digest, ctx.Hash)
		if err != nil {
			return nil, err
		}

		if public, ok := ctx.signer.Public().(*ecdsa.PublicKey); ok {
			return ecdsaDERToRaw(public, rawSignature)
		}

		return rawSignature, nil
	}
}

func (ctx *SigningContext) getCerts() ([][]byte, error) {
	if ctx.KeyStore != nil {
		if cs, ok := ctx.KeyStore.(X509ChainStore); ok {
			return cs.GetChain()
		}

		_, cert, err := ctx.KeyStore.GetKeyPair()
		if err != nil {
			return nil, err
		}

		return [][]byte{cert}, nil
	} else {
		return ctx.certs, nil
	}
}

func (ctx *SigningContext) constructSignedInfo(el *etree.Element, enveloped bool) (*etree.Element, error) {
	digestAlgorithmIdentifier := ctx.GetDigestAlgorithmIdentifier()
	if digestAlgorithmIdentifier == "" {
		return nil, errors.New("unsupported hash mechanism")
	}

	signatureMethodIdentifier := ctx.GetSignatureMethodIdentifier()
	if signatureMethodIdentifier == "" {
		return nil, errors.New("unsupported signature method")
	}

	digest, err := ctx.digest(el)
	if err != nil {
		return nil, err
	}

	signedInfo := &etree.Element{
		Tag:   SignedInfoTag,
		Space: ctx.Prefix,
	}

	// /SignedInfo/CanonicalizationMethod
	canonicalizationMethod := ctx.createNamespacedElement(signedInfo, CanonicalizationMethodTag)
	canonicalizationMethod.CreateAttr(AlgorithmAttr, string(ctx.Canonicalizer.Algorithm()))

	// /SignedInfo/SignatureMethod
	signatureMethod := ctx.createNamespacedElement(signedInfo, SignatureMethodTag)
	signatureMethod.CreateAttr(AlgorithmAttr, signatureMethodIdentifier)

	// /SignedInfo/Reference
	reference := ctx.createNamespacedElement(signedInfo, ReferenceTag)

	dataId := el.SelectAttrValue(ctx.IdAttribute, "")
	if dataId == "" {
		reference.CreateAttr(URIAttr, "")
	} else {
		reference.CreateAttr(URIAttr, "#"+dataId)
	}

	// /SignedInfo/Reference/Transforms
	transforms := ctx.createNamespacedElement(reference, TransformsTag)
	if enveloped {
		envelopedTransform := ctx.createNamespacedElement(transforms, TransformTag)
		envelopedTransform.CreateAttr(AlgorithmAttr, EnvelopedSignatureAltorithmId.String())
	}
	canonicalizationAlgorithm := ctx.createNamespacedElement(transforms, TransformTag)
	canonicalizationAlgorithm.CreateAttr(AlgorithmAttr, string(ctx.Canonicalizer.Algorithm()))

	// /SignedInfo/Reference/DigestMethod
	digestMethod := ctx.createNamespacedElement(reference, DigestMethodTag)
	digestMethod.CreateAttr(AlgorithmAttr, digestAlgorithmIdentifier)

	// /SignedInfo/Reference/DigestValue
	digestValue := ctx.createNamespacedElement(reference, DigestValueTag)
	digestValue.SetText(base64.StdEncoding.EncodeToString(digest))

	return signedInfo, nil
}

func (ctx *SigningContext) ConstructSignature(el *etree.Element, enveloped bool) (*etree.Element, error) {
	signedInfo, err := ctx.constructSignedInfo(el, enveloped)
	if err != nil {
		return nil, err
	}

	sig := &etree.Element{
		Tag:   SignatureTag,
		Space: ctx.Prefix,
	}

	xmlns := "xmlns"
	if ctx.Prefix != "" {
		xmlns += ":" + ctx.Prefix
	}

	sig.CreateAttr(xmlns, Namespace)
	sig.AddChild(signedInfo)

	// When using xml-c14n11 (ie, non-exclusive canonicalization) the canonical form
	// of the SignedInfo must declare all namespaces that are in scope at it's final
	// enveloped location in the document. In order to do that, we're going to construct
	// a series of cascading NSContexts to capture namespace declarations:

	// First get the context surrounding the element we are signing.
	rootNSCtx, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		return nil, err
	}

	// Then capture any declarations on the element itself.
	elNSCtx, err := rootNSCtx.SubContext(el)
	if err != nil {
		return nil, err
	}

	// Followed by declarations on the Signature (which we just added above)
	sigNSCtx, err := elNSCtx.SubContext(sig)
	if err != nil {
		return nil, err
	}

	// Finally detatch the SignedInfo in order to capture all of the namespace
	// declarations in the scope we've constructed.
	detatchedSignedInfo, err := etreeutils.NSDetatch(sigNSCtx, signedInfo)
	if err != nil {
		return nil, err
	}

	// The SignedInfo is hashed with the hash of the SignatureMethod, not that of the DigestMethod.
	canonicalSignedInfo, err := ctx.Canonicalizer.Canonicalize(detatchedSignedInfo)
	if err != nil {
		return nil, err
	}

	rawSignature, err := ctx.sign(canonicalSignedInfo)
	if err != nil {
		return nil, err
	}

	certs, err := ctx.getCerts()
	if err != nil {
		return nil, err
	}

	signatureValue := ctx.createNamespacedElement(sig, SignatureValueTag)
	signatureValue.SetText(base64.StdEncoding.EncodeToString(rawSignature))

	keyInfo := ctx.createNamespacedElement(sig, KeyInfoTag)
	if ctx.KeyName != "" {
		ctx.createNamespacedElement(keyInfo, KeyNameTag).SetText(ctx.KeyName)
	}

	x509Data := ctx.createNamespacedElement(keyInfo, X509DataTag)
	for _, cert := range certs {
		x509Certificate := ctx.createNamespacedElement(x509Data, X509CertificateTag)
		x509Certificate.SetText(base64.StdEncoding.EncodeToString(cert))
	}

	return sig, nil
}

func (ctx *SigningContext) createNamespacedElement(el *etree.Element, tag string) *etree.Element {
	child := el.CreateElement(tag)
	child.Space = ctx.Prefix
	return child
}

func (ctx *SigningContext) SignEnveloped(el *etree.Element) (*etree.Element, error) {
	sig, err := ctx.ConstructSignature(el, true)
	if err != nil {
		return nil, err
	}

	ret := el.Copy()
	ret.Child = append(ret.Child, sig)

	return ret, nil
}

func (ctx *SigningContext) GetSignatureMethodIdentifier() string {
	return ctx.signatureMethod().Identifier
}

func (ctx *SigningContext) GetDigestAlgorithmIdentifier() string {
	if ident, ok := digestAlgorithmIdentifiers[ctx.digestHash()]; ok {
		return ident
	}
	return ""
}

// Useful for signing query string (including DEFLATED AuthnRequest) when
// using HTTP-Redirect to make a signed request.
// See 3.4.4.1 DEFLATE Encoding of https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf
func (ctx *SigningContext) SignString(content string) ([]byte, error) {
	if content == "" {
		return nil, errors.New("there is nothing to sign")
	}

	return ctx.sign([]byte(content))
}
