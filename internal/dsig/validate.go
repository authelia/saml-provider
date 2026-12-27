// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Modified by the Authelia authors from github.com/russellhaering/goxmldsig. See README.md.

package dsig

import (
	"bytes"
	"crypto"
	"encoding/xml"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/base64binary"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/dsig/types"
)

type ValidationContext struct {
	CertificateStore X509CertificateStore
	IdAttribute      string
	Clock            *Clock

	// SignatureMethods, when it isn't nil, lists the identifiers of the only signature algorithms that a
	// signature may be made with. A signature made with any other is refused before it is verified.
	//
	// ASVS v5.0.0-9.1.2: only algorithms on an allowlist may verify a token. The callers in this module always set it.
	SignatureMethods []string

	// DigestMethods, when it isn't nil, lists the identifiers of the only digest algorithms that a Reference may
	// name. A signature is refused if any Reference of its SignedInfo names another, including a Reference that
	// isn't to the element being validated.
	//
	// ASVS v5.0.0-11.4.3: a signature has to use a collision resistant hash function, so one that isn't listed is
	// refused. The callers in this module always set it.
	DigestMethods []string

	// RequireExclusiveCanonicalization, when it is set, refuses a signature unless both the CanonicalizationMethod
	// of its SignedInfo and the canonicalization transform of its Reference, which it must have, are exclusive
	// canonicalization, with or without comments (SAMLCore §5.4.3 and §5.4.4, which have it only as a SHOULD), and
	// unless it has none of the content that the SAML profile has no use for. What SAMLCore requires of the
	// signature is checked whether it is set or not. See checkReferenceProfile.
	RequireExclusiveCanonicalization bool

	// IgnoreCertificateValidityPeriod, when it is set, has Validate use the key of a certificate of the
	// CertificateStore that is expired or not yet valid, which it otherwise doesn't.
	IgnoreCertificateValidityPeriod bool

	// AcceptDERSignatures, when it is set, accepts an ECDSA signature in DER as well as the r||s that XML Signature
	// 1.1 §6.4.3 requires. See VerifyECDSA.
	AcceptDERSignatures bool
}

func NewDefaultValidationContext(certificateStore X509CertificateStore) *ValidationContext {
	return &ValidationContext{
		CertificateStore: certificateStore,
		IdAttribute:      DefaultIdAttr,
	}
}

// TODO(russell_h): More flexible namespace support. This might barely work.
func inNamespace(el *etree.Element, ns string) bool {
	for _, attr := range el.Attr {
		if attr.Value == ns {
			if attr.Space == "" && attr.Key == "xmlns" {
				return el.Space == ""
			} else if attr.Space == "xmlns" {
				return el.Space == attr.Key
			}
		}
	}

	return false
}

func childPath(space, tag string) string {
	if space == "" {
		return "./" + tag
	} else {
		return "./" + space + ":" + tag
	}
}

func mapPathToElement(tree, el *etree.Element) []int {
	for i, child := range tree.Child {
		if child == el {
			return []int{i}
		}
	}

	for i, child := range tree.Child {
		if childElement, ok := child.(*etree.Element); ok {
			childPath := mapPathToElement(childElement, el)
			if childPath != nil {
				return append([]int{i}, childPath...)
			}
		}
	}

	return nil
}

func removeElementAtPath(el *etree.Element, path []int) bool {
	if len(path) == 0 {
		return false
	}

	if len(el.Child) <= path[0] {
		return false
	}

	childElement, ok := el.Child[path[0]].(*etree.Element)
	if !ok {
		return false
	}

	if len(path) == 1 {
		el.RemoveChild(childElement)
		return true
	}

	return removeElementAtPath(childElement, path[1:])
}

// Transform returns a new element equivalent to the passed root el, but with
// the set of transformations described by the ref applied.
//
// The functionality of transform is currently very limited and purpose-specific.
func (ctx *ValidationContext) transform(
	el *etree.Element,
	sig *types.Signature,
	ref *types.Reference) (*etree.Element, Canonicalizer, error) {
	transforms := ref.Transforms.Transforms

	// map the path to the passed signature relative to the passed root, in
	// order to enable removal of the signature by an enveloped signature
	// transform
	signaturePath := mapPathToElement(el, sig.UnderlyingElement())

	// make a copy of the passed root
	el = el.Copy()

	var canonicalizer Canonicalizer

	for _, transform := range transforms {
		algo := transform.Algorithm

		switch AlgorithmID(algo) {
		case EnvelopedSignatureAltorithmId:
			if !removeElementAtPath(el, signaturePath) {
				return nil, nil, errors.New("Error applying canonicalization transform: Signature not found")
			}

		case CanonicalXML10ExclusiveAlgorithmId:
			var prefixList string
			if transform.InclusiveNamespaces != nil {
				prefixList = transform.InclusiveNamespaces.PrefixList
			}

			canonicalizer = MakeC14N10ExclusiveCanonicalizerWithPrefixList(prefixList)

		case CanonicalXML10ExclusiveWithCommentsAlgorithmId:
			var prefixList string
			if transform.InclusiveNamespaces != nil {
				prefixList = transform.InclusiveNamespaces.PrefixList
			}

			canonicalizer = MakeC14N10ExclusiveWithCommentsCanonicalizerWithPrefixList(prefixList)

		case CanonicalXML11AlgorithmId:
			canonicalizer = MakeC14N11Canonicalizer()

		case CanonicalXML11WithCommentsAlgorithmId:
			canonicalizer = MakeC14N11WithCommentsCanonicalizer()

		case CanonicalXML10RecAlgorithmId:
			canonicalizer = MakeC14N10RecCanonicalizer()

		case CanonicalXML10WithCommentsAlgorithmId:
			canonicalizer = MakeC14N10WithCommentsCanonicalizer()

		default:
			return nil, nil, errors.New("Unknown Transform Algorithm: " + algo)
		}
	}

	if canonicalizer == nil {
		canonicalizer = MakeNullCanonicalizer()
	}

	return el, canonicalizer, nil
}

// deprecated
func (ctx *ValidationContext) digest(el *etree.Element, digestAlgorithmId string, canonicalizer Canonicalizer) ([]byte, error) {
	data, err := canonicalizer.Canonicalize(el)
	if err != nil {
		return nil, err
	}

	digestAlgorithm, ok := digestAlgorithmsByIdentifier[digestAlgorithmId]
	if !ok {
		return nil, errors.New("Unknown digest algorithm: " + digestAlgorithmId)
	}

	hash := digestAlgorithm.New()
	_, err = hash.Write(data)
	if err != nil {
		return nil, err
	}

	return hash.Sum(nil), nil
}

func (ctx *ValidationContext) getCanonicalSignedInfo(sig *types.Signature) ([]byte, error) {
	signatureElement := sig.UnderlyingElement()

	nsCtx, err := etreeutils.NSBuildParentContext(signatureElement)
	if err != nil {
		return nil, err
	}

	signedInfo, err := etreeutils.NSFindOneChildCtx(nsCtx, signatureElement, Namespace, SignedInfoTag)
	if err != nil {
		return nil, err
	}

	if signedInfo == nil {
		return nil, errors.New("Missing SignedInfo")
	}

	// Canonicalize the xml
	canonical, err := canonicalSerialize(signedInfo)
	if err != nil {
		return nil, err
	}

	return canonical, nil
}

func (ctx *ValidationContext) validateSignature(el *etree.Element, sig *types.Signature, public crypto.PublicKey) (*etree.Element, error) {

	// Actually verify the 'SignedInfo' was signed by a trusted source
	signatureMethod := sig.SignedInfo.SignatureMethod.Algorithm

	canonicalSignedInfoBytes, err := ctx.getCanonicalSignedInfo(sig)
	if err != nil {
		return nil, errors.New("Could not obtain canonical signed info bytes")
	}

	if canonicalSignedInfoBytes == nil {
		return nil, errors.New("Missing SignedInfo")
	}

	method, ok := LookupSignatureMethod(signatureMethod)
	if !ok {
		return nil, errors.New("Unknown signature method: " + signatureMethod)
	}

	if ctx.SignatureMethods != nil && !slices.Contains(ctx.SignatureMethods, signatureMethod) {
		return nil, fmt.Errorf("signature method %s is not allowed", signatureMethod)
	}

	if sig.SignatureValue == nil {
		return nil, errors.New("Signature could not be verified")
	}

	// Decode the 'SignatureValue' so we can compare against it
	decodedSignature, err := base64binary.Decode(sig.SignatureValue.Data)
	if err != nil {
		return nil, errors.New("Could not decode signature")
	}

	// ASVS v5.0.0-6.8.2, v5.0.0-9.1.1: the signature has to be verified before what it covers is used, and only the
	// bytes that were verified are read after this.
	err = Verify(public, method, canonicalSignedInfoBytes, decodedSignature, ctx.AcceptDERSignatures)
	if err != nil {
		return nil, &keyError{err: err}
	}

	// only use the verified canonicalSignedInfoBytes
	// unmarshal canonicalSignedInfoBytes into a new SignedInfo type
	// to obtain the reference
	signedInfo := &types.SignedInfo{}
	err = xml.Unmarshal(canonicalSignedInfoBytes, signedInfo)
	if err != nil {
		return nil, err
	}

	// The verified SignedInfo is the one that is checked, as it is the one that is used. Every Reference is held
	// to the list, so that nothing in a SignedInfo that is accepted names an algorithm that was refused.
	if ctx.DigestMethods != nil {
		for i := range signedInfo.References {
			if digestMethod := signedInfo.References[i].DigestAlgo.Algorithm; !slices.Contains(ctx.DigestMethods, digestMethod) {
				return nil, fmt.Errorf("digest method %s is not allowed", digestMethod)
			}
		}
	}

	// The profile is checked on the SignedInfo that was verified, as that is what is used.
	verifiedSignedInfo := etree.NewDocument()
	if err = verifiedSignedInfo.ReadFromBytes(canonicalSignedInfoBytes); err != nil {
		return nil, err
	}

	if verifiedSignedInfo.Root() == nil {
		return nil, errors.New("Missing SignedInfo")
	}

	id := ctx.elementID(el)

	if err = checkReferenceProfile(verifiedSignedInfo.Root(), id, ctx.RequireExclusiveCanonicalization); err != nil {
		return nil, err
	}

	// What encoding/xml made of the same SignedInfo, which is what is used below, says the same.
	if len(signedInfo.References) != 1 || signedInfo.References[0].URI != "#"+id {
		return nil, profileError("the signature must have exactly one Reference, to %q", "#"+id)
	}

	ref := &signedInfo.References[0]

	digestAlgorithmId := ref.DigestAlgo.Algorithm
	signedDigestValue, err := base64binary.Decode(ref.DigestValue)
	if err != nil {
		return nil, err
	}

	// Perform all transformations listed in the 'SignedInfo'
	// Basically, this means removing the 'SignedInfo'
	transformed, canonicalizer, err := ctx.transform(el, sig, ref)
	if err != nil {
		return nil, err
	}

	referencedBytes, err := canonicalizer.Canonicalize(transformed)
	if err != nil {
		return nil, err
	}

	// use a known digest hashing algorithm
	hashAlgorithm, ok := digestAlgorithmsByIdentifier[digestAlgorithmId]
	if !ok {
		return nil, errors.New("Unknown digest algorithm: " + digestAlgorithmId)
	}

	hash := hashAlgorithm.New()
	_, err = hash.Write(referencedBytes)
	if err != nil {
		return nil, err
	}

	computedDigest := hash.Sum(nil)
	/* Digest the transformed XML and compare it to the 'DigestValue' from the 'SignedInfo'
	digest, err := ctx.digest(transformed, digestAlgorithm, canonicalizer)
	*/

	// ASVS v5.0.0-11.2.4: a comparison must not leak information. This one isn't in constant time, but both digests are
	// of what the sender knows.
	if !bytes.Equal(computedDigest, signedDigestValue) {
		return nil, errors.New("Signature could not be verified")
	}

	if !(len(computedDigest) >= 20) {
		return nil, errors.New("Computed digest is less than 20 something went wrong")
	}

	// ASVS v5.0.0-6.8.2, v5.0.0-9.1.1: only what the signature covers may be accepted, so it is parsed again from the
	// bytes that were digested, which leaves nothing of a wrapped message.
	//
	// now only the referencedBytes is verified,
	// unmarshal into new etree
	doc := etree.NewDocument()
	err = doc.ReadFromBytes(referencedBytes)
	if err != nil {
		return nil, err
	}

	return doc.Root(), nil
}

// In most places, we use etree Elements, but while deserializing the Signature, we use
// encoding/xml unmarshal directly to convert to a convenient go struct. This presents a problem in some cases because
// when an xml element repeats under the parent, the last element will win and/or be appended. We need to assert that
// the Signature object matches the expected shape of a Signature object.
//
// ASVS v5.0.0-1.5.3: parsers of the same data have to read it the same way, and they differ in which of several
// elements of a name they take, so a signature with more than one is refused.
func validateShape(signatureEl *etree.Element) error {
	children := signatureEl.ChildElements()

	childCounts := map[string]int{}
	for _, child := range children {
		childCounts[child.Tag]++
	}

	validateCount := childCounts[SignedInfoTag] == 1 && childCounts[KeyInfoTag] <= 1 && childCounts[SignatureValueTag] == 1
	if !validateCount {
		return ErrInvalidSignature
	}

	// SAMLCore §5.4.5 and SAMLMeta §3.1.5 (errata E91): an Object can carry unsigned data for an attacker.
	if childCounts[ObjectTag] != 0 {
		return profileError("the signature has an Object")
	}

	return nil
}

// elementID returns the value of the IdAttribute of el, or "" if it has none. An IdAttribute without a prefix is
// only an attribute without one: etree would otherwise find the first attribute of that local name, which may be a
// namespace declaration such as xmlns:ID, that exclusive canonicalization drops.
func (ctx *ValidationContext) elementID(el *etree.Element) string {
	if strings.Contains(ctx.IdAttribute, ":") {
		return el.SelectAttrValue(ctx.IdAttribute, "")
	}

	for _, attr := range el.Attr {
		if attr.Space == "" && attr.Key == ctx.IdAttribute {
			return attr.Value
		}
	}

	return ""
}

// findSignature returns the Signature enveloped in the passed root element, which is its only Signature child
// (SAMLCore §5.4.1), when that has a Reference whose URI is "#" and the ID of root. A Signature deeper in root is
// enveloped in another element, and isn't one for root, whatever its Reference names. The error is ErrMissingSignature
// if root has no Signature child, and ErrInvalidSignature if it has one which doesn't reference root.
func (ctx *ValidationContext) findSignature(root *etree.Element) (*types.Signature, error) {
	idAttr := ctx.elementID(root)
	if idAttr == "" {
		return nil, fmt.Errorf("%w: the signed element has no %s attribute for its signature to reference", ErrMissingSignature, ctx.IdAttribute)
	}

	rootCtx, err := etreeutils.NewDefaultNSContext().SubContext(root)
	if err != nil {
		return nil, err
	}

	var (
		signatureEl  *etree.Element
		signatureCtx etreeutils.NSContext
	)

	for _, child := range root.ChildElements() {
		childCtx, err := rootCtx.SubContext(child)
		if err != nil {
			return nil, err
		}

		ns, err := childCtx.LookupPrefix(child.Space)
		if err != nil {
			return nil, err
		}

		if ns != Namespace || child.Tag != SignatureTag {
			continue
		}

		if signatureEl != nil {
			return nil, fmt.Errorf("%w: the signed element has more than one signature", ErrInvalidSignature)
		}

		signatureEl, signatureCtx = child, childCtx
	}

	if signatureEl == nil {
		return nil, ErrMissingSignature
	}

	sig, err := canonicalizeSignature(signatureCtx, signatureEl)
	if err != nil {
		return nil, err
	}

	// The signature is only for root if it references it. Whether that is its only reference, and whether what
	// it does with it is within the profile, is checked once the SignedInfo is verified.
	for _, ref := range sig.SignedInfo.References {
		if ref.URI == "#"+idAttr {
			return sig, nil
		}
	}

	return nil, profileError("the signature has no Reference to %q", "#"+idAttr)
}

// canonicalizeSignature replaces the SignedInfo of signatureEl, whose context is ctx, with its canonical form, and
// returns the signature that signatureEl then holds.
func canonicalizeSignature(ctx etreeutils.NSContext, signatureEl *etree.Element) (*types.Signature, error) {
	err := validateShape(signatureEl)
	if err != nil {
		return nil, err
	}

	found := false
	err = etreeutils.NSFindChildrenIterateCtx(ctx, signatureEl, Namespace, SignedInfoTag,
		func(ctx etreeutils.NSContext, signedInfo *etree.Element) error {
			detachedSignedInfo, err := etreeutils.NSDetatch(ctx, signedInfo)
			if err != nil {
				return err
			}

			c14NMethod, err := etreeutils.NSFindOneChildCtx(ctx, detachedSignedInfo, Namespace, CanonicalizationMethodTag)
			if err != nil {
				return err
			}

			if c14NMethod == nil {
				return errors.New("missing CanonicalizationMethod on Signature")
			}

			c14NAlgorithm := c14NMethod.SelectAttrValue(AlgorithmAttr, "")

			var canonicalSignedInfo *etree.Element

			switch alg := AlgorithmID(c14NAlgorithm); alg {
			case CanonicalXML10ExclusiveAlgorithmId, CanonicalXML10ExclusiveWithCommentsAlgorithmId:
				// Exclusive XML Canonicalization §4 has the PrefixList as a parameter of a CanonicalizationMethod
				// as it has of a Transform.
				inclusiveNamespaces, err := etreeutils.NSFindOneChildCtx(ctx, c14NMethod, exclusiveCanonicalizationNamespace, InclusiveNamespacesTag)
				if err != nil {
					return err
				}

				prefixList := ""
				if inclusiveNamespaces != nil {
					prefixList = inclusiveNamespaces.SelectAttrValue(PrefixListAttr, "")
				}

				err = etreeutils.TransformExcC14n(detachedSignedInfo, prefixList, alg == CanonicalXML10ExclusiveWithCommentsAlgorithmId)
				if err != nil {
					return err
				}

				// NOTE: TransformExcC14n transforms the element in-place,
				// while canonicalPrep isn't meant to. Once we standardize
				// this behavior we can drop this, as well as the adding and
				// removing of elements below.
				canonicalSignedInfo = detachedSignedInfo

			case CanonicalXML11AlgorithmId, CanonicalXML10RecAlgorithmId:
				canonicalSignedInfo, err = canonicalPrep(detachedSignedInfo, true, false)
				if err != nil {
					return err
				}

			case CanonicalXML11WithCommentsAlgorithmId, CanonicalXML10WithCommentsAlgorithmId:
				canonicalSignedInfo, err = canonicalPrep(detachedSignedInfo, true, true)
				if err != nil {
					return err
				}

			default:
				return fmt.Errorf("invalid CanonicalizationMethod on Signature: %s", c14NAlgorithm)
			}

			signatureEl.InsertChildAt(signedInfo.Index(), canonicalSignedInfo)
			signatureEl.RemoveChild(signedInfo)

			found = true

			return etreeutils.ErrTraversalHalted
		})
	if err != nil {
		return nil, err
	}

	if !found {
		return nil, errors.New("Missing SignedInfo")
	}

	// Unmarshal the signature into a structured Signature type
	sig := &types.Signature{}
	if err = etreeutils.NSUnmarshalElement(ctx, signatureEl, sig); err != nil {
		return nil, err
	}

	return sig, nil
}

// keyError is the error of a signature that a key doesn't verify, which another key may. Any other error of
// validateSignature is one of the signature or of what it covers, whatever key it is verified with.
type keyError struct {
	err error
}

// Error implements error.
func (e *keyError) Error() string {
	return e.err.Error()
}

// Unwrap returns what is wrong with the signature.
func (e *keyError) Unwrap() error {
	return e.err
}

// Validate verifies that the passed element contains a valid enveloped signature made with the key of one of the
// certificates of the context's CertificateStore, and returns the content that the signature covers. A certificate
// that is not currently valid is not used, unless IgnoreCertificateValidityPeriod is set.
//
// The key is what is trusted, and each is tried. The KeyInfo of the signature has no part in it: MetaIOP §2.6.1
// has a signature that is verifiable with a trusted key be valid, whatever certificate the signer sent, which may
// be another one for the same key. Nothing is taken from that certificate, so neither is its validity period.
//
// ASVS v5.0.0-9.1.3: the key that verifies a token has to come from a trusted source, so the one in the KeyInfo of the
// message is never used.
func (ctx *ValidationContext) Validate(el *etree.Element) (*etree.Element, error) {
	// Make a copy of the element to avoid mutating the one we were passed.
	el = el.Copy()

	sig, err := ctx.findSignature(el)
	if err != nil {
		return nil, err
	}

	roots, err := ctx.CertificateStore.Certificates()
	if err != nil {
		return nil, err
	}

	if len(roots) == 0 {
		return nil, errors.New("no trusted certificate to verify the signature with")
	}

	now := ctx.Clock.Now()
	skipped := false

	for _, root := range roots {
		if !ctx.IgnoreCertificateValidityPeriod && (now.Before(root.NotBefore) || now.After(root.NotAfter)) {
			skipped = true

			continue
		}

		var verified *etree.Element

		verified, err = ctx.validateSignature(el, sig, root.PublicKey)

		if _, mismatch := errors.AsType[*keyError](err); !mismatch {
			return verified, err
		}
	}

	switch {
	case err == nil:
		return nil, errors.New("Cert is not valid at this time")
	case skipped:
		return nil, fmt.Errorf("%w, and a trusted certificate that is not valid at this time was not used", err)
	default:
		return nil, err
	}
}

// ValidateWithKey verifies that the passed element contains a valid enveloped signature made with the key which
// public is the public half of, and returns the content that the signature covers. It is for a key that is
// trusted without a certificate, such as one that metadata gives as a ds:KeyValue, so the CertificateStore of the
// context has no part in it, and nor has the KeyInfo of the signature: whatever key or certificate that names,
// the signature is only valid if public verifies it. The key has no validity period to check. The SignatureMethods
// and DigestMethods of the context are held to as they are by Validate.
//
// ASVS v5.0.0-9.1.3: the key that verifies a token has to come from a trusted source, so the one in the KeyInfo of the
// message is never used.
func (ctx *ValidationContext) ValidateWithKey(el *etree.Element, public crypto.PublicKey) (*etree.Element, error) {
	if public == nil {
		return nil, errors.New("missing key to verify the signature with")
	}

	// Make a copy of the element to avoid mutating the one we were passed.
	el = el.Copy()

	sig, err := ctx.findSignature(el)
	if err != nil {
		return nil, err
	}

	return ctx.validateSignature(el, sig, public)
}
