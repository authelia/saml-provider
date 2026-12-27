// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dsig

import (
	"errors"
	"fmt"
	"strings"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/base64binary"
	"authelia.com/provider/saml/internal/dsig/types"
)

// CheckSignatureProfile returns an error unless el has a single Signature child, as Validate requires, and that
// signature follows the SAML profile of XML Signature as checkReferenceProfile has it, with the
// RequireExclusiveCanonicalization of the context. Validate holds the signature that it verifies to the profile
// itself, so this is for a verifier that doesn't use Validate, before it verifies.
func (ctx *ValidationContext) CheckSignatureProfile(el *etree.Element) error {
	// findSignature replaces the SignedInfo with its canonical form, which el must not be changed by.
	el = el.Copy()

	sig, err := ctx.findSignature(el)
	if err != nil {
		return err
	}

	signedInfo, err := ctx.parseCanonicalSignedInfo(sig)
	if err != nil {
		return err
	}

	return checkReferenceProfile(signedInfo, ctx.elementID(el), ctx.RequireExclusiveCanonicalization)
}

// parseCanonicalSignedInfo returns the SignedInfo of sig parsed from its canonical form, which is what its
// SignatureValue is over, so that the profile is checked on what is verified.
func (ctx *ValidationContext) parseCanonicalSignedInfo(sig *types.Signature) (*etree.Element, error) {
	canonical, err := ctx.getCanonicalSignedInfo(sig)
	if err != nil {
		return nil, err
	}

	doc := etree.NewDocument()
	if err = doc.ReadFromBytes(canonical); err != nil {
		return nil, err
	}

	if doc.Root() == nil {
		return nil, errors.New("Missing SignedInfo")
	}

	return doc.Root(), nil
}

// checkReferenceProfile returns an error, which is ErrInvalidSignature, unless signedInfo follows the SAML profile
// of XML Signature for the element whose ID is id, which the signature is enveloped in.
//
// What SAMLCore requires is always checked. §5.4.2 (and SAMLMeta §3.1 for metadata) has the signature contain a
// single Reference, whose URI is "#" and id: a URI of "", which is the whole document, or one without the "#", or
// one to any other element, is refused, as are further References. The signature is enveloped in what it signs
// (§5.4.1), so the enveloped signature transform is required. §5.4.4 has the transforms be no others than that and
// canonicalization, so XPath, XSLT and every other transform is refused. The enveloped signature transform and a
// canonicalization transform may each be given only once, and the enveloped signature transform must come first: it
// is the order they are applied in, and the output of canonicalization is octets, which the signature can't be
// removed from (XMLDSig §6.6.4).
// §5.4.4 has exclusive canonicalization be used only as a SHOULD, so the inclusive canonicalization transforms of
// XML C14N 1.0 and 1.1, with and without comments, are accepted too.
//
// What would let this check and the processing that follows see different signatures is also always refused:
// encoding/xml, which the Reference is parsed with, takes the value of a URI, Algorithm or PrefixList attribute of
// any prefix, and only one of several elements of a name. So each of those attributes must be the only one of its
// name and have no prefix, and there must be a single CanonicalizationMethod, Transforms, and InclusiveNamespaces
// of a transform and of the CanonicalizationMethod.
//
// strict adds what is only the tidiness of the profile: the Transforms holds nothing but Transform elements, the
// enveloped signature transform has no content, a canonicalization transform has no content but the
// InclusiveNamespaces of exclusive canonicalization, none of them has text other than whitespace, and exclusive canonicalization, with or without comments, is
// both the CanonicalizationMethod of the SignedInfo and the canonicalization transform of the Reference, which
// must have one (§5.4.3 and §5.4.4).
//
// ASVS v5.0.0-6.8.2, v5.0.0-9.1.1: an assertion that isn't signed must not be accepted, so the only Reference has to be
// to the element that is used, which is what prevents signature wrapping.
func checkReferenceProfile(signedInfo *etree.Element, id string, strict bool) error {
	if id == "" {
		return profileError("the signed element has no ID for the signature to reference")
	}

	if err := checkSignatureContext(signedInfo); err != nil {
		return err
	}

	if err := checkCanonicalizationMethod(signedInfo, strict); err != nil {
		return err
	}

	references := dsigChildren(signedInfo, ReferenceTag)
	if len(references) != 1 {
		return profileError("the signature must have exactly one Reference, not %d", len(references))
	}

	reference := references[0]

	if uri, ok := singleAttr(reference, URIAttr); !ok || uri != "#"+id {
		return profileError("the URI of the Reference must be %q, and only that", "#"+id)
	}

	transforms := dsigChildren(reference, TransformsTag)
	if len(transforms) != 1 {
		return profileError("the Reference must have one Transforms, with the enveloped signature transform")
	}

	if strict && hasText(transforms[0]) {
		return profileError("the Transforms of the Reference has text")
	}

	enveloped, canonicalization := 0, 0

	for _, transform := range transforms[0].ChildElements() {
		if transform.Tag != TransformTag || transform.NamespaceURI() != Namespace {
			if strict {
				return profileError("the Transforms of the Reference has a child %s that is not a Transform", transform.FullTag())
			}

			continue
		}

		algorithm, ok := singleAttr(transform, AlgorithmAttr)
		if !ok {
			return profileError("a Transform of the Reference must have a single Algorithm")
		}

		if err := checkInclusiveNamespaces(transform); err != nil {
			return err
		}

		if strict && hasText(transform) {
			return profileError("the transform %s has text", algorithm)
		}

		children := transform.ChildElements()

		switch alg := AlgorithmID(algorithm); alg {
		case EnvelopedSignatureAltorithmId:
			if enveloped++; enveloped > 1 {
				return profileError("the Reference has more than one enveloped signature transform")
			}

			if canonicalization != 0 {
				return profileError("the enveloped signature transform must come before the canonicalization transform")
			}

			if strict && len(children) != 0 {
				return profileError("the enveloped signature transform has a child %s", children[0].FullTag())
			}

		case CanonicalXML10ExclusiveAlgorithmId, CanonicalXML10ExclusiveWithCommentsAlgorithmId,
			CanonicalXML10RecAlgorithmId, CanonicalXML10WithCommentsAlgorithmId,
			CanonicalXML11AlgorithmId, CanonicalXML11WithCommentsAlgorithmId:
			if canonicalization++; canonicalization > 1 {
				return profileError("the Reference has more than one canonicalization transform")
			}

			if !strict {
				continue
			}

			if !isExclusive(alg) {
				return profileError("the canonicalization transform %s is not exclusive canonicalization, which is required", algorithm)
			}

			for _, child := range children {
				if child.Tag != InclusiveNamespacesTag || child.NamespaceURI() != exclusiveCanonicalizationNamespace {
					return profileError("the canonicalization transform has a child %s that is not its InclusiveNamespaces", child.FullTag())
				}
			}

		default:
			// ASVS v5.0.0-1.3.5: scriptable content such as an XSL stylesheet has to be disabled, so a transform with
			// XSLT or XPath is refused.
			return profileError("the transform %s is not allowed in a SAML signature", algorithm)
		}
	}

	if enveloped == 0 {
		return profileError("the Reference must have the enveloped signature transform")
	}

	if strict && canonicalization == 0 {
		return profileError("the Reference must have the exclusive canonicalization transform, which is required")
	}

	return nil
}

// checkCanonicalizationMethod returns an error unless signedInfo has a single CanonicalizationMethod with a single
// Algorithm, which is exclusive canonicalization if strict is set, and no more than one InclusiveNamespaces.
func checkCanonicalizationMethod(signedInfo *etree.Element, strict bool) error {
	methods := dsigChildren(signedInfo, CanonicalizationMethodTag)
	if len(methods) != 1 {
		return profileError("the SignedInfo must have exactly one CanonicalizationMethod")
	}

	algorithm, ok := singleAttr(methods[0], AlgorithmAttr)
	if !ok {
		return profileError("the CanonicalizationMethod must have a single Algorithm")
	}

	if err := checkInclusiveNamespaces(methods[0]); err != nil {
		return err
	}

	if strict && !isExclusive(AlgorithmID(algorithm)) {
		return profileError("the CanonicalizationMethod %s is not exclusive canonicalization, which is required", algorithm)
	}

	return nil
}

// checkInclusiveNamespaces returns an error if el, a Transform or the CanonicalizationMethod, has more than one
// InclusiveNamespaces, or one whose PrefixList isn't the only attribute of that name, or has a prefix.
func checkInclusiveNamespaces(el *etree.Element) error {
	count := 0

	for _, child := range el.ChildElements() {
		if child.Tag != InclusiveNamespacesTag {
			continue
		}

		if count++; count > 1 {
			return profileError("the %s has more than one InclusiveNamespaces", el.Tag)
		}

		if _, ok := singleAttr(child, PrefixListAttr); !ok && hasAttr(child, PrefixListAttr) {
			return profileError("the InclusiveNamespaces must have a single PrefixList")
		}
	}

	return nil
}

// isExclusive returns whether algorithm is exclusive canonicalization, with or without comments.
func isExclusive(algorithm AlgorithmID) bool {
	return algorithm == CanonicalXML10ExclusiveAlgorithmId || algorithm == CanonicalXML10ExclusiveWithCommentsAlgorithmId
}

// checkSignatureContext returns an error if the SignatureMethod of signedInfo has a SignatureContext which says that the
// signature isn't one with the empty context string, the only one that is verified with. SAML gives no other, and a
// verifier must not take the one that a signature carries (draft-eastlake-rfc9231bis-xmlsec-uris-12 §3.3.17). There may
// be only one, and none with an algorithm that has no context string.
func checkSignatureContext(signedInfo *etree.Element) error {
	for _, method := range dsigChildren(signedInfo, SignatureMethodTag) {
		contexts := 0

		for _, child := range method.ChildElements() {
			if child.Tag != signatureContextTag || child.NamespaceURI() != signatureContextNamespace {
				continue
			}

			if contexts++; contexts > 1 {
				return profileError("the SignatureMethod has more than one SignatureContext")
			}

			if algorithm, _ := singleAttr(method, AlgorithmAttr); !isMLDSASignatureMethod(algorithm) {
				return profileError("the SignatureMethod has a SignatureContext, which the algorithm %s doesn't allow", algorithm)
			}

			if context, err := base64binary.Decode(child.Text()); err != nil || len(context) != 0 || len(child.ChildElements()) != 0 {
				return profileError("the SignatureContext of the SignatureMethod is not empty")
			}
		}
	}

	return nil
}

// isMLDSASignatureMethod returns whether identifier is that of a signature method of ML-DSA.
func isMLDSASignatureMethod(identifier string) bool {
	_, ok := mldsaParameters[identifier]

	return ok
}

// dsigChildren returns the children of el which are the XML Signature elements named tag.
func dsigChildren(el *etree.Element, tag string) []*etree.Element {
	var children []*etree.Element

	for _, child := range el.ChildElements() {
		if child.Tag == tag && child.NamespaceURI() == Namespace {
			children = append(children, child)
		}
	}

	return children
}

// singleAttr returns the value of the attribute of el named key, and true if it is the only attribute of that local
// name, whatever its prefix, and has no prefix.
func singleAttr(el *etree.Element, key string) (string, bool) {
	var (
		value string
		count int
	)

	for _, attr := range el.Attr {
		if attr.Key != key {
			continue
		}

		if count++; attr.Space != "" {
			return "", false
		}

		value = attr.Value
	}

	return value, count == 1
}

// hasText returns whether el has character data of its own that is not XML whitespace.
func hasText(el *etree.Element) bool {
	for _, token := range el.Child {
		if data, ok := token.(*etree.CharData); ok && strings.Trim(data.Data, " \t\r\n") != "" {
			return true
		}
	}

	return false
}

// hasAttr returns whether el has an attribute named key, whatever its prefix.
func hasAttr(el *etree.Element, key string) bool {
	for _, attr := range el.Attr {
		if attr.Key == key {
			return true
		}
	}

	return false
}

// profileError returns an error, which is ErrInvalidSignature, for a signature that doesn't follow the SAML profile.
func profileError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidSignature, fmt.Sprintf(format, args...))
}
