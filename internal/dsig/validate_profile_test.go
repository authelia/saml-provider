package dsig

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig/etreeutils"
)

// signForProfileTest signs an element whose ID is id-1234 and then, when mutate isn't nil, changes its SignedInfo
// and signs that again, so that the signature verifies and only the reference profile is left to refuse it.
func signForProfileTest(t *testing.T, mutate func(signedInfo *etree.Element)) (*etree.Element, *ValidationContext) {
	t.Helper()

	keyStore := RandomKeyStoreForTest()
	signingContext := NewDefaultSigningContext(keyStore)
	signingContext.Canonicalizer = MakeC14N10ExclusiveCanonicalizerWithPrefixList("")

	el := &etree.Element{Space: "samlp", Tag: "AuthnRequest"}
	el.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")
	el.CreateAttr("ID", "id-1234")
	el.CreateElement("samlp:Extensions").SetText("content")

	unparsed, err := signingContext.SignEnveloped(el)
	require.NoError(t, err)

	// The signed element is parsed, as one that is received is.
	doc := etree.NewDocument()
	doc.SetRoot(unparsed)

	serialized, err := doc.WriteToString()
	require.NoError(t, err)

	doc = etree.NewDocument()
	require.NoError(t, doc.ReadFromString(serialized))

	signed := doc.Root()

	_, certDER, err := keyStore.GetKeyPair()
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	validationContext := NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
	validationContext.Clock = NewFakeClockAt(cert.NotBefore)

	if mutate == nil {
		return signed, validationContext
	}

	sig := signed.FindElement("./ds:Signature")
	require.NotNil(t, sig)

	signedInfo := sig.FindElement("./ds:SignedInfo")
	require.NotNil(t, signedInfo)

	mutate(signedInfo)

	rootCtx, err := etreeutils.NSBuildParentContext(signed)
	require.NoError(t, err)

	elCtx, err := rootCtx.SubContext(signed)
	require.NoError(t, err)

	sigCtx, err := elCtx.SubContext(sig)
	require.NoError(t, err)

	detached, err := etreeutils.NSDetatch(sigCtx, signedInfo)
	require.NoError(t, err)

	method := signedInfo.FindElement("./ds:CanonicalizationMethod").SelectAttrValue(AlgorithmAttr, "")
	signingContext.Canonicalizer = map[AlgorithmID]Canonicalizer{
		CanonicalXML10ExclusiveAlgorithmId:             MakeC14N10ExclusiveCanonicalizerWithPrefixList(""),
		CanonicalXML10ExclusiveWithCommentsAlgorithmId: MakeC14N10ExclusiveWithCommentsCanonicalizerWithPrefixList(""),
		CanonicalXML10RecAlgorithmId:                   MakeC14N10RecCanonicalizer(),
		CanonicalXML10WithCommentsAlgorithmId:          MakeC14N10WithCommentsCanonicalizer(),
		CanonicalXML11AlgorithmId:                      MakeC14N11Canonicalizer(),
		CanonicalXML11WithCommentsAlgorithmId:          MakeC14N11WithCommentsCanonicalizer(),
	}[AlgorithmID(method)]
	require.NotNil(t, signingContext.Canonicalizer, method)

	digest, err := signingContext.hashElement(detached, signingContext.Hash)
	require.NoError(t, err)

	raw, err := signingContext.signDigest(digest)
	require.NoError(t, err)

	sig.FindElement("./ds:SignatureValue").SetText(base64.StdEncoding.EncodeToString(raw))

	return signed, validationContext
}

func reference(t *testing.T, signedInfo *etree.Element) *etree.Element {
	t.Helper()

	ref := signedInfo.FindElement("./ds:Reference")
	require.NotNil(t, ref)

	return ref
}

func transforms(t *testing.T, signedInfo *etree.Element) *etree.Element {
	t.Helper()

	el := reference(t, signedInfo).FindElement("./ds:Transforms")
	require.NotNil(t, el)

	return el
}

// SAMLCore §5.4.2 has a signature hold exactly one Reference, whose URI is "#" and the ID of the element that the
// signature is enveloped in, and §5.4.4 limits its transforms to the enveloped signature transform and
// canonicalization. That is always required. RequireExclusiveCanonicalization also requires exclusive
// canonicalization, which §5.4.3 and §5.4.4 have only as a SHOULD, and no content the profile has no use for.
func TestValidateHoldsToTheSAMLReferenceProfile(t *testing.T) {
	setURI := func(uri string) func(*etree.Element) {
		return func(signedInfo *etree.Element) {
			reference(t, signedInfo).CreateAttr(URIAttr, uri)
		}
	}

	setTransform := func(algorithm AlgorithmID) func(*etree.Element) {
		return func(signedInfo *etree.Element) {
			transforms(t, signedInfo).ChildElements()[1].CreateAttr(AlgorithmAttr, string(algorithm))
		}
	}

	setMethod := func(algorithm AlgorithmID) func(*etree.Element) {
		return func(signedInfo *etree.Element) {
			signedInfo.FindElement("./ds:CanonicalizationMethod").CreateAttr(AlgorithmAttr, string(algorithm))
		}
	}

	// err and msg are for a signature refused whether RequireExclusiveCanonicalization is set or not, and strict
	// for one that is accepted unless it is set, and then refused with an ErrInvalidSignature that contains it.
	testCases := map[string]struct {
		mutate func(signedInfo *etree.Element)
		err    error
		msg    string
		strict string
	}{
		"as signed": {},
		"resigned unchanged": {
			mutate: func(*etree.Element) {},
		},
		"no reference": {
			mutate: func(signedInfo *etree.Element) {
				signedInfo.RemoveChild(reference(t, signedInfo))
			},
			err: ErrInvalidSignature,
			msg: "no Reference to",
		},
		"two references": {
			mutate: func(signedInfo *etree.Element) {
				other := reference(t, signedInfo).Copy()
				other.CreateAttr(URIAttr, "#other-id")
				signedInfo.AddChild(other)
			},
			err: ErrInvalidSignature,
			msg: "exactly one Reference",
		},
		"two references to the element": {
			mutate: func(signedInfo *etree.Element) {
				signedInfo.AddChild(reference(t, signedInfo).Copy())
			},
			err: ErrInvalidSignature,
			msg: "exactly one Reference",
		},
		"reference to the document": {
			mutate: setURI(""),
			err:    ErrInvalidSignature,
			msg:    "no Reference to",
		},
		"reference without #": {
			mutate: setURI("id-1234"),
			err:    ErrInvalidSignature,
			msg:    "no Reference to",
		},
		"reference to a near ID without #": {
			mutate: setURI("Xid-1234"),
			err:    ErrInvalidSignature,
			msg:    "no Reference to",
		},
		"reference to another ID": {
			mutate: setURI("#other-id"),
			err:    ErrInvalidSignature,
			msg:    "no Reference to",
		},
		// encoding/xml gives the URI field the value of whichever URI attribute comes last, whatever its prefix.
		"prefixed URI standing in for the reference": {
			mutate: func(signedInfo *etree.Element) {
				ref := reference(t, signedInfo)
				ref.CreateAttr(URIAttr, "")
				ref.CreateAttr("xmlns:x", "urn:x")
				ref.CreateAttr("x:URI", "#id-1234")
			},
			err: ErrInvalidSignature,
			msg: "URI",
		},
		"no transforms": {
			mutate: func(signedInfo *etree.Element) {
				ref := reference(t, signedInfo)
				ref.RemoveChild(transforms(t, signedInfo))
			},
			err: ErrInvalidSignature,
			msg: "enveloped signature transform",
		},
		"no enveloped signature transform": {
			mutate: func(signedInfo *etree.Element) {
				el := transforms(t, signedInfo)
				el.RemoveChild(el.ChildElements()[0])
			},
			err: ErrInvalidSignature,
			msg: "enveloped signature transform",
		},
		"two enveloped signature transforms": {
			mutate: func(signedInfo *etree.Element) {
				el := transforms(t, signedInfo)
				el.InsertChildAt(0, el.ChildElements()[0].Copy())
			},
			err: ErrInvalidSignature,
			msg: "more than one",
		},
		"two canonicalization transforms": {
			mutate: func(signedInfo *etree.Element) {
				el := transforms(t, signedInfo)
				el.AddChild(el.ChildElements()[1].Copy())
			},
			err: ErrInvalidSignature,
			msg: "more than one",
		},
		"canonicalization before the enveloped signature transform": {
			mutate: func(signedInfo *etree.Element) {
				el := transforms(t, signedInfo)
				enveloped := el.ChildElements()[0]
				el.RemoveChild(enveloped)
				el.AddChild(enveloped)
			},
			err: ErrInvalidSignature,
			msg: "must come before",
		},
		"text in Transforms": {
			mutate: func(signedInfo *etree.Element) {
				transforms(t, signedInfo).CreateText("text")
			},
			strict: "has text",
		},
		"text in the enveloped signature transform": {
			mutate: func(signedInfo *etree.Element) {
				transforms(t, signedInfo).ChildElements()[0].CreateText("text")
			},
			strict: "has text",
		},
		"text in the canonicalization transform": {
			mutate: func(signedInfo *etree.Element) {
				transforms(t, signedInfo).ChildElements()[1].CreateText("text")
			},
			strict: "has text",
		},
		"whitespace in the transforms": {
			mutate: func(signedInfo *etree.Element) {
				el := transforms(t, signedInfo)
				el.CreateText("\n  ")

				for _, transform := range el.ChildElements() {
					transform.CreateText("\n\t ")
				}
			},
		},
		"exclusive canonicalization with comments transform": {
			mutate: setTransform(CanonicalXML10ExclusiveWithCommentsAlgorithmId),
		},
		"c14n 1.1 transform": {
			mutate: setTransform(CanonicalXML11AlgorithmId),
			strict: string(CanonicalXML11AlgorithmId),
		},
		"c14n 1.1 with comments transform": {
			mutate: setTransform(CanonicalXML11WithCommentsAlgorithmId),
			strict: string(CanonicalXML11WithCommentsAlgorithmId),
		},
		"c14n 1.0 transform": {
			mutate: setTransform(CanonicalXML10RecAlgorithmId),
			strict: string(CanonicalXML10RecAlgorithmId),
		},
		"c14n 1.0 with comments transform": {
			mutate: setTransform(CanonicalXML10WithCommentsAlgorithmId),
			strict: string(CanonicalXML10WithCommentsAlgorithmId),
		},
		"inclusive and exclusive canonicalization transforms": {
			mutate: func(signedInfo *etree.Element) {
				el := transforms(t, signedInfo)
				inclusive := el.ChildElements()[1].Copy()
				inclusive.CreateAttr(AlgorithmAttr, string(CanonicalXML10RecAlgorithmId))
				el.AddChild(inclusive)
			},
			err: ErrInvalidSignature,
			msg: "more than one canonicalization transform",
		},
		"no canonicalization transform": {
			mutate: func(signedInfo *etree.Element) {
				el := transforms(t, signedInfo)
				el.RemoveChild(el.ChildElements()[1])
			},
			strict: "exclusive canonicalization transform",
		},
		"c14n 1.0 CanonicalizationMethod": {
			mutate: setMethod(CanonicalXML10RecAlgorithmId),
			strict: "CanonicalizationMethod " + string(CanonicalXML10RecAlgorithmId),
		},
		"c14n 1.1 CanonicalizationMethod": {
			mutate: setMethod(CanonicalXML11AlgorithmId),
			strict: "CanonicalizationMethod " + string(CanonicalXML11AlgorithmId),
		},
		"exclusive canonicalization with comments CanonicalizationMethod": {
			mutate: setMethod(CanonicalXML10ExclusiveWithCommentsAlgorithmId),
		},
		"two CanonicalizationMethods": {
			mutate: func(signedInfo *etree.Element) {
				method := signedInfo.FindElement("./ds:CanonicalizationMethod")
				signedInfo.InsertChildAt(method.Index()+1, method.Copy())
			},
			err: ErrInvalidSignature,
			msg: "exactly one CanonicalizationMethod",
		},
		"prefixed Algorithm standing in for a transform": {
			mutate: func(signedInfo *etree.Element) {
				transform := transforms(t, signedInfo).ChildElements()[1]
				transform.CreateAttr("xmlns:x", "urn:x")
				transform.CreateAttr("x:Algorithm", "http://www.w3.org/TR/1999/REC-xpath-19991116")
			},
			err: ErrInvalidSignature,
			msg: "single Algorithm",
		},
		"two Transforms": {
			mutate: func(signedInfo *etree.Element) {
				ref := reference(t, signedInfo)
				ref.InsertChildAt(transforms(t, signedInfo).Index(), transforms(t, signedInfo).Copy())
			},
			err: ErrInvalidSignature,
			msg: "one Transforms",
		},
		"two InclusiveNamespaces": {
			mutate: func(signedInfo *etree.Element) {
				transform := transforms(t, signedInfo).ChildElements()[1]
				for _, prefixes := range []string{"xs", "samlp"} {
					ns := transform.CreateElement("InclusiveNamespaces")
					ns.Space = "ec"
					ns.CreateAttr("xmlns:ec", exclusiveCanonicalizationNamespace)
					ns.CreateAttr(PrefixListAttr, prefixes)
				}
			},
			err: ErrInvalidSignature,
			msg: "more than one InclusiveNamespaces",
		},
		"xpath transform": {
			mutate: func(signedInfo *etree.Element) {
				xpath := transforms(t, signedInfo).CreateElement("Transform")
				xpath.Space = "ds"
				xpath.CreateAttr(AlgorithmAttr, "http://www.w3.org/TR/1999/REC-xpath-19991116")
			},
			err: ErrInvalidSignature,
			msg: "REC-xpath",
		},
		"child of the enveloped signature transform": {
			mutate: func(signedInfo *etree.Element) {
				transforms(t, signedInfo).ChildElements()[0].CreateElement("XPath").Space = "ds"
			},
			strict: "child",
		},
		"child of Transforms that is not a Transform": {
			mutate: func(signedInfo *etree.Element) {
				transforms(t, signedInfo).CreateElement("XPath").Space = "ds"
			},
			strict: "not a Transform",
		},
		"inclusive namespaces": {
			mutate: func(signedInfo *etree.Element) {
				ns := transforms(t, signedInfo).ChildElements()[1].CreateElement("InclusiveNamespaces")
				ns.Space = "ec"
				ns.CreateAttr("xmlns:ec", string(CanonicalXML10ExclusiveAlgorithmId))
				ns.CreateAttr(PrefixListAttr, "xs")
			},
		},
		"child of the canonicalization transform": {
			mutate: func(signedInfo *etree.Element) {
				transforms(t, signedInfo).ChildElements()[1].CreateElement("XPath").Space = "ds"
			},
			strict: "child",
		},
	}

	for name, tc := range testCases {
		for _, strict := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/strict=%t", name, strict), func(t *testing.T) {
				signed, validationContext := signForProfileTest(t, tc.mutate)
				validationContext.RequireExclusiveCanonicalization = strict

				verified, err := validationContext.Validate(signed)
				profileErr := validationContext.CheckSignatureProfile(signed)

				wantErr, wantMsg := tc.err, tc.msg
				if wantErr == nil && strict && tc.strict != "" {
					wantErr, wantMsg = ErrInvalidSignature, tc.strict
				}

				if wantErr == nil {
					require.NoError(t, err)
					require.Equal(t, "id-1234", verified.SelectAttrValue("ID", ""))
					require.NoError(t, profileErr)

					return
				}

				require.Error(t, err)
				require.True(t, errors.Is(err, wantErr), "%v", err)
				require.ErrorContains(t, err, wantMsg)

				// The check that a SignatureVerifier relies on refuses the same signatures.
				require.Error(t, profileErr)
			})
		}
	}
}

// An element without an ID can only be signed with a Reference to the whole document, which is refused.
func TestValidateRefusesASignedElementWithoutID(t *testing.T) {
	signed, validationContext := signForProfileTest(t, nil)
	signed.RemoveAttr("ID")

	_, err := validationContext.Validate(signed)
	require.ErrorIs(t, err, ErrMissingSignature)
	require.ErrorContains(t, err, "no ID")

	keyStore := RandomKeyStoreForTest()
	el := &etree.Element{Tag: "ExampleElement"}

	signed, err = NewDefaultSigningContext(keyStore).SignEnveloped(el)
	require.NoError(t, err)
	require.Equal(t, "", signed.FindElement("./ds:Signature/ds:SignedInfo/ds:Reference").SelectAttrValue(URIAttr, "-"))

	_, certDER, err := keyStore.GetKeyPair()
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	validationContext = NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
	validationContext.Clock = NewFakeClockAt(cert.NotBefore)

	_, err = validationContext.Validate(signed)
	require.ErrorIs(t, err, ErrMissingSignature)
}

// A namespace declaration or a prefixed attribute whose local name is ID isn't the ID of the element, wherever it is
// among the attributes. Exclusive canonicalization drops the declaration, so it can be added to what is signed.
func TestValidateFindsTheUnprefixedID(t *testing.T) {
	signed, validationContext := signForProfileTest(t, nil)
	signed.Attr = append([]etree.Attr{{Space: "xmlns", Key: "ID", Value: "urn:example"}}, signed.Attr...)

	verified, err := validationContext.Validate(signed)
	require.NoError(t, err)
	require.Equal(t, "id-1234", verified.SelectAttrValue("ID", ""))
	require.NoError(t, validationContext.CheckSignatureProfile(signed))

	// With only the declaration the element has no ID.
	signed.Attr = slices.DeleteFunc(signed.Attr, func(attr etree.Attr) bool { return attr.Space == "" && attr.Key == "ID" })

	_, err = validationContext.Validate(signed)
	require.ErrorIs(t, err, ErrMissingSignature)
	require.ErrorContains(t, err, "no ID")
}

// Only a Signature that is a child of the element is one that is enveloped in it: one deeper in the element is
// for the element it is a child of, even when its Reference names the ID of the outer one.
func TestValidateOnlyFindsASignatureThatIsAChild(t *testing.T) {
	signed, validationContext := signForProfileTest(t, nil)

	outer := signed.Copy()
	sig := outer.FindElement("./ds:Signature")
	outer.RemoveChild(sig)
	outer.CreateElement("samlp:Inner").AddChild(sig)

	_, err := validationContext.Validate(outer)
	require.ErrorIs(t, err, ErrMissingSignature)
}

func TestValidateRefusesTwoSignatures(t *testing.T) {
	signed, validationContext := signForProfileTest(t, nil)

	signed.AddChild(signed.FindElement("./ds:Signature").Copy())

	_, err := validationContext.Validate(signed)
	require.ErrorIs(t, err, ErrInvalidSignature)
}
