// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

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
		"two InclusiveNamespaces of the canonicalization method": {
			mutate: func(signedInfo *etree.Element) {
				method := signedInfo.FindElement("./ds:CanonicalizationMethod")
				for range 2 {
					ns := method.CreateElement("ec:InclusiveNamespaces")
					ns.CreateAttr("xmlns:ec", exclusiveCanonicalizationNamespace)
					ns.CreateAttr(PrefixListAttr, "unused")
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

				require.Error(t, profileErr)
			})
		}
	}
}

func TestValidateIgnoresWhiteSpaceInBase64(t *testing.T) {
	for name, tc := range map[string]struct {
		rewrite func(string) string
		refused bool
	}{
		"as signed": {rewrite: func(value string) string { return value }},
		"wrapped":   {rewrite: func(value string) string { return value[:20] + "\n" + value[20:] }},
		"indented":  {rewrite: func(value string) string { return "\n\t    " + value[:21] + "\n\t    " + value[21:] + "\n\t" }},
		"carriage returns": {rewrite: func(value string) string {
			return value[:20] + "\r\n  " + value[20:]
		}},
		"white space that isn't of XML": {rewrite: func(value string) string { return value[:20] + "\u00a0" + value[20:] }, refused: true},
		"another character":             {rewrite: func(value string) string { return value[:20] + "-" + value[20:] }, refused: true},
	} {
		t.Run(name+"/DigestValue", func(t *testing.T) {
			signed, ctx := signForProfileTest(t, func(signedInfo *etree.Element) {
				el := reference(t, signedInfo).FindElement("./ds:DigestValue")
				el.SetText(tc.rewrite(el.Text()))
			})

			_, err := ctx.Validate(signed)
			require.Equal(t, tc.refused, err != nil, "%v", err)
		})

		t.Run(name+"/SignatureValue", func(t *testing.T) {
			signed, ctx := signForProfileTest(t, nil)
			el := signed.FindElement("./ds:Signature/ds:SignatureValue")
			el.SetText(tc.rewrite(el.Text()))

			_, err := ctx.Validate(signed)
			require.Equal(t, tc.refused, err != nil, "%v", err)
		})
	}
}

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

func TestValidateFindsTheUnprefixedID(t *testing.T) {
	signed, validationContext := signForProfileTest(t, nil)
	signed.Attr = append([]etree.Attr{{Space: "xmlns", Key: "ID", Value: "urn:example"}}, signed.Attr...)

	verified, err := validationContext.Validate(signed)
	require.NoError(t, err)
	require.Equal(t, "id-1234", verified.SelectAttrValue("ID", ""))
	require.NoError(t, validationContext.CheckSignatureProfile(signed))

	signed.Attr = slices.DeleteFunc(signed.Attr, func(attr etree.Attr) bool { return attr.Space == "" && attr.Key == "ID" })

	_, err = validationContext.Validate(signed)
	require.ErrorIs(t, err, ErrMissingSignature)
	require.ErrorContains(t, err, "no ID")
}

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
