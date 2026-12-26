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

	testCases := []struct {
		name            string
		have            func(signedInfo *etree.Element)
		expected        error
		expectedMessage string
		expectedStrict  string
	}{
		{name: "AsSigned"},
		{
			name: "ResignedUnchanged",
			have: func(*etree.Element) {},
		},
		{
			name: "NoReference",
			have: func(signedInfo *etree.Element) {
				signedInfo.RemoveChild(reference(t, signedInfo))
			},
			expected:        ErrInvalidSignature,
			expectedMessage: "no Reference to",
		},
		{
			name: "TwoReferences",
			have: func(signedInfo *etree.Element) {
				other := reference(t, signedInfo).Copy()
				other.CreateAttr(URIAttr, "#other-id")
				signedInfo.AddChild(other)
			},
			expected:        ErrInvalidSignature,
			expectedMessage: "exactly one Reference",
		},
		{
			name: "TwoReferencesToTheElement",
			have: func(signedInfo *etree.Element) {
				signedInfo.AddChild(reference(t, signedInfo).Copy())
			},
			expected:        ErrInvalidSignature,
			expectedMessage: "exactly one Reference",
		},
		{
			name:            "ReferenceToTheDocument",
			have:            setURI(""),
			expected:        ErrInvalidSignature,
			expectedMessage: "no Reference to",
		},
		{
			name:            "ReferenceWithout",
			have:            setURI("id-1234"),
			expected:        ErrInvalidSignature,
			expectedMessage: "no Reference to",
		},
		{
			name:            "ReferenceToANearIDWithout",
			have:            setURI("Xid-1234"),
			expected:        ErrInvalidSignature,
			expectedMessage: "no Reference to",
		},
		{
			name:            "ReferenceToAnotherID",
			have:            setURI("#other-id"),
			expected:        ErrInvalidSignature,
			expectedMessage: "no Reference to",
		},
		{
			name: "PrefixedURIStandingInForTheReference",
			have: func(signedInfo *etree.Element) {
				ref := reference(t, signedInfo)
				ref.CreateAttr(URIAttr, "")
				ref.CreateAttr("xmlns:x", "urn:x")
				ref.CreateAttr("x:URI", "#id-1234")
			},
			expected:        ErrInvalidSignature,
			expectedMessage: "URI",
		},
		{
			name: "NoTransforms",
			have: func(signedInfo *etree.Element) {
				ref := reference(t, signedInfo)
				ref.RemoveChild(transforms(t, signedInfo))
			},
			expected:        ErrInvalidSignature,
			expectedMessage: "enveloped signature transform",
		},
		{
			name: "NoEnvelopedSignatureTransform",
			have: func(signedInfo *etree.Element) {
				el := transforms(t, signedInfo)
				el.RemoveChild(el.ChildElements()[0])
			},
			expected:        ErrInvalidSignature,
			expectedMessage: "enveloped signature transform",
		},
		{
			name: "TwoEnvelopedSignatureTransforms",
			have: func(signedInfo *etree.Element) {
				el := transforms(t, signedInfo)
				el.InsertChildAt(0, el.ChildElements()[0].Copy())
			},
			expected:        ErrInvalidSignature,
			expectedMessage: "more than one",
		},
		{
			name: "TwoCanonicalizationTransforms",
			have: func(signedInfo *etree.Element) {
				el := transforms(t, signedInfo)
				el.AddChild(el.ChildElements()[1].Copy())
			},
			expected:        ErrInvalidSignature,
			expectedMessage: "more than one",
		},
		{
			name: "CanonicalizationBeforeTheEnvelopedSignatureTransform",
			have: func(signedInfo *etree.Element) {
				el := transforms(t, signedInfo)
				enveloped := el.ChildElements()[0]
				el.RemoveChild(enveloped)
				el.AddChild(enveloped)
			},
			expected:        ErrInvalidSignature,
			expectedMessage: "must come before",
		},
		{
			name: "TextInTransforms",
			have: func(signedInfo *etree.Element) {
				transforms(t, signedInfo).CreateText("text")
			},
			expectedStrict: "has text",
		},
		{
			name: "TextInTheEnvelopedSignatureTransform",
			have: func(signedInfo *etree.Element) {
				transforms(t, signedInfo).ChildElements()[0].CreateText("text")
			},
			expectedStrict: "has text",
		},
		{
			name: "TextInTheCanonicalizationTransform",
			have: func(signedInfo *etree.Element) {
				transforms(t, signedInfo).ChildElements()[1].CreateText("text")
			},
			expectedStrict: "has text",
		},
		{
			name: "WhitespaceInTheTransforms",
			have: func(signedInfo *etree.Element) {
				el := transforms(t, signedInfo)
				el.CreateText("\n  ")

				for _, transform := range el.ChildElements() {
					transform.CreateText("\n\t ")
				}
			},
		},
		{
			name: "ExclusiveCanonicalizationWithCommentsTransform",
			have: setTransform(CanonicalXML10ExclusiveWithCommentsAlgorithmId),
		},
		{
			name:           "C14n11Transform",
			have:           setTransform(CanonicalXML11AlgorithmId),
			expectedStrict: string(CanonicalXML11AlgorithmId),
		},
		{
			name:           "C14n11WithCommentsTransform",
			have:           setTransform(CanonicalXML11WithCommentsAlgorithmId),
			expectedStrict: string(CanonicalXML11WithCommentsAlgorithmId),
		},
		{
			name:           "C14n10Transform",
			have:           setTransform(CanonicalXML10RecAlgorithmId),
			expectedStrict: string(CanonicalXML10RecAlgorithmId),
		},
		{
			name:           "C14n10WithCommentsTransform",
			have:           setTransform(CanonicalXML10WithCommentsAlgorithmId),
			expectedStrict: string(CanonicalXML10WithCommentsAlgorithmId),
		},
		{
			name: "InclusiveAndExclusiveCanonicalizationTransforms",
			have: func(signedInfo *etree.Element) {
				el := transforms(t, signedInfo)
				inclusive := el.ChildElements()[1].Copy()
				inclusive.CreateAttr(AlgorithmAttr, string(CanonicalXML10RecAlgorithmId))
				el.AddChild(inclusive)
			},
			expected:        ErrInvalidSignature,
			expectedMessage: "more than one canonicalization transform",
		},
		{
			name: "NoCanonicalizationTransform",
			have: func(signedInfo *etree.Element) {
				el := transforms(t, signedInfo)
				el.RemoveChild(el.ChildElements()[1])
			},
			expectedStrict: "exclusive canonicalization transform",
		},
		{
			name:           "C14n10CanonicalizationMethod",
			have:           setMethod(CanonicalXML10RecAlgorithmId),
			expectedStrict: "CanonicalizationMethod " + string(CanonicalXML10RecAlgorithmId),
		},
		{
			name:           "C14n11CanonicalizationMethod",
			have:           setMethod(CanonicalXML11AlgorithmId),
			expectedStrict: "CanonicalizationMethod " + string(CanonicalXML11AlgorithmId),
		},
		{
			name: "ExclusiveCanonicalizationWithCommentsCanonicalizationMethod",
			have: setMethod(CanonicalXML10ExclusiveWithCommentsAlgorithmId),
		},
		{
			name: "TwoCanonicalizationMethods",
			have: func(signedInfo *etree.Element) {
				method := signedInfo.FindElement("./ds:CanonicalizationMethod")
				signedInfo.InsertChildAt(method.Index()+1, method.Copy())
			},
			expected:        ErrInvalidSignature,
			expectedMessage: "exactly one CanonicalizationMethod",
		},
		{
			name: "PrefixedAlgorithmStandingInForATransform",
			have: func(signedInfo *etree.Element) {
				transform := transforms(t, signedInfo).ChildElements()[1]
				transform.CreateAttr("xmlns:x", "urn:x")
				transform.CreateAttr("x:Algorithm", "http://www.w3.org/TR/1999/REC-xpath-19991116")
			},
			expected:        ErrInvalidSignature,
			expectedMessage: "single Algorithm",
		},
		{
			name: "TwoTransforms",
			have: func(signedInfo *etree.Element) {
				ref := reference(t, signedInfo)
				ref.InsertChildAt(transforms(t, signedInfo).Index(), transforms(t, signedInfo).Copy())
			},
			expected:        ErrInvalidSignature,
			expectedMessage: "one Transforms",
		},
		{
			name: "TwoInclusiveNamespaces",
			have: func(signedInfo *etree.Element) {
				transform := transforms(t, signedInfo).ChildElements()[1]
				for _, prefixes := range []string{"xs", "samlp"} {
					ns := transform.CreateElement("InclusiveNamespaces")
					ns.Space = "ec"
					ns.CreateAttr("xmlns:ec", exclusiveCanonicalizationNamespace)
					ns.CreateAttr(PrefixListAttr, prefixes)
				}
			},
			expected:        ErrInvalidSignature,
			expectedMessage: "more than one InclusiveNamespaces",
		},
		{
			name: "TwoInclusiveNamespacesOfTheCanonicalizationMethod",
			have: func(signedInfo *etree.Element) {
				method := signedInfo.FindElement("./ds:CanonicalizationMethod")
				for range 2 {
					ns := method.CreateElement("ec:InclusiveNamespaces")
					ns.CreateAttr("xmlns:ec", exclusiveCanonicalizationNamespace)
					ns.CreateAttr(PrefixListAttr, "unused")
				}
			},
			expected:        ErrInvalidSignature,
			expectedMessage: "more than one InclusiveNamespaces",
		},
		{
			name: "XpathTransform",
			have: func(signedInfo *etree.Element) {
				xpath := transforms(t, signedInfo).CreateElement("Transform")
				xpath.Space = "ds"
				xpath.CreateAttr(AlgorithmAttr, "http://www.w3.org/TR/1999/REC-xpath-19991116")
			},
			expected:        ErrInvalidSignature,
			expectedMessage: "REC-xpath",
		},
		{
			name: "ChildOfTheEnvelopedSignatureTransform",
			have: func(signedInfo *etree.Element) {
				transforms(t, signedInfo).ChildElements()[0].CreateElement("XPath").Space = "ds"
			},
			expectedStrict: "child",
		},
		{
			name: "ChildOfTransformsThatIsNotATransform",
			have: func(signedInfo *etree.Element) {
				transforms(t, signedInfo).CreateElement("XPath").Space = "ds"
			},
			expectedStrict: "not a Transform",
		},
		{
			name: "InclusiveNamespaces",
			have: func(signedInfo *etree.Element) {
				ns := transforms(t, signedInfo).ChildElements()[1].CreateElement("InclusiveNamespaces")
				ns.Space = "ec"
				ns.CreateAttr("xmlns:ec", string(CanonicalXML10ExclusiveAlgorithmId))
				ns.CreateAttr(PrefixListAttr, "xs")
			},
		},
		{
			name: "ChildOfTheCanonicalizationTransform",
			have: func(signedInfo *etree.Element) {
				transforms(t, signedInfo).ChildElements()[1].CreateElement("XPath").Space = "ds"
			},
			expectedStrict: "child",
		},
	}

	for _, tc := range testCases {
		for _, strict := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/Strict=%t", tc.name, strict), func(t *testing.T) {
				signed, validationContext := signForProfileTest(t, tc.have)
				validationContext.RequireExclusiveCanonicalization = strict

				verified, err := validationContext.Validate(signed)
				profileErr := validationContext.CheckSignatureProfile(signed)

				wantErr, wantMsg := tc.expected, tc.expectedMessage
				if wantErr == nil && strict && tc.expectedStrict != "" {
					wantErr, wantMsg = ErrInvalidSignature, tc.expectedStrict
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
	testCases := []struct {
		name     string
		have     func(string) string
		expected bool
	}{
		{name: "AsSigned", have: func(value string) string { return value }},
		{name: "Wrapped", have: func(value string) string { return value[:20] + "\n" + value[20:] }},
		{name: "Indented", have: func(value string) string { return "\n\t    " + value[:21] + "\n\t    " + value[21:] + "\n\t" }},
		{name: "CarriageReturns", have: func(value string) string {
			return value[:20] + "\r\n  " + value[20:]
		}},
		{name: "WhiteSpaceThatIsntOfXML", have: func(value string) string { return value[:20] + "\u00a0" + value[20:] }, expected: true},
		{name: "AnotherCharacter", have: func(value string) string { return value[:20] + "-" + value[20:] }, expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name+"/DigestValue", func(t *testing.T) {
			signed, ctx := signForProfileTest(t, func(signedInfo *etree.Element) {
				el := reference(t, signedInfo).FindElement("./ds:DigestValue")
				el.SetText(tc.have(el.Text()))
			})

			_, err := ctx.Validate(signed)
			require.Equal(t, tc.expected, err != nil, "%v", err)
		})

		t.Run(tc.name+"/SignatureValue", func(t *testing.T) {
			signed, ctx := signForProfileTest(t, nil)
			el := signed.FindElement("./ds:Signature/ds:SignatureValue")
			el.SetText(tc.have(el.Text()))

			_, err := ctx.Validate(signed)
			require.Equal(t, tc.expected, err != nil, "%v", err)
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

	canonical, err := signingContext.Canonicalizer.Canonicalize(detached)
	require.NoError(t, err)

	raw, err := signingContext.sign(canonical)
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
