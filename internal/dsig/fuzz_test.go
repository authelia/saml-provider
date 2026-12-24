// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dsig

import (
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/beevik/etree"
)

func FuzzValidateXML(f *testing.F) {
	f.Add([]byte(fuzzSeedXML))
	f.Add([]byte(`<root ID="r1"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2006/12/xml-c14n11"/><ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/><ds:DigestValue>dGVzdA==</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>dGVzdA==</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>dGVzdA==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature></root>`))
	f.Add([]byte(`<a xmlns:ns1="http://example.com" xmlns:ns2="http://example.org"><ns1:b><ns2:c/></ns1:b></a>`))
	f.Add([]byte(`<x></x>`))

	f.Fuzz(func(t *testing.T, data []byte) {
		doc := etree.NewDocument()
		err := doc.ReadFromBytes(data)
		if err != nil {
			return
		}

		root := doc.Root()
		if root == nil {
			return
		}

		certStore := &MemoryX509CertificateStore{
			Roots: []*x509.Certificate{},
		}

		ctx := NewDefaultValidationContext(certStore)
		ctx.Clock = NewFakeClockAt(time.Date(2016, 3, 15, 0, 22, 0, 0, time.UTC))

		ctx.Validate(root)
	})
}

func FuzzCanonicalize(f *testing.F) {
	f.Add([]byte(`<root xmlns:a="http://a" xmlns:b="http://b"><a:child b:attr="val">text</a:child></root>`))
	f.Add([]byte(`<r xmlns="http://default"><child xmlns:x="http://x" x:a="1"/></r>`))
	f.Add([]byte(`<e xmlns:ns1="http://ns1" xmlns:ns2="http://ns2"><ns1:a><ns2:b ns1:c="d"><!-- comment --></ns2:b></ns1:a></e>`))
	f.Add([]byte(`<a xml:lang="en" xml:space="preserve">  text  </a>`))

	canonicalizers := []Canonicalizer{
		MakeC14N10ExclusiveCanonicalizerWithPrefixList(""),
		MakeC14N10ExclusiveWithCommentsCanonicalizerWithPrefixList(""),
		MakeC14N11Canonicalizer(),
		MakeC14N11WithCommentsCanonicalizer(),
		MakeC14N10RecCanonicalizer(),
		MakeC14N10WithCommentsCanonicalizer(),
		MakeNullCanonicalizer(),
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		doc := etree.NewDocument()
		err := doc.ReadFromBytes(data)
		if err != nil {
			return
		}

		root := doc.Root()
		if root == nil {
			return
		}

		for _, c := range canonicalizers {
			c.Canonicalize(root.Copy())
		}
	})
}

func FuzzSignRoundTrip(f *testing.F) {
	f.Add([]byte(`<root ID="id123"><child>content</child></root>`))
	f.Add([]byte(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a1"><saml:Issuer>test</saml:Issuer></saml:Assertion>`))
	f.Add([]byte(`<doc xmlns:a="http://a.example" xmlns:b="http://b.example"><a:el b:attr="v">data</a:el></doc>`))

	f.Fuzz(func(t *testing.T, data []byte) {
		doc := etree.NewDocument()
		err := doc.ReadFromBytes(data)
		if err != nil {
			return
		}

		root := doc.Root()
		if root == nil {
			return
		}

		if len(data) > 1024*64 {
			return
		}

		ks := RandomKeyStoreForTest()
		sigCtx := NewDefaultSigningContext(ks)

		signed, err := sigCtx.SignEnveloped(root)
		if err != nil {
			return
		}

		key, cert, err := ks.GetKeyPair()
		if err != nil {
			return
		}
		_ = key

		parsedCert, err := x509.ParseCertificate(cert)
		if err != nil {
			return
		}

		certStore := &MemoryX509CertificateStore{
			Roots: []*x509.Certificate{parsedCert},
		}

		valCtx := NewDefaultValidationContext(certStore)
		valCtx.Validate(signed)
	})
}

func FuzzValidateWithCert(f *testing.F) {
	f.Add([]byte(fuzzSeedXML))

	block, _ := pem.Decode([]byte(oktaCertPEM))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		f.Fatal(err)
	}

	certStore := &MemoryX509CertificateStore{
		Roots: []*x509.Certificate{cert},
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		doc := etree.NewDocument()
		err := doc.ReadFromBytes(data)
		if err != nil {
			return
		}

		root := doc.Root()
		if root == nil {
			return
		}

		ctx := NewDefaultValidationContext(certStore)
		ctx.Clock = NewFakeClockAt(time.Date(2016, 3, 15, 0, 22, 0, 0, time.UTC))

		ctx.Validate(root)
	})
}
