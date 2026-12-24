// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dsig

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig/etreeutils"
)

func TestDigest(t *testing.T) {
	canonicalizer := MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	doc := etree.NewDocument()
	err := doc.ReadFromBytes([]byte(canonicalResponse))
	require.NoError(t, err)

	vc := NewDefaultValidationContext(nil)
	digest, err := vc.digest(doc.Root(), "http://www.w3.org/2001/04/xmlenc#sha256", canonicalizer)
	require.NoError(t, err)
	require.Equal(t, "gvXF2ygtu4WbVYdepEtHFbgCZLfKW893eFF+x6gjX80=", base64.StdEncoding.EncodeToString(digest))

	doc = etree.NewDocument()
	err = doc.ReadFromBytes([]byte(canonicalResponse2))
	require.NoError(t, err)

	vc = NewDefaultValidationContext(nil)
	digest, err = vc.digest(doc.Root(), "http://www.w3.org/2001/04/xmlenc#sha256", canonicalizer)
	require.NoError(t, err)
	require.Equal(t, "npTAl6kraksBlCRlunbyD6nICTcfsDaHjPXVxoDPrw0=", base64.StdEncoding.EncodeToString(digest))

}

func TestFindSignature(t *testing.T) {
	doc := etree.NewDocument()
	err := doc.ReadFromBytes([]byte(rawResponse))
	require.NoError(t, err)

	vc := NewDefaultValidationContext(nil)

	el := doc.Root()

	sig, err := vc.findSignature(el)
	require.NoError(t, err)
	require.NotNil(t, sig)

	children := sig.UnderlyingElement().ChildElements()
	require.True(t, len(children) == 3)
	require.Equal(t, "SignedInfo", children[0].Tag)
	require.Equal(t, "SignatureValue", children[1].Tag)
	require.Equal(t, "KeyInfo", children[2].Tag)
}

func TestTransform(t *testing.T) {
	doc := etree.NewDocument()
	err := doc.ReadFromBytes([]byte(rawResponse))
	require.NoError(t, err)

	vc := NewDefaultValidationContext(nil)

	el := doc.Root()

	sig, err := vc.findSignature(el)
	require.NoError(t, err)

	ref := &sig.SignedInfo.References[0]

	transformed, canonicalizer, err := vc.transform(el, sig, ref)
	require.NoError(t, err)
	require.NotEmpty(t, transformed)
	require.IsType(t, &c14N10ExclusiveCanonicalizer{}, canonicalizer)

	doc = etree.NewDocument()
	doc.SetRoot(transformed)

	str, err := doc.WriteToString()
	require.NoError(t, err)
	require.Equal(t, expectedTransformation, str)
}

func TestValidateWithEmptySignatureReference(t *testing.T) {
	doc := etree.NewDocument()
	err := doc.ReadFromBytes([]byte(emptyReference))
	require.NoError(t, err)

	sig := doc.FindElement("//" + SignatureTag)
	require.NotEmpty(t, sig)

	signedInfo := sig.FindElement(childPath(sig.Space, SignedInfoTag))
	require.NotEmpty(t, signedInfo)
	reference := signedInfo.FindElement(childPath(sig.Space, ReferenceTag))
	require.NotEmpty(t, reference)
	require.Empty(t, reference.SelectAttr(URIAttr).Value)

	block, _ := pem.Decode([]byte(oktaCert))
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	vc := NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
	vc.Clock = NewFakeClockAt(cert.NotBefore)

	_, err = vc.Validate(doc.Root())
	require.ErrorIs(t, err, ErrInvalidSignature)
}

func TestValidateWithValid(t *testing.T) {
	doc := etree.NewDocument()
	err := doc.ReadFromBytes([]byte(validExample))
	require.NoError(t, err)

	block, _ := pem.Decode([]byte(validateCert))
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err, "couldn't parse okta cert pem block")

	certStore := MemoryX509CertificateStore{
		Roots: []*x509.Certificate{cert},
	}
	vc := NewDefaultValidationContext(&certStore)

	el, err := vc.Validate(doc.Root())
	require.NoError(t, err)
	require.NotEmpty(t, el)
}

func TestValidateWithModified(t *testing.T) {
	doc := etree.NewDocument()
	err := doc.ReadFromBytes([]byte(modifiedToBeTodd))
	require.NoError(t, err)

	block, _ := pem.Decode([]byte(validateCert))
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err, "couldn't parse okta cert pem block")

	certStore := MemoryX509CertificateStore{
		Roots: []*x509.Certificate{cert},
	}
	vc := NewDefaultValidationContext(&certStore)

	_, err = vc.Validate(doc.Root())
	require.Error(t, err)
}

func TestValidateWithModifiedAndSignatureEdited(t *testing.T) {
	doc := etree.NewDocument()
	err := doc.ReadFromBytes([]byte(spoofedAsTodd))
	require.NoError(t, err)

	block, _ := pem.Decode([]byte(validateCert))
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err, "couldn't parse okta cert pem block")

	certStore := MemoryX509CertificateStore{
		Roots: []*x509.Certificate{cert},
	}
	vc := NewDefaultValidationContext(&certStore)

	_, err = vc.Validate(doc.Root())
	require.Error(t, err)
}

func TestMapPathAndRemove(t *testing.T) {
	doc := etree.NewDocument()
	err := doc.ReadFromString(`<X><Y/><Y><RemoveMe xmlns="x"/></Y></X>`)
	require.NoError(t, err)

	el, err := etreeutils.NSFindOne(doc.Root(), "x", "RemoveMe")
	require.NoError(t, err)
	require.NotNil(t, el)

	path := mapPathToElement(doc.Root(), el)
	removed := removeElementAtPath(doc.Root(), path)
	require.True(t, removed)

	el, err = etreeutils.NSFindOne(doc.Root(), "x", "RemoveMe")
	require.NoError(t, err)
	require.Nil(t, el)
}

func TestValidateRefusesAlgorithmsThatAreNotListed(t *testing.T) {
	keyStore := RandomKeyStoreForTest().(*MemoryX509KeyStore)

	cert, err := x509.ParseCertificate(keyStore.cert)
	require.NoError(t, err)

	el := &etree.Element{Space: "samlp", Tag: "AuthnRequest"}
	el.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")
	el.CreateAttr("ID", "_97e34c50-65ec-4132-8b39-02933960a96a")

	sign := func(method string) *etree.Element {
		signingContext, err := NewSigningContext(keyStore.privateKey, [][]byte{keyStore.cert})
		require.NoError(t, err)
		require.NoError(t, signingContext.SetSignatureMethod(method))

		signed, err := signingContext.SignEnveloped(el)
		require.NoError(t, err)

		return signed
	}

	validate := func(signed *etree.Element, signatureMethods, digestMethods []string) error {
		validationContext := NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
		validationContext.SignatureMethods = signatureMethods
		validationContext.DigestMethods = digestMethods

		_, err := validationContext.Validate(signed)

		return err
	}

	sha1, sha256 := sign(RSASHA1SignatureMethod), sign(RSASHA256SignatureMethod)

	require.NoError(t, validate(sha1, nil, nil))
	require.NoError(t, validate(sha256, nil, nil))

	require.NoError(t, validate(sha256, []string{RSASHA256SignatureMethod}, []string{SHA256DigestMethod}))
	require.NoError(t, validate(sha1, []string{RSASHA1SignatureMethod}, []string{SHA1DigestMethod}))

	require.EqualError(t, validate(sha1, []string{RSASHA256SignatureMethod}, nil),
		"signature method "+RSASHA1SignatureMethod+" is not allowed")
	require.EqualError(t, validate(sha1, nil, []string{SHA256DigestMethod}),
		"digest method "+SHA1DigestMethod+" is not allowed")
	require.EqualError(t, validate(sha1, []string{RSASHA1SignatureMethod}, []string{SHA256DigestMethod}),
		"digest method "+SHA1DigestMethod+" is not allowed")

	require.Error(t, validate(sha256, []string{}, nil))
	require.Error(t, validate(sha256, nil, []string{}))
}

func TestValidateWithKey(t *testing.T) {
	signer := RandomKeyStoreForTest()
	signingContext := NewDefaultSigningContext(signer)

	el := &etree.Element{Tag: "ExampleElement"}
	el.CreateAttr("ID", "id1234")

	signed, err := signingContext.SignEnveloped(el)
	require.NoError(t, err)

	key, _, err := signer.GetKeyPair()
	require.NoError(t, err)

	validationContext := NewDefaultValidationContext(&MemoryX509CertificateStore{})
	validationContext.SignatureMethods = []string{RSASHA256SignatureMethod}
	validationContext.DigestMethods = []string{SHA256DigestMethod}

	_, err = validationContext.Validate(signed)
	require.Error(t, err)

	verified, err := validationContext.ValidateWithKey(signed, &key.PublicKey)
	require.NoError(t, err)
	require.Equal(t, "ExampleElement", verified.Tag)
	require.Equal(t, "id1234", verified.SelectAttrValue("ID", ""))

	other, _, err := RandomKeyStoreForTest().GetKeyPair()
	require.NoError(t, err)

	_, err = validationContext.ValidateWithKey(signed, &other.PublicKey)
	require.Error(t, err)

	_, err = validationContext.ValidateWithKey(signed, nil)
	require.Error(t, err)

	validationContext.SignatureMethods = []string{RSASHA512SignatureMethod}
	_, err = validationContext.ValidateWithKey(signed, &key.PublicKey)
	require.ErrorContains(t, err, "is not allowed")

	altered := signed.Copy()
	altered.CreateAttr("Other", "value")

	validationContext.SignatureMethods = nil
	_, err = validationContext.ValidateWithKey(altered, &key.PublicKey)
	require.Error(t, err)
}
