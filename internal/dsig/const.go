// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dsig

import (
	"crypto"
	"errors"
	"fmt"
	"regexp"
)

const nsSpace = "xmlns"

// exclusiveCanonicalizationNamespace is the namespace of the InclusiveNamespaces element of the exclusive
// canonicalization transforms.
const exclusiveCanonicalizationNamespace = "http://www.w3.org/2001/10/xml-exc-c14n#"

// Well-known errors
var (
	ErrNonRSAKey           = fmt.Errorf("Private key was not RSA")
	ErrMissingCertificates = fmt.Errorf("No public certificates provided")
)

var uriRegexp = regexp.MustCompile("^#[a-zA-Z_][\\w.-]*$")

var (
	// ErrMissingSignature indicates that the element passed for signature verification has no enveloped signature,
	// or has no ID that one could reference. A signature which references something else is ErrInvalidSignature.
	ErrMissingSignature = errors.New("Missing signature referencing the top-level element")
	ErrInvalidSignature = errors.New("Invalid Signature")
)

const (
	DefaultPrefix = "ds"
	Namespace     = "http://www.w3.org/2000/09/xmldsig#"
)

// Tags
const (
	SignatureTag              = "Signature"
	SignedInfoTag             = "SignedInfo"
	CanonicalizationMethodTag = "CanonicalizationMethod"
	SignatureMethodTag        = "SignatureMethod"
	ReferenceTag              = "Reference"
	TransformsTag             = "Transforms"
	TransformTag              = "Transform"
	DigestMethodTag           = "DigestMethod"
	DigestValueTag            = "DigestValue"
	SignatureValueTag         = "SignatureValue"
	KeyInfoTag                = "KeyInfo"
	KeyNameTag                = "KeyName"
	ObjectTag                 = "Object"
	X509DataTag               = "X509Data"
	X509CertificateTag        = "X509Certificate"
	InclusiveNamespacesTag    = "InclusiveNamespaces"
)

const (
	AlgorithmAttr  = "Algorithm"
	URIAttr        = "URI"
	DefaultIdAttr  = "ID"
	PrefixListAttr = "PrefixList"
)

const (
	RSASHA1SignatureMethod     = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
	RSASHA256SignatureMethod   = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	RSASHA384SignatureMethod   = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
	RSASHA512SignatureMethod   = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
	ECDSASHA1SignatureMethod   = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1"
	ECDSASHA256SignatureMethod = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	ECDSASHA384SignatureMethod = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"
	ECDSASHA512SignatureMethod = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"
)

// The signature methods of ML-DSA (FIPS 204), each for keys of one parameter set, and the namespace of the
// SignatureContext that may accompany them. They are those of draft-eastlake-rfc9231bis-xmlsec-uris-12 §3.3.15 and
// §3.3.17, an individual Internet-Draft, and may change.
const (
	MLDSA44SignatureMethod = signatureContextNamespace + "ml-dsa-44"
	MLDSA65SignatureMethod = signatureContextNamespace + "ml-dsa-65"
	MLDSA87SignatureMethod = signatureContextNamespace + "ml-dsa-87"

	signatureContextNamespace = "http://www.w3.org/2026/08/xmldsig-more#"
	signatureContextTag       = "SignatureContext"
)

const (
	SHA1DigestMethod   = "http://www.w3.org/2000/09/xmldsig#sha1"
	SHA256DigestMethod = "http://www.w3.org/2001/04/xmlenc#sha256"
	SHA384DigestMethod = "http://www.w3.org/2001/04/xmldsig-more#sha384"
	SHA512DigestMethod = "http://www.w3.org/2001/04/xmlenc#sha512"
)

// Well-known signature algorithms
const (
	// Supported canonicalization algorithms
	CanonicalXML10ExclusiveAlgorithmId             AlgorithmID = "http://www.w3.org/2001/10/xml-exc-c14n#"
	CanonicalXML10ExclusiveWithCommentsAlgorithmId AlgorithmID = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"

	CanonicalXML11AlgorithmId             AlgorithmID = "http://www.w3.org/2006/12/xml-c14n11"
	CanonicalXML11WithCommentsAlgorithmId AlgorithmID = "http://www.w3.org/2006/12/xml-c14n11#WithComments"

	CanonicalXML10RecAlgorithmId          AlgorithmID = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
	CanonicalXML10WithCommentsAlgorithmId AlgorithmID = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"

	EnvelopedSignatureAltorithmId AlgorithmID = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
)

var digestAlgorithmIdentifiers = map[crypto.Hash]string{
	crypto.SHA1:   SHA1DigestMethod,
	crypto.SHA256: SHA256DigestMethod,
	crypto.SHA384: SHA384DigestMethod,
	crypto.SHA512: SHA512DigestMethod,
}

var digestAlgorithmsByIdentifier = map[string]crypto.Hash{}
