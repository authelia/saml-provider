// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dsig

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"regexp"
)

const nsSpace = "xmlns"

// exclusiveCanonicalizationNamespace is the namespace of the InclusiveNamespaces element of the exclusive
// canonicalization transforms.
const exclusiveCanonicalizationNamespace = "http://www.w3.org/2001/10/xml-exc-c14n#"

var uriRegexp = regexp.MustCompile("^#[a-zA-Z_][\\w.-]*$")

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

var digestAlgorithmIdentifiers = map[crypto.Hash]string{
	crypto.SHA1:   SHA1DigestMethod,
	crypto.SHA256: SHA256DigestMethod,
	crypto.SHA384: SHA384DigestMethod,
	crypto.SHA512: SHA512DigestMethod,
}

var digestAlgorithmsByIdentifier = map[string]crypto.Hash{}

// signatureMethods is every signature method, those for an RSA key and then those for an ECDSA key, each from the
// weakest hash, and then those for an ML-DSA key from the weakest parameter set.
//
// MISS ASVS v5.0.0-11.6.1: only approved signature algorithms are to be used, and those for an RSA key are all
// RSASSA-PKCS1-v1_5, which is disallowed. RSASSA-PSS isn't implemented.
//
// ASVS v5.0.0-11.4.1, v5.0.0-11.4.3: a signature must not use SHA-1, whose methods are here to be recognized and are in
// no default list.
var signatureMethods = []SignatureMethod{
	{RSASHA1SignatureMethod, x509.RSA, crypto.SHA1, x509.SHA1WithRSA},
	{RSASHA256SignatureMethod, x509.RSA, crypto.SHA256, x509.SHA256WithRSA},
	{RSASHA384SignatureMethod, x509.RSA, crypto.SHA384, x509.SHA384WithRSA},
	{RSASHA512SignatureMethod, x509.RSA, crypto.SHA512, x509.SHA512WithRSA},
	{ECDSASHA1SignatureMethod, x509.ECDSA, crypto.SHA1, x509.ECDSAWithSHA1},
	{ECDSASHA256SignatureMethod, x509.ECDSA, crypto.SHA256, x509.ECDSAWithSHA256},
	{ECDSASHA384SignatureMethod, x509.ECDSA, crypto.SHA384, x509.ECDSAWithSHA384},
	{ECDSASHA512SignatureMethod, x509.ECDSA, crypto.SHA512, x509.ECDSAWithSHA512},
	{MLDSA44SignatureMethod, x509.MLDSA, 0, x509.MLDSA44},
	{MLDSA65SignatureMethod, x509.MLDSA, 0, x509.MLDSA65},
	{MLDSA87SignatureMethod, x509.MLDSA, 0, x509.MLDSA87},
}

// mldsaParameters is the parameter set of the keys that each signature method of ML-DSA is for.
var mldsaParameters = map[string]mldsa.Parameters{
	MLDSA44SignatureMethod: mldsa.MLDSA44(),
	MLDSA65SignatureMethod: mldsa.MLDSA65(),
	MLDSA87SignatureMethod: mldsa.MLDSA87(),
}
