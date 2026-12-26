// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"regexp"
	"sync"
	"time"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/testcert"
	"authelia.com/provider/saml/internal/xmlutil"
)

const encryptedElementRecipient = "https://sp.example.com/saml2/metadata"

const aes128CBC = "http://www.w3.org/2001/04/xmlenc#aes128-cbc"

const aes192CBC = "http://www.w3.org/2001/04/xmlenc#aes192-cbc"

const aes256CBC = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"

const aes128GCM = "http://www.w3.org/2009/xmlenc11#aes128-gcm"

const aes256GCM = "http://www.w3.org/2009/xmlenc11#aes256-gcm"

const rsaOAEP = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"

const aes192GCM = "http://www.w3.org/2009/xmlenc11#aes192-gcm"

const rsaOAEP11 = "http://www.w3.org/2009/xmlenc11#rsa-oaep"

const digestSHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"

const digestSHA384 = "http://www.w3.org/2001/04/xmldsig-more#sha384"

const digestXMLEnc384 = "http://www.w3.org/2001/04/xmlenc#sha384"

const digestSHA512 = "http://www.w3.org/2001/04/xmlenc#sha512"

const mgf1SHA256 = "http://www.w3.org/2009/xmlenc11#mgf1sha256"

const mgf1SHA384 = "http://www.w3.org/2009/xmlenc11#mgf1sha384"

const mgf1SHA512 = "http://www.w3.org/2009/xmlenc11#mgf1sha512"

const soapTestProtocolNS = "urn:oasis:names:tc:SAML:2.0:protocol"

const soapTestAssertNS = "urn:oasis:names:tc:SAML:2.0:assertion"

const soapTestMessage = `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="id-1" Version="2.0"/>`

const soapTestOtherNS = "https://other.example.com/"

var interopEncryptionMethods = map[string][]saml.EncryptionMethod{
	"aes-128-gcm with oaep mgf1p":         {method(aes128GCM), method(rsaOAEP)},
	"aes-256-gcm with oaep mgf1p sha-256": {method(aes256GCM), oaepMethod(rsaOAEP, digestSHA256, "")},
	"aes-128-cbc with oaep mgf1p":         {method(aes128CBC), method(rsaOAEP)},
	"aes-256-cbc with oaep 1.1 sha-256":   {method(aes256CBC), oaepMethod(rsaOAEP11, digestSHA256, mgf1SHA256)},
	"aes-256-gcm with oaep 1.1 sha-384":   {method(aes256GCM), oaepMethod(rsaOAEP11, digestSHA384, mgf1SHA384)},
	"aes-192-gcm with oaep 1.1 sha-512":   {method(aes192GCM), oaepMethod(rsaOAEP11, digestSHA512, mgf1SHA512)},
}

var testEncryptedNameID = saml.NameID{
	Format:          string(saml.PersistentNameIDFormat),
	NameQualifier:   "https://idp.example.com/saml/metadata",
	SPNameQualifier: encryptedElementRecipient,
	Value:           "p-1234",
}

var encryptionTestKeys = sync.OnceValue(func() []*rsa.PrivateKey {
	keys := make([]*rsa.PrivateKey, 4)

	for i := range keys {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}

		keys[i] = key
	}

	return keys
})

var negotiationKey = sync.OnceValues(func() (*rsa.PrivateKey, *x509.Certificate) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	cert, err := testcert.Create(key, testcert.CommonName("sp.example.com"), testcert.Validity(time.Unix(0, 0), time.Now().Add(100*365*24*time.Hour)))
	if err != nil {
		panic(err)
	}

	return key, cert
})

var testNow = func() time.Time { return time.Now().UTC() }

const auditTestUserName = "alice.audit"

const auditTestSessionIndex = "index-audit"

var specNamespacePrefixes = map[string]string{
	xmlutil.SAMLAssertionNamespace:                       "saml",
	"urn:oasis:names:tc:SAML:2.0:protocol":               "samlp",
	xmlutil.MetadataNamespace:                            "md",
	xmlutil.XMLDSigNamespace:                             "ds",
	xmlutil.XSNamespace:                                  "xs",
	xmlutil.XSINamespace:                                 "xsi",
	"urn:oasis:names:tc:SAML:2.0:profiles:attribute:DCE": "dce",
	"urn:oasis:names:tc:SAML:metadata:X509:query":        "query",
}

// The content of a role that an extension defines isn't read.
var specExtensionRoleLosses = []string{
	"md:EntityDescriptor/md:RoleDescriptor/md:AttributeConsumingService",
	"md:EntityDescriptor/md:RoleDescriptor/md:NameIDFormat",
}

var specFormField = regexp.MustCompile(`name="(\w+)"\s+value="([^"]*)"`)
