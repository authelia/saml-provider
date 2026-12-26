// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package interop

import "regexp"

const keysDir = "../../testdata/interop/keys"

const liveRelayState = "relay?a=b&c=d+e é"

const (
	keycloakFormat    = "saml_name_id_format"
	keycloakRSAOAEP   = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
	keycloakAES256CBC = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
)

var (
	liveForm  = regexp.MustCompile(`(?is)<form[^>]*\baction\s*=\s*["']([^"']*)["']`)
	liveInput = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	liveAttr  = regexp.MustCompile(`(?is)\b(name|value)\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	liveTags  = regexp.MustCompile(`(?s)<script.*?</script>|<style.*?</style>|<[^>]*>`)
)

const simpleSAMLphpEntityID = "urn:x-simplesamlphp:interop"

const (
	wso2Applications    = "/api/server/v1/applications"
	wso2Providers       = "/api/server/v1/identity-providers"
	wso2Password        = "Interop-2026"
	wso2Authenticator   = "U0FNTFNTT0F1dGhlbnRpY2F0b3I"
	wso2AES128GCM       = "http://www.w3.org/2009/xmlenc11#aes128-gcm"
	wso2AES256GCM       = "http://www.w3.org/2009/xmlenc11#aes256-gcm"
	wso2RSAOAEP11       = "http://www.w3.org/2009/xmlenc11#rsa-oaep"
	wso2ClassRef        = "urn:oasis:names:tc:SAML:2.0:ac:classes:"
	wso2ServiceProvider = "https://wso2-federated.example.com/wso2"
)

const (
	shibbolethUser           = "alice"
	shibbolethSPEntityID     = "https://shibboleth-sp.example.org/shibboleth"
	shibbolethPAOS           = "application/vnd.paos+xml"
	shibbolethProfileSetting = "http://shibboleth.net/ns/profiles/"
	shibbolethURI            = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"

	shibbolethSHA256      = "http://www.w3.org/2001/04/xmlenc#sha256"
	shibbolethSHA512      = "http://www.w3.org/2001/04/xmlenc#sha512"
	shibbolethRSASHA256   = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	shibbolethRSASHA512   = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
	shibbolethECDSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	shibbolethAES256CBC   = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
	shibbolethAES256GCM   = "http://www.w3.org/2009/xmlenc11#aes256-gcm"
	shibbolethOAEP        = "http://www.w3.org/2009/xmlenc11#rsa-oaep"
)

var shibbolethFrame = regexp.MustCompile(`(?is)<iframe\b[^>]*\bsrc="([^"]*)"`)

const (
	authentikAES256GCM    = "http://www.w3.org/2009/xmlenc11#aes256-gcm"
	authentikRSASHA1      = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
	authentikRSASHA512    = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
	authentikECDSASHA256  = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	authentikSHA512       = "http://www.w3.org/2001/04/xmlenc#sha512"
	authentikUsername     = "http://schemas.goauthentik.io/2021/02/saml/username"
	authentikURI          = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"
	authentikKerberos     = "urn:oasis:names:tc:SAML:2.0:nameid-format:kerberos"
	authentikWindows      = "urn:oasis:names:tc:SAML:1.1:nameid-format:WindowsDomainQualifiedName"
	authentikWrongWindows = "urn:oasis:names:tc:SAML:2.0:nameid-format:WindowsDomainQualifiedName"
	authentikPairwise     = "import hashlib\nreturn hashlib.sha256(f\"{provider.pk}-{request.user.uid}\".encode()).hexdigest()"
	authentikMapping      = `return {"email": properties.get("urn:oid:0.9.2342.19200300.100.1.3"), "name": properties.get("urn:oid:2.5.4.42")}`
)

const (
	crewjamEntraMail  = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"
	crewjamCommonName = "urn:oid:2.5.4.3"
	crewjamX509       = "urn:oasis:names:tc:SAML:2.0:ac:classes:X509"
	crewjamKerberos   = "urn:oasis:names:tc:SAML:2.0:ac:classes:Kerberos"
	crewjamProtected  = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
	crewjamAES256GCM  = "http://www.w3.org/2009/xmlenc11#aes256-gcm"
	crewjamAES256CBC  = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
)
