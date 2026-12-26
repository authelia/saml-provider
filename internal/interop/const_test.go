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
