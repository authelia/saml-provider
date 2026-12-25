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
