// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"net/http"
	"time"

	"authelia.com/provider/saml/samlidp"
)

func hardeningRequest(idAttr string, issueInstant time.Time, body string) []byte {
	return []byte(`<AuthnRequest xmlns="urn:oasis:names:tc:SAML:2.0:protocol" ` +
		`AssertionConsumerServiceURL="https://sp.example.com/saml2/acs" ` +
		`Destination="https://idp.example.com/saml/sso" ` + idAttr + ` ` +
		`IssueInstant="` + issueInstant.UTC().Format(time.RFC3339) + `" Version="2.0">` + body + `</AuthnRequest>`)
}

func hardeningValidate(test *IdentityProviderTest, buf []byte) (*samlidp.AuthnRequest, error) {
	req := &samlidp.AuthnRequest{Now: testNow(), IDP: &test.IDP, RequestBuffer: buf}
	req.HTTPRequest, _ = http.NewRequest("POST", "https://idp.example.com/saml/sso", nil)

	return req, req.Validate()
}
