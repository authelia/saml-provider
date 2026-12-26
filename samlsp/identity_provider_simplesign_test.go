// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
)

func simpleSign(t *testing.T, sp *Provider, signed string) string {
	t.Helper()

	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(nil, spConfig(sp).Key.(*rsa.PrivateKey), crypto.SHA256, digest[:])
	require.NoError(t, err)

	return base64.StdEncoding.EncodeToString(signature)
}

func elementXML(t *testing.T, el *etree.Element) string {
	t.Helper()

	doc := etree.NewDocument()
	doc.SetRoot(el)

	return mustString(t, doc)
}

func mustString(t *testing.T, doc *etree.Document) string {
	t.Helper()

	out, err := doc.WriteToString()
	require.NoError(t, err)

	return out
}

func withoutSignatures(sp Provider) *Provider {
	clone := cloneSP(&sp)
	spConfig(clone).SignatureMethod, spConfig(clone).Key = "", nil

	return clone
}

func simpleSignedForm(t *testing.T, sp *Provider, parameter, message, relayState string) url.Values { //nolint:unparam // The helper is as it is in the tests of package samlidp, which use all of it.
	t.Helper()

	signed := parameter + "=" + message
	form := url.Values{parameter: {base64.StdEncoding.EncodeToString([]byte(message))}}

	if relayState != "" {
		signed += "&RelayState=" + relayState

		form.Set("RelayState", relayState)
	}

	signed += "&SigAlg=" + dsig.RSASHA256SignatureMethod

	form.Set("SigAlg", dsig.RSASHA256SignatureMethod)
	form.Set("Signature", simpleSign(t, sp, signed))

	return form
}

func postForm(target string, form url.Values) *http.Request {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return r
}

func formFields(body string) map[string]string {
	fields := map[string]string{}
	for _, match := range regexp.MustCompile(`name="(\w+)" value="([^"]*)"`).FindAllStringSubmatch(body, -1) {
		fields[match[1]] = html.UnescapeString(match[2])
	}

	return fields
}
