// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlrv

import (
	"strings"
)

const benchmarkAuthnRequest = `<samlp:AuthnRequest xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="id-fcd102ff08c1a3f679d62a84116de12ca538be36" Version="2.0" IssueInstant="2026-11-18T12:16:29.11Z" Destination="https://idp.example.com/saml/sso" AssertionConsumerServiceURL="https://sp.example.com/saml2/acs" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"><saml:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">https://sp.example.com/saml2/metadata</saml:Issuer><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#id-fcd102ff08c1a3f679d62a84116de12ca538be36"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>aliciwqCjrLjgzj6I37RtzKldlwKtZw6Ia452hV2zVg=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>` +
	"N2+sXRhGuNtSSysn0D1luMs6BNrR0rbj0gNjRN83f4Iy3gGuUicT2f8/XlEc4AMT4EpayPSh0QvIejgAhaDwILjDQkAYmOhDe68L7RC6jc9euouiNlaP7FP7K7EAvEARl3NIxxpuxpjgD7iqvBMa/nd/uvNvcS948QqwI4m4ZKBzTC4keO8/acGxLZHBAvldIhClweNrKcGZAHDH9wjr16DyEe2k9IcIdIC1mG7umPToXoh0VFGNuIa/PZNJi4o64o/aV/JerTEMMLsSDIew2K1V2hwLd5fUALRLLXUEPbZiAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==" +
	`</ds:SignatureValue></ds:Signature></samlp:AuthnRequest>`

var benchmarkSizes = []int{1 << 10, 2 << 10, 4 << 10, 8 << 10, 16 << 10}

var benchmarkDocuments = []struct {
	name string
	make func(size int) string
}{
	{"text", func(size int) string {
		return benchmarkWrap(size, func(budget int) string { return strings.Repeat("x", budget) })
	}},
	{"escaped text", func(size int) string {
		return benchmarkWrap(size, func(budget int) string { return strings.Repeat(`"`, budget) })
	}},
	{"comments", func(size int) string {
		return benchmarkWrap(size, func(budget int) string { return strings.Repeat("<!---->", budget/len("<!---->")) })
	}},
	{"elements", func(size int) string {
		return benchmarkWrap(size, func(budget int) string { return strings.Repeat("<a/>", budget/len("<a/>")) })
	}},
	{"prefixed elements", func(size int) string {
		return benchmarkWrap(size, func(budget int) string { return strings.Repeat("<a:a/>", budget/len("<a:a/>")) })
	}},
	{"nested elements", func(size int) string {
		nested := strings.Repeat("<a>", MaxDepth-1) + strings.Repeat("</a>", MaxDepth-1)

		return benchmarkWrap(size, func(budget int) string { return strings.Repeat(nested, budget/len(nested)) })
	}},
	{"elements with a prefixed attribute", func(size int) string {
		return benchmarkWrap(size, func(budget int) string {
			return strings.Repeat(`<a b:c=""/>`, budget/len(`<a b:c=""/>`))
		})
	}},
	{"attributes", func(size int) string {
		return benchmarkElement(size, func(i int) string { return " " + benchmarkName(i) + `=""` })
	}},
	{"namespace declarations", func(size int) string {
		var b strings.Builder

		b.WriteString("<a")

		for i := range MaxNamespacesInScope {
			b.WriteString(" xmlns:" + benchmarkName(i) + `=""`)
		}

		b.WriteString("/>")

		element := b.String()

		return benchmarkWrap(size, func(budget int) string { return strings.Repeat(element, budget/len(element)) })
	}},
	{"attributes with one prefix", func(size int) string {
		return benchmarkElement(size, func(i int) string { return " a:" + benchmarkName(i) + `=""` })
	}},
	{"attributes with a prefix each", func(size int) string {
		return benchmarkElement(size, func(i int) string { return " " + benchmarkName(i) + `:a=""` })
	}},

	{"attributes with a prefix each and no value", func(size int) string {
		return benchmarkElement(size, func(i int) string { return " " + benchmarkName(i) + ":a" })
	}},
}
