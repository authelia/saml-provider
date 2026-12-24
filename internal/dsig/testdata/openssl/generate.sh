#!/usr/bin/env bash
# Makes the ML-DSA vectors, which are signed by OpenSSL 3.5 or later over what xmllint canonicalizes, so that neither Go
# nor this module has a part in them. The private keys are not kept.
set -euo pipefail

cd "$(dirname "$0")"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

ds='xmlns:ds="http://www.w3.org/2000/09/xmldsig#"'
exc='http://www.w3.org/2001/10/xml-exc-c14n#'
more='http://www.w3.org/2026/08/xmldsig-more#'

# vector writes the file name.xml, signed with a new key of the parameter set, and name.cert.pem.
vector() {
	local name="$1" set="$2" hash="$3" uri="$4" context="$5" method options=()

	openssl req -x509 -newkey "ML-DSA-$set" -nodes -keyout "$work/key.pem" -out "$name.cert.pem" -days 36500 -subj "/CN=$name" 2>/dev/null

	local open='<a:Assertion xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" ID="_1" IssueInstant="2026-01-01T00:00:00Z" Version="2.0">'
	local issuer='<a:Issuer>https://sp.example.com/metadata</a:Issuer>'
	local close='</a:Assertion>'

	method="<ds:SignatureMethod Algorithm=\"${more}ml-dsa-$set\"/>"
	if [ -n "$context" ]; then
		method="<ds:SignatureMethod Algorithm=\"${more}ml-dsa-$set\"><m:SignatureContext xmlns:m=\"$more\">$(printf %s "$context" | base64 -w0)</m:SignatureContext></ds:SignatureMethod>"
		options=(-pkeyopt "context-string:$context")
	fi

	printf %s "$open$issuer$close" >"$work/content.xml"
	xmllint --exc-c14n "$work/content.xml" >"$work/content.c14n"
	local digest
	digest="$(openssl dgst "-$hash" -binary "$work/content.c14n" | base64 -w0)"

	local info="<ds:CanonicalizationMethod Algorithm=\"$exc\"/>$method<ds:Reference URI=\"#_1\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/><ds:Transform Algorithm=\"$exc\"/></ds:Transforms><ds:DigestMethod Algorithm=\"$uri\"/><ds:DigestValue>$digest</ds:DigestValue></ds:Reference></ds:SignedInfo>"

	printf %s "<ds:SignedInfo $ds>$info" >"$work/info.xml"
	xmllint --exc-c14n "$work/info.xml" >"$work/info.c14n"
	openssl pkeyutl -sign -rawin -inkey "$work/key.pem" -in "$work/info.c14n" -out "$work/signature" "${options[@]}"

	printf %s "$open$issuer<ds:Signature $ds><ds:SignedInfo>$info<ds:SignatureValue>$(base64 -w0 "$work/signature")</ds:SignatureValue></ds:Signature>$close" >"$name.xml"
}

vector ml-dsa-44 44 sha256 'http://www.w3.org/2001/04/xmlenc#sha256' ''
vector ml-dsa-65 65 sha384 'http://www.w3.org/2001/04/xmldsig-more#sha384' ''
vector ml-dsa-87 87 sha512 'http://www.w3.org/2001/04/xmlenc#sha512' ''
vector ml-dsa-65-context 65 sha384 'http://www.w3.org/2001/04/xmldsig-more#sha384' 'email-signature'
