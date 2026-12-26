// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/samlsp"
)

func BenchmarkIdpAuthnRequestValidateUnauthenticated(b *testing.B) {
	idp, sp := benchmarkIDP(b)

	for _, shape := range benchmarkShapes {
		for _, size := range benchmarkRequestSizes {
			b.Run(fmt.Sprintf("%s/%dKiB", shape.name, size>>10), func(b *testing.B) {
				request := benchmarkRequest(b, benchmarkSignedRequest(b, sp), shape, size)

				benchmarkValidate(b, idp, benchmarkPost(request), len(request), shape.refusal)
			})
		}
	}

	b.Run(fmt.Sprintf("NamespacesAndElementsReplayedOverRedirect/%dKiB", samlcore.MaxAuthnRequestSize>>10), func(b *testing.B) {
		shape := benchmarkShapes[len(benchmarkShapes)-1]
		request := benchmarkRequest(b, benchmarkSignedRequest(b, sp), shape, samlcore.MaxAuthnRequestSize)

		benchmarkValidate(b, idp, benchmarkRedirect(b, request), len(request), shape.refusal)
	})

	for _, shape := range benchmarkOverLimitShapes {
		b.Run(fmt.Sprintf("%s/%dKiB", shape.name, samlcore.MaxAuthnRequestSize>>10), func(b *testing.B) {
			request := benchmarkRequest(b, benchmarkSignedRequest(b, sp), shape, samlcore.MaxAuthnRequestSize)

			benchmarkValidate(b, idp, benchmarkPost(request), len(request), shape.refusal)
		})
	}
}

func BenchmarkIdpAuthnRequestValidate(b *testing.B) {
	idp, sp := benchmarkIDP(b)

	request := []byte(benchmarkSignedRequest(b, sp))

	benchmarkValidate(b, idp, benchmarkPost(request), len(request), "")
}

type benchmarkSignature int

const (
	benchmarkSignatureNone benchmarkSignature = iota

	benchmarkSignatureForged

	benchmarkSignatureReplayed
)

type benchmarkShape struct {
	name      string
	signature benchmarkSignature

	fill func(budget int) (attrs, before, after string)

	refusal string
}

func benchmarkFillNamespacesAndElements(budget int) (attrs, before, after string) {
	return benchmarkFillNamespaces(budget, `<a xmlns:x="u"/>`)
}

func benchmarkFillNamespaces(budget int, element string) (attrs, before, after string) {
	var declarations strings.Builder

	for i := range benchmarkDeclarations {
		declaration := benchmarkDeclaration(i)
		if declarations.Len()+len(declaration) > budget/2 {
			break
		}

		declarations.WriteString(declaration)
	}

	attrs = declarations.String()
	before = strings.Repeat(element, min(benchmarkElements, (budget-len(attrs))/len(element)))

	return attrs, before, ""
}

func benchmarkDeclaration(i int) string {
	return " xmlns:" + benchmarkName(i) + `="u"`
}

func benchmarkName(i int) string {
	const letters = "abcdefghijklmnopqrstuvwyz"

	name := []byte{}

	for i++; i > 0; i = (i - 1) / len(letters) {
		name = append(name, letters[(i-1)%len(letters)])
	}

	return string(name)
}

func benchmarkRepeat(budget int, item func(i int) string) string {
	var b strings.Builder

	for i := 0; ; i++ {
		s := item(i)
		if b.Len()+len(s) > budget {
			return b.String()
		}

		b.WriteString(s)
	}
}

func benchmarkIDP(b *testing.B) (*Provider, *samlsp.Provider) {
	b.Helper()

	idpKey, idpCertificate := interopKey(b, "idp-signing-rsa")
	encryptionKey, encryptionCertificate := interopKey(b, "idp-rsa")
	spKey, spCertificate := interopKey(b, "sp-rsa")

	idp := &Provider{Store: &Store{}, Config: &Config{
		Clock:                 testClock{},
		SigningKeys:           []saml.SigningKey{{Signer: idpKey, Certificate: idpCertificate}},
		EncryptionKey:         encryptionKey,
		EncryptionCertificate: encryptionCertificate,
		MetadataURL:           mustParseURL("https://idp.example.com/saml/metadata"),
		SSOURL:                mustParseURL(signatureTestSSOURL),
	}}

	sp := &samlsp.Provider{Store: &samlsp.Store{
		IDPMetadata: idp.Metadata(context.Background()),
	}, Config: &samlsp.Config{
		Clock:           testClock{},
		Key:             spKey,
		Certificate:     spCertificate,
		MetadataURL:     mustParseURL("https://sp.example.com/saml2/metadata"),
		AcsURL:          mustParseURL("https://sp.example.com/saml2/acs"),
		SignatureMethod: dsig.RSASHA256SignatureMethod,
	}}

	metadata := sp.Metadata(context.Background())

	idpStore(idp).ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			if serviceProviderID == metadata.EntityID {
				return metadata, nil
			}

			return nil, os.ErrNotExist
		},
	}

	return idp, sp
}

func benchmarkSignedRequest(b *testing.B, sp *samlsp.Provider) string {
	b.Helper()

	unsigned := *cloneSP(sp)
	spConfig(&unsigned).SignatureMethod = ""
	spConfig(&unsigned).SendUnsignedAuthnRequests = true

	request, err := unsigned.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(b, err)
	require.NoError(b, sp.SignAuthnRequest(context.Background(), request))

	root := request.Element()

	signature := root.FindElement("./Signature")
	require.NotNil(b, signature)
	signature.RemoveChild(signature.FindElement("./KeyInfo"))

	doc := etree.NewDocument()
	doc.SetRoot(root)

	buf, err := doc.WriteToString()
	require.NoError(b, err)

	return buf
}

func benchmarkRequest(b *testing.B, signed string, shape benchmarkShape, size int) []byte {
	b.Helper()

	const (
		signatureStart = "<ds:Signature "
		signatureEnd   = "</ds:Signature>"
		valueStart     = "<ds:SignatureValue>"
	)

	rootEnd := strings.Index(signed, ">")
	start := strings.Index(signed, signatureStart)
	end := strings.Index(signed, signatureEnd) + len(signatureEnd)

	require.True(b, rootEnd > 0 && start > rootEnd && end > start, "the request is not as expected: %s", signed)

	signature := signed[start:end]

	switch shape.signature {
	case benchmarkSignatureNone:
		signature = ""
	case benchmarkSignatureForged:
		i := strings.Index(signature, valueStart) + len(valueStart)

		signature = signature[:i] + map[bool]string{true: "B", false: "A"}[signature[i] == 'A'] + signature[i+1:]
	case benchmarkSignatureReplayed:
	}

	budget := size - (len(signed) - (end - start) + len(signature))
	require.True(b, budget >= 0, "a request of %d bytes has no room for the signed request", size)

	attrs, before, after := shape.fill(budget)

	request := signed[:rootEnd] + attrs + signed[rootEnd:start] + before + signature + after + signed[end:]
	require.LessOrEqual(b, len(request), size)

	return []byte(request)
}

func benchmarkPost(request []byte) func() *http.Request {
	body := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(request)}}.Encode()

	return func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, signatureTestSSOURL, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		return r
	}
}

func benchmarkRedirect(b *testing.B, request []byte) func() *http.Request {
	b.Helper()

	var deflated bytes.Buffer

	w, err := flate.NewWriter(&deflated, flate.BestCompression)
	require.NoError(b, err)

	_, err = w.Write(request)
	require.NoError(b, err)
	require.NoError(b, w.Close())

	target := signatureTestSSOURL + "?" + url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(deflated.Bytes())}}.Encode()

	return func() *http.Request {
		return httptest.NewRequest(http.MethodGet, target, nil)
	}
}

func benchmarkValidate(b *testing.B, idp *Provider, newRequest func() *http.Request, size int, refusal string) {
	b.Helper()

	now := testNow()

	validate := func() error {
		req, err := NewAuthnRequest(idp, newRequest())
		if err != nil {
			return err
		}

		req.Now = now

		return req.Validate()
	}

	if err := validate(); refusal == "" {
		require.NoError(b, err)
	} else {
		require.Error(b, err)
		require.Contains(b, errorDebug(err), refusal)
	}

	b.ReportAllocs()
	b.SetBytes(int64(size))

	for b.Loop() {
		if err := validate(); (err == nil) != (refusal == "") {
			b.Fatal(err)
		}
	}
}
