// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/xml"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/xmlenc"
)

func TestSPArtifactResponseRefusedOverXMLLimits(t *testing.T) {
	for _, m := range xmlLimitMutations {
		t.Run(m.name, func(t *testing.T) {
			test := NewServiceProviderTest(t)
			setTestNow(t, time.Date(2021, time.August, 17, 10, 26, 57, 0, time.UTC))

			sp := Provider{Store: &Store{
				IDPMetadata: &saml.EntityDescriptor{},
			}, Config: &Config{
				Clock:       testClock{},
				Key:         test.Key,
				Certificate: test.Certificate,
				MetadataURL: mustParseURL("http://localhost:8000/saml/metadata"),
				AcsURL:      mustParseURL("http://localhost:8000/saml/acs"),
			}}
			require.NoError(t, xml.Unmarshal(golden.Get(t, "TestGetArtifactBindingLocation_IDPMetadata"), &spStore(&sp).IDPMetadata))

			body := m.mutate(t, golden.Get(t, "TestParseXMLArtifactResponse_response"), "ArtifactResponse")

			_, err := sp.ParseXMLArtifactResponse(context.Background(), body, []string{"id-f3c7bc7d626a4ededa6028b718e5252c6e770b94"},
				"id-218eb155248f7db7c85fe4e2709a3f17a70d09c7", spConfig(&sp).AcsURL)
			require.Error(t, err)

			private := privateError(err)
			m.check(t, private, private.Error())
		})
	}
}

func TestSPDecryptedAssertionRefusedOverXMLLimits(t *testing.T) {
	for _, m := range xmlLimitMutations[1:] {
		t.Run(m.name, func(t *testing.T) {
			test := NewServiceProviderTest(t)
			sp := Provider{Store: &Store{
				IDPMetadata: &saml.EntityDescriptor{},
			}, Config: &Config{
				Clock:       testClock{},
				Key:         test.Key,
				Certificate: test.Certificate,
				MetadataURL: mustParseURL("https://sp.example.com/saml2/metadata"),
				AcsURL:      mustParseURL("https://sp.example.com/saml2/acs"),
			}}
			require.NoError(t, xml.Unmarshal(test.IDPMetadata, spStore(&sp).IDPMetadata))

			plaintext := m.mutate(t, []byte(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="id-a" Version="2.0"/>`), "Assertion")

			_, err := sp.ParseXMLResponse(context.Background(), unsignedResponseWith(t, &sp, encryptedAssertionTo(t, spConfig(&sp).Certificate, plaintext)),
				[]string{"id-1"}, spConfig(&sp).AcsURL)
			require.Error(t, err)

			private := privateError(err)
			m.check(t, private, private.Error())
		})
	}
}

type xmlLimitMutation struct {
	name string

	attrs, content string

	err error
}

func xmlLimitDeclarations(n int) string {
	var b strings.Builder

	for i := range n {
		fmt.Fprintf(&b, ` xmlns:limit%d="urn:limit:%d"`, i, i)
	}

	return b.String()
}

func (m xmlLimitMutation) mutate(t *testing.T, data []byte, local string) []byte {
	t.Helper()

	loc := regexp.MustCompile(`<(?:[A-Za-z0-9_]+:)?` + local + `[\s/>]`).FindIndex(data)
	require.NotNil(t, loc, "no %s in %s", local, data)

	end := loc[0] + bytes.IndexByte(data[loc[0]:], '>')
	tagEnd := end

	if data[end-1] == '/' {
		tagEnd--
	}

	var out bytes.Buffer

	out.Write(data[:tagEnd])
	out.WriteString(m.attrs)

	if data[end-1] == '/' {
		out.WriteString(">")
		out.WriteString(m.content)
		fmt.Fprintf(&out, "</%s>", strings.TrimPrefix(string(data[loc[0]:loc[1]-1]), "<"))
	} else {
		out.Write(data[tagEnd : end+1])
		out.WriteString(m.content)
	}

	out.Write(data[end+1:])

	return out.Bytes()
}

func (m xmlLimitMutation) check(t *testing.T, err error, refusal string) {
	t.Helper()

	if m.err == nil {
		assert.Contains(t, strings.ToLower(refusal), "signature")
		assert.NotContains(t, refusal, xmlrv.ErrTooDeep.Error())
		assert.NotContains(t, refusal, xmlrv.ErrTooManyNamespaces.Error())

		return
	}

	if err != nil {
		assert.ErrorIs(t, err, m.err)
	}

	assert.Contains(t, refusal, m.err.Error())
	assert.NotContains(t, strings.ToLower(refusal), "signature")
}

func xmlLimitBytes(t *testing.T, el *etree.Element) []byte {
	t.Helper()

	doc := etree.NewDocument()
	doc.SetRoot(el)

	b, err := doc.WriteToBytes()
	require.NoError(t, err)

	return b
}

func encryptedAssertionTo(t *testing.T, certificate *x509.Certificate, plaintext []byte) string {
	t.Helper()

	encrypter := xmlenc.OAEP()
	encrypter.BlockCipher = xmlenc.AES128GCM

	encryptedData, err := encrypter.Encrypt(certificate, plaintext, nil)
	require.NoError(t, err)

	return `<saml:EncryptedAssertion>` + string(xmlLimitBytes(t, encryptedData)) + `</saml:EncryptedAssertion>`
}

func unsignedResponseWith(t *testing.T, sp *Provider, content ...string) []byte {
	t.Helper()

	return []byte(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"` +
		` ID="id-unsigned" InResponseTo="id-1" Version="2.0" IssueInstant="` + testNow().UTC().Format(time.RFC3339) + `"` +
		` Destination="` + spConfig(sp).AcsURL.String() + `">` +
		`<saml:Issuer>` + spStore(sp).IDPMetadata.EntityID + `</saml:Issuer>` +
		`<samlp:Status><samlp:StatusCode Value="` + saml.StatusSuccess + `"/></samlp:Status>` +
		strings.Join(content, "") + `</samlp:Response>`)
}
