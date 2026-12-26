// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/xmlenc"
)

func TestIDPAuthnRequestRefusedOverXMLLimits(t *testing.T) {
	for _, m := range xmlLimitMutations {
		t.Run(m.name, func(t *testing.T) {
			test := signatureTestIDP(t)
			body := m.mutate(t, signedPostBody(t, &test.SP, nil), "AuthnRequest")

			err := validatePost(t, test, body)
			require.Error(t, err)

			if m.err != nil {
				assert.ErrorIs(t, err, saml.ErrMalformedRequest)
			}

			m.check(t, nil, errorDebug(err))
		})
	}
}

func TestIDPLogoutRequestRefusedOverXMLLimits(t *testing.T) {
	for _, m := range xmlLimitMutations {
		t.Run(m.name, func(t *testing.T) {
			test, _ := logoutTestIDP(t)

			logs := &bytes.Buffer{}
			test.Config().Observer = logObserver(logs)

			request, err := test.SP.MakeLogoutRequest(context.Background(), logoutTestSLOURL, "alice")
			require.NoError(t, err)

			body := m.mutate(t, xmlLimitBytes(t, request.Element()), "LogoutRequest")
			w := serveSLO(test, postLogoutBody(body))

			assert.NotEqual(t, 200, w.Code)
			m.check(t, nil, logs.String())
		})
	}
}

func TestIDPArtifactResolveRefusedOverXMLLimits(t *testing.T) {
	for _, m := range xmlLimitMutations {
		t.Run(m.name, func(t *testing.T) {
			test, logs := artifactTestIDP(t)
			artifact, _ := issueTestArtifact(t, test, &test.SP)

			logs.Reset()

			r, _ := artifactResolvePost(t, &test.SP, artifact, nil)
			envelope, err := io.ReadAll(r.Body)
			require.NoError(t, err)

			mutated := m.mutate(t, envelope, "ArtifactResolve")
			serveArtifactResolution(test, artifactSOAPPost(mutated))

			if m.err == nil {
				m.check(t, nil, logs.String())

				return
			}

			_, _, _, err = samlcore.ParseSOAPEnvelope(mutated)
			m.check(t, err, err.Error())
			assert.ErrorIs(t, err, samlcore.ErrSOAPNotXML)
			assert.Contains(t, logs.String(), "failed to read SOAP request: "+samlcore.SoapFaultStringEnvelope)

			assert.Equal(t, 1, test.Store().loadDefaultArtifactStore().Len())
		})
	}
}

func TestSPResponseRefusedOverXMLLimits(t *testing.T) {
	for _, m := range xmlLimitMutations {
		t.Run(m.name, func(t *testing.T) {
			test, body := signedResponseForSP(t)

			_, err := test.SP.ParseXMLResponse(context.Background(), m.mutate(t, []byte(body), "Response"), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			require.Error(t, err)

			private := privateError(err)
			m.check(t, private, private.Error())
		})
	}
}

func TestSPLogoutResponseRefusedOverXMLLimits(t *testing.T) {
	for _, m := range xmlLimitMutations {
		t.Run(m.name, func(t *testing.T) {
			f := newLogoutResponseFixture(t)

			body, err := base64.StdEncoding.DecodeString(signedLogoutResponseForm(t, f, "id-request"))
			require.NoError(t, err)

			form := base64.StdEncoding.EncodeToString(m.mutate(t, body, "LogoutResponse"))

			err = f.sp.ValidateLogoutResponseForm(context.Background(), form, []string{"id-request"})
			require.Error(t, err)

			private := privateError(err)
			m.check(t, private, private.Error())
		})
	}
}

func TestMetadataRefusedOverXMLLimits(t *testing.T) {
	for _, m := range xmlLimitMutations[1:] {
		t.Run(m.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)

			t.Run("service providers", func(t *testing.T) {
				metadata, err := xml.Marshal(test.SP.Metadata(context.Background()))
				require.NoError(t, err)

				_, err = saml.ParseServiceProvidersMetadata(m.mutate(t, metadata, "EntityDescriptor"))
				assert.ErrorIs(t, err, m.err)
			})

			t.Run("verifier", func(t *testing.T) {
				signed, err := test.IDP.SignedMetadata(context.Background())
				require.NoError(t, err)

				verifier := &saml.MetadataVerifier{Clock: testClock{}, Certificates: []*x509.Certificate{test.Config().SigningKeys[0].Certificate}}

				_, err = verifier.Verify(m.mutate(t, signed, "EntityDescriptor"))
				assert.ErrorIs(t, err, m.err)
			})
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
