package saml

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/xmlenc"
)

// xmlLimitMutation changes a message so that one of the limits of internal/xmlrv refuses it, or, for the control,
// so that it is still within them but no longer what was signed.
type xmlLimitMutation struct {
	name string

	// attrs are added to the start tag of the element, and content just after it.
	attrs, content string

	// err is what the message is refused for, or nil for the control, which is refused for its signature.
	err error
}

var xmlLimitMutations = []xmlLimitMutation{
	{name: "control", content: "<a><a/></a>"},
	{name: "too deep", content: strings.Repeat("<a>", xmlrv.MaxDepth) + strings.Repeat("</a>", xmlrv.MaxDepth), err: xmlrv.ErrTooDeep},
	{name: "too many namespaces", attrs: xmlLimitDeclarations(xmlrv.MaxNamespacesInScope), err: xmlrv.ErrTooManyNamespaces},
}

// xmlLimitDeclarations returns n namespace declarations, none of which a SAML message makes.
func xmlLimitDeclarations(n int) string {
	var b strings.Builder

	for i := range n {
		fmt.Fprintf(&b, ` xmlns:limit%d="urn:limit:%d"`, i, i)
	}

	return b.String()
}

// mutate applies m to the first element of data whose local name is local.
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
		// An empty element is opened so that it can be given content.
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

// check checks that a message that m was applied to was refused as m is meant to be, given the error or the text
// that it was refused with.
func (m xmlLimitMutation) check(t *testing.T, err error, refusal string) {
	t.Helper()

	if m.err == nil {
		// The control is within the limits, so it is refused only once its signature is verified.
		assert.Contains(t, strings.ToLower(refusal), "signature")
		assert.NotContains(t, refusal, xmlrv.ErrTooDeep.Error())
		assert.NotContains(t, refusal, xmlrv.ErrTooManyNamespaces.Error())

		return
	}

	// Refused by internal/xmlrv, which runs before the message is parsed, and so before any signature is.
	if err != nil {
		assert.ErrorIs(t, err, m.err)
	}

	assert.Contains(t, refusal, m.err.Error())
	assert.NotContains(t, strings.ToLower(refusal), "signature")
}

func TestIDPAuthnRequestRefusedOverXMLLimits(t *testing.T) {
	for _, m := range xmlLimitMutations {
		t.Run(m.name, func(t *testing.T) {
			test := signatureTestIDP(t)
			body := m.mutate(t, signedPostBody(t, &test.SP, nil), "AuthnRequest")

			err := validatePost(t, test, body)
			require.Error(t, err)

			if m.err != nil {
				assert.ErrorIs(t, err, ErrMalformedRequest)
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
			test.IDP.Observer = logObserver(logs)

			request, err := test.SP.MakeLogoutRequest(logoutTestSLOURL, "alice")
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

			// The envelope is refused as a whole, with a fault that says nothing of why, before its message is
			// parsed.
			_, _, _, err = parseSOAPEnvelope(mutated)
			m.check(t, err, err.Error())
			assert.ErrorIs(t, err, errSOAPNotXML)
			assert.Contains(t, logs.String(), "failed to read SOAP request: "+soapFaultStringEnvelope)

			// The artifact is still there to be resolved, as the request was refused before it was looked for.
			assert.Equal(t, 1, test.IDP.artifactStore().(*MemoryArtifactStore).Len())
		})
	}
}

func TestSPResponseRefusedOverXMLLimits(t *testing.T) {
	for _, m := range xmlLimitMutations {
		t.Run(m.name, func(t *testing.T) {
			test, body := signedResponseForSP(t)

			_, err := test.SP.ParseXMLResponse(m.mutate(t, []byte(body), "Response"), []string{"id-request"}, test.SP.AcsURL)
			require.Error(t, err)

			private := privateError(err)
			m.check(t, private, private.Error())
		})
	}
}

func TestSPArtifactResponseRefusedOverXMLLimits(t *testing.T) {
	for _, m := range xmlLimitMutations {
		t.Run(m.name, func(t *testing.T) {
			test := NewServiceProviderTest(t)
			TimeNow = func() time.Time {
				rv, _ := time.Parse(timeFormat, "2021-08-17T10:26:57Z")
				return rv
			}
			Clock = dsig.NewFakeClockAt(TimeNow())

			sp := ServiceProvider{
				Key:         test.Key,
				Certificate: test.Certificate,
				MetadataURL: mustParseURL("http://localhost:8000/saml/metadata"),
				AcsURL:      mustParseURL("http://localhost:8000/saml/acs"),
				IDPMetadata: &EntityDescriptor{},
			}
			require.NoError(t, xml.Unmarshal(golden.Get(t, "TestGetArtifactBindingLocation_IDPMetadata"), &sp.IDPMetadata))

			body := m.mutate(t, golden.Get(t, "TestParseXMLArtifactResponse_response"), "ArtifactResponse")

			_, err := sp.ParseXMLArtifactResponse(body, []string{"id-f3c7bc7d626a4ededa6028b718e5252c6e770b94"},
				"id-218eb155248f7db7c85fe4e2709a3f17a70d09c7", sp.AcsURL)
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

			err = f.sp.ValidateLogoutResponseForm(form, []string{"id-request"})
			require.Error(t, err)

			private := privateError(err)
			m.check(t, private, private.Error())
		})
	}
}

// The plaintext of an EncryptedAssertion is checked as a message is, before the signature of the assertion is.
func TestSPDecryptedAssertionRefusedOverXMLLimits(t *testing.T) {
	for _, m := range xmlLimitMutations[1:] {
		t.Run(m.name, func(t *testing.T) {
			test := NewServiceProviderTest(t)
			sp := ServiceProvider{
				Key:         test.Key,
				Certificate: test.Certificate,
				MetadataURL: mustParseURL("https://sp.example.com/saml2/metadata"),
				AcsURL:      mustParseURL("https://sp.example.com/saml2/acs"),
				IDPMetadata: &EntityDescriptor{},
			}
			require.NoError(t, xml.Unmarshal(test.IDPMetadata, sp.IDPMetadata))

			plaintext := m.mutate(t, []byte(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="id-a" Version="2.0"/>`), "Assertion")

			_, err := sp.ParseXMLResponse(unsignedResponseWith(t, &sp, encryptedAssertionTo(t, sp.Certificate, plaintext)),
				[]string{"id-1"}, sp.AcsURL)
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
				metadata, err := xml.Marshal(test.SP.Metadata())
				require.NoError(t, err)

				_, err = ParseServiceProvidersMetadata(m.mutate(t, metadata, "EntityDescriptor"))
				assert.ErrorIs(t, err, m.err)
			})

			t.Run("verifier", func(t *testing.T) {
				signed, err := test.IDP.SignedMetadata()
				require.NoError(t, err)

				verifier := &MetadataVerifier{Certificates: []*x509.Certificate{test.IDP.Certificate}}

				_, err = verifier.Verify(m.mutate(t, signed, "EntityDescriptor"))
				assert.ErrorIs(t, err, m.err)
			})
		})
	}
}

// The fixtures of the tests, as the identity providers and service providers that they come from wrote them, are
// within the limits.
func TestTestdataWithinXMLLimits(t *testing.T) {
	for _, name := range []string{
		"TestParseXMLArtifactResponse_response",
		"TestXswPermutationOneIsRejected_response",
		"TestMetadataExtensions_sp.xml",
		"TestCanParseMetadata_metadata.xml",
		"TestSPMultipleAssertions",
	} {
		data := golden.Get(t, name)
		if decoded, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(data))); err == nil {
			data = decoded
		}

		assert.NoError(t, xmlrv.Validate(data), name)
	}
}

// xmlLimitBytes returns el as a document.
func xmlLimitBytes(t *testing.T, el *etree.Element) []byte {
	t.Helper()

	doc := etree.NewDocument()
	doc.SetRoot(el)

	b, err := doc.WriteToBytes()
	require.NoError(t, err)

	return b
}

// encryptedAssertionTo returns an EncryptedAssertion of plaintext, which anyone can make with the certificate of
// the service provider.
func encryptedAssertionTo(t *testing.T, certificate *x509.Certificate, plaintext []byte) string {
	t.Helper()

	// GCM, as the plaintext of CBC is refused with xmlenc.ErrDecryptionFailed whatever the reason, and the tests
	// look for the limit that refused it.
	encrypter := xmlenc.OAEP()
	encrypter.BlockCipher = xmlenc.AES128GCM

	encryptedData, err := encrypter.Encrypt(certificate, plaintext, nil)
	require.NoError(t, err)

	return `<saml:EncryptedAssertion>` + string(xmlLimitBytes(t, encryptedData)) + `</saml:EncryptedAssertion>`
}

// unsignedResponseWith returns an unsigned, otherwise valid, Response to the request id-1 with the content.
func unsignedResponseWith(t *testing.T, sp *ServiceProvider, content ...string) []byte {
	t.Helper()

	return []byte(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"` +
		` ID="id-unsigned" InResponseTo="id-1" Version="2.0" IssueInstant="` + TimeNow().UTC().Format(time.RFC3339) + `"` +
		` Destination="` + sp.AcsURL.String() + `">` +
		`<saml:Issuer>` + sp.IDPMetadata.EntityID + `</saml:Issuer>` +
		`<samlp:Status><samlp:StatusCode Value="` + StatusSuccess + `"/></samlp:Status>` +
		strings.Join(content, "") + `</samlp:Response>`)
}
