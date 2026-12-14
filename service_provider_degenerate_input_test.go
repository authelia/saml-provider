package saml

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
)

// A document with no element is not well-formed XML (XML 1.0 §2.1), so it is no LogoutResponse, which has to have an
// Issuer and be authenticated (SAMLProf §4.4.4.2).
func TestSPRefusesLogoutResponseWithoutAnElement(t *testing.T) {
	for name, document := range map[string]string{
		"empty":                  "",
		"white space":            " \n",
		"text":                   "LogoutResponse",
		"comment":                "<!-- nothing -->",
		"XML declaration":        `<?xml version="1.0"?>`,
		"processing instruction": "<?nothing?>",
		"document type":          "<!DOCTYPE LogoutResponse>",
	} {
		t.Run(name, func(t *testing.T) {
			f := newLogoutResponseFixture(t)

			var compressed bytes.Buffer

			w, err := flate.NewWriter(&compressed, flate.BestCompression)
			require.NoError(t, err)
			_, err = w.Write([]byte(document))
			require.NoError(t, err)
			require.NoError(t, w.Close())

			message := base64.StdEncoding.EncodeToString(compressed.Bytes())

			for binding, validate := range map[string]func() error{
				"post": func() error {
					return f.sp.ValidateLogoutResponseForm(base64.StdEncoding.EncodeToString([]byte(document)), []string{"id-request"})
				},
				"redirect": func() error {
					return f.validate("SAMLResponse=" + url.QueryEscape(message))
				},
				"redirect signed in the query": func() error {
					return f.validate(signQuery(t, f.key, dsig.RSASHA256SignatureMethod, message, ""))
				},
			} {
				t.Run(binding, func(t *testing.T) {
					require.NotPanics(t, func() {
						var invalid *InvalidResponseError

						require.ErrorAs(t, validate(), &invalid)
						assert.ErrorContains(t, invalid.PrivateErr, "no root")
					})
				})
			}
		})
	}
}

// The Issuer of a message is compared with the entity ID in the metadata before its signature is acted on, so anyone
// can send a message that gets there.
func TestSPWithoutIDPMetadataReturnsErrors(t *testing.T) {
	f := newLogoutResponseFixture(t)
	sp := f.sp
	sp.IDPMetadata = nil
	sp.AllowIDPInitiated = true

	content := `<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://idp.example.com/saml/metadata</saml:Issuer>` +
		`<samlp:Status><samlp:StatusCode Value="` + StatusSuccess + `"/></samlp:Status>`
	attributes := ` xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="id-response" Version="2.0" IssueInstant="` + TimeNow().UTC().Format(time.RFC3339) + `"`
	response := `<samlp:Response` + attributes + `>` + content + `</samlp:Response>`
	artifactResponse := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><samlp:ArtifactResponse` +
		attributes + ` InResponseTo="id-resolve">` + content + response + `</samlp:ArtifactResponse></soap:Body></soap:Envelope>`

	for name, call := range map[string]func() error{
		"ParseXMLResponse": func() error {
			_, err := sp.ParseXMLResponse([]byte(response), nil, sp.AcsURL)
			return err
		},
		"ParseXMLArtifactResponse": func() error {
			_, err := sp.ParseXMLArtifactResponse([]byte(artifactResponse), nil, "id-resolve", sp.AcsURL)
			return err
		},
		"ParseResponse with an artifact": func() error {
			_, err := sp.ParseResponse(&http.Request{Form: url.Values{"SAMLart": {"artifact"}}}, nil)
			return err
		},
		"MakeRedirectAuthenticationRequest": func() error {
			_, err := sp.MakeRedirectAuthenticationRequest("")
			return err
		},
		"MakePostAuthenticationRequest": func() error {
			_, err := sp.MakePostAuthenticationRequest("")
			return err
		},
		"MakeLogoutRequest": func() error {
			_, err := sp.MakeLogoutRequest("https://idp.example.com/saml/slo", "alice")
			return err
		},
		"MakeRedirectLogoutRequest": func() error {
			_, err := sp.MakeRedirectLogoutRequest("alice", "")
			return err
		},
		"MakePostLogoutRequest": func() error {
			_, err := sp.MakePostLogoutRequest("alice", "")
			return err
		},
		"MakeRedirectLogoutResponse": func() error {
			_, err := sp.MakeRedirectLogoutResponse("id-request", "")
			return err
		},
		"MakePostLogoutResponse": func() error {
			_, err := sp.MakePostLogoutResponse("id-request", "")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			require.NotPanics(t, func() {
				assert.ErrorContains(t, privateError(call()), "ServiceProvider.IDPMetadata is not set")
			})
		})
	}

	for name, location := range map[string]func(string) string{
		"GetSSOBindingLocation":      sp.GetSSOBindingLocation,
		"GetSLOBindingLocation":      sp.GetSLOBindingLocation,
		"GetArtifactBindingLocation": sp.GetArtifactBindingLocation,
	} {
		t.Run(name, func(t *testing.T) {
			require.NotPanics(t, func() { assert.Empty(t, location(HTTPPostBinding)) })
		})
	}
}
