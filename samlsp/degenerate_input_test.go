// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/xmlrv"
)

func TestSPRefusesLogoutResponseWithoutAnElement(t *testing.T) {
	testCases := []struct {
		name           string
		have, expected string
	}{
		{"Empty", "", "no root"},
		{"WhiteSpace", " \n", "no root"},
		{"Text", "LogoutResponse", "no root"},
		{"Comment", "<!-- nothing -->", "no root"},
		{"XMLDeclaration", `<?xml version="1.0"?>`, "no root"},
		{"ProcessingInstruction", "<?nothing?>", "no root"},
		{"DocumentType", "<!DOCTYPE LogoutResponse>", xmlrv.ErrDirective.Error()},
	}

	for _, group := range testCases {
		t.Run(group.name, func(t *testing.T) {
			f := newLogoutResponseFixture(t)

			var compressed bytes.Buffer

			w, err := flate.NewWriter(&compressed, flate.BestCompression)
			require.NoError(t, err)
			_, err = w.Write([]byte(group.have))
			require.NoError(t, err)
			require.NoError(t, w.Close())

			message := base64.StdEncoding.EncodeToString(compressed.Bytes())

			testCases := []struct {
				name string
				have func() error
			}{
				{name: "Post", have: func() error {
					return f.sp.ValidateLogoutResponseForm(context.Background(), base64.StdEncoding.EncodeToString([]byte(group.have)), []string{"id-request"})
				}},
				{name: "Redirect", have: func() error {
					return f.validate("SAMLResponse=" + url.QueryEscape(message))
				}},
				{name: "RedirectSignedInTheQuery", have: func() error {
					return f.validate(signQuery(t, f.key, dsig.RSASHA256SignatureMethod, message, ""))
				}},
			}

			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					require.NotPanics(t, func() {
						var invalid *InvalidResponseError

						require.ErrorAs(t, tc.have(), &invalid)
						assert.ErrorContains(t, invalid.PrivateErr, group.expected)
					})
				})
			}
		})
	}
}

func TestSPWithoutIDPMetadataReturnsErrors(t *testing.T) {
	f := newLogoutResponseFixture(t)
	sp := f.sp
	spStore(&sp).IDPMetadata = nil
	spConfig(&sp).AllowIDPInitiated = true

	content := `<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://idp.example.com/saml/metadata</saml:Issuer>` +
		`<samlp:Status><samlp:StatusCode Value="` + saml.StatusSuccess + `"/></samlp:Status>`
	attributes := ` xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="id-response" Version="2.0" IssueInstant="` + testNow().UTC().Format(time.RFC3339) + `"`
	response := `<samlp:Response` + attributes + `>` + content + `</samlp:Response>`
	artifactResponse := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><samlp:ArtifactResponse` +
		attributes + ` InResponseTo="id-resolve">` + content + response + `</samlp:ArtifactResponse></soap:Body></soap:Envelope>`

	testCases := []struct {
		name string
		have func() error
	}{
		{name: "ParseXMLResponse", have: func() error {
			_, err := sp.ParseXMLResponse(context.Background(), []byte(response), nil, spConfig(&sp).AcsURL)
			return err
		}},
		{name: "ParseXMLArtifactResponse", have: func() error {
			_, err := sp.ParseXMLArtifactResponse(context.Background(), []byte(artifactResponse), nil, "id-resolve", spConfig(&sp).AcsURL)
			return err
		}},
		{name: "ParseResponseWithAnArtifact", have: func() error {
			_, err := sp.ParseResponse(&http.Request{Form: url.Values{"SAMLart": {"artifact"}}}, nil)
			return err
		}},
		{name: "MakeRedirectAuthenticationRequest", have: func() error {
			_, err := spRedirectAuthenticationRequest(context.Background(), &sp, "")
			return err
		}},
		{name: "MakePostAuthenticationRequest", have: func() error {
			_, err := spPostAuthenticationRequest(context.Background(), &sp, "")
			return err
		}},
		{name: "MakeLogoutRequest", have: func() error {
			_, err := sp.MakeLogoutRequest(context.Background(), "https://idp.example.com/saml/slo", "alice")
			return err
		}},
		{name: "MakeRedirectLogoutRequest", have: func() error {
			_, err := spRedirectLogoutRequest(context.Background(), &sp, "alice", "")
			return err
		}},
		{name: "MakePostLogoutRequest", have: func() error {
			_, err := spPostLogoutRequest(context.Background(), &sp, "alice", "")
			return err
		}},
		{name: "MakeRedirectLogoutResponse", have: func() error {
			_, err := spRedirectLogoutResponse(context.Background(), &sp, "id-request", "")
			return err
		}},
		{name: "MakePostLogoutResponse", have: func() error {
			_, err := spPostLogoutResponse(context.Background(), &sp, "id-request", "")
			return err
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				assert.ErrorContains(t, privateError(tc.have()), "samlsp.Store.IDPMetadata is not set")
			})
		})
	}

	locationTestCases := []struct {
		name string
		have func(context.Context, string) string
	}{
		{name: "GetSSOBindingLocation", have: sp.GetSSOBindingLocation},
		{name: "GetSLOBindingLocation", have: sp.GetSLOBindingLocation},
		{name: "GetArtifactBindingLocation", have: sp.GetArtifactBindingLocation},
	}

	for _, tc := range locationTestCases {
		t.Run(tc.name, func(t *testing.T) {
			require.NotPanics(t, func() { assert.Empty(t, tc.have(t.Context(), saml.HTTPPostBinding)) })
		})
	}
}
