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
	for name, tc := range map[string]struct{ document, refusal string }{
		"empty":                  {"", "no root"},
		"white space":            {" \n", "no root"},
		"text":                   {"LogoutResponse", "no root"},
		"comment":                {"<!-- nothing -->", "no root"},
		"XML declaration":        {`<?xml version="1.0"?>`, "no root"},
		"processing instruction": {"<?nothing?>", "no root"},
		"document type":          {"<!DOCTYPE LogoutResponse>", xmlrv.ErrDirective.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			f := newLogoutResponseFixture(t)

			var compressed bytes.Buffer

			w, err := flate.NewWriter(&compressed, flate.BestCompression)
			require.NoError(t, err)
			_, err = w.Write([]byte(tc.document))
			require.NoError(t, err)
			require.NoError(t, w.Close())

			message := base64.StdEncoding.EncodeToString(compressed.Bytes())

			for binding, validate := range map[string]func() error{
				"post": func() error {
					return f.sp.ValidateLogoutResponseForm(context.Background(), base64.StdEncoding.EncodeToString([]byte(tc.document)), []string{"id-request"})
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
						assert.ErrorContains(t, invalid.PrivateErr, tc.refusal)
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

	for name, call := range map[string]func() error{
		"ParseXMLResponse": func() error {
			_, err := sp.ParseXMLResponse(context.Background(), []byte(response), nil, spConfig(&sp).AcsURL)
			return err
		},
		"ParseXMLArtifactResponse": func() error {
			_, err := sp.ParseXMLArtifactResponse(context.Background(), []byte(artifactResponse), nil, "id-resolve", spConfig(&sp).AcsURL)
			return err
		},
		"ParseResponse with an artifact": func() error {
			_, err := sp.ParseResponse(&http.Request{Form: url.Values{"SAMLart": {"artifact"}}}, nil)
			return err
		},
		"MakeRedirectAuthenticationRequest": func() error {
			_, err := spRedirectAuthenticationRequest(context.Background(), &sp, "")
			return err
		},
		"MakePostAuthenticationRequest": func() error {
			_, err := spPostAuthenticationRequest(context.Background(), &sp, "")
			return err
		},
		"MakeLogoutRequest": func() error {
			_, err := sp.MakeLogoutRequest(context.Background(), "https://idp.example.com/saml/slo", "alice")
			return err
		},
		"MakeRedirectLogoutRequest": func() error {
			_, err := spRedirectLogoutRequest(context.Background(), &sp, "alice", "")
			return err
		},
		"MakePostLogoutRequest": func() error {
			_, err := spPostLogoutRequest(context.Background(), &sp, "alice", "")
			return err
		},
		"MakeRedirectLogoutResponse": func() error {
			_, err := spRedirectLogoutResponse(context.Background(), &sp, "id-request", "")
			return err
		},
		"MakePostLogoutResponse": func() error {
			_, err := spPostLogoutResponse(context.Background(), &sp, "id-request", "")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			require.NotPanics(t, func() {
				assert.ErrorContains(t, privateError(call()), "samlsp.Store.IDPMetadata is not set")
			})
		})
	}

	for name, location := range map[string]func(context.Context, string) string{
		"GetSSOBindingLocation":      sp.GetSSOBindingLocation,
		"GetSLOBindingLocation":      sp.GetSLOBindingLocation,
		"GetArtifactBindingLocation": sp.GetArtifactBindingLocation,
	} {
		t.Run(name, func(t *testing.T) {
			require.NotPanics(t, func() { assert.Empty(t, location(t.Context(), saml.HTTPPostBinding)) })
		})
	}
}
