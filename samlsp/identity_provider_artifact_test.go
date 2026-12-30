// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/xmlutil"
	"authelia.com/provider/saml/xmlenc"
)

func artifactTestIDP(t *testing.T) (*IdentityProviderTest, *bytes.Buffer) {
	t.Helper()

	test := signatureTestIDP(t)
	useSession(test)

	previousRand, previousEncryptionRand := saml.RandReader, xmlenc.RandReader

	t.Cleanup(func() { saml.RandReader, xmlenc.RandReader = previousRand, previousEncryptionRand })

	saml.RandReader, xmlenc.RandReader = rand.Reader, rand.Reader

	logs := &bytes.Buffer{}

	test.Config().ArtifactResolutionURL = mustParseURL(artifactTestURL)
	test.Config().Observer = logObserver(logs)
	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())

	return test, logs
}

func artifactSSO(t *testing.T, test *IdentityProviderTest, sp *Provider, mutate func(*saml.AuthnRequest)) (*httptest.ResponseRecorder, string) {
	t.Helper()

	body := signedPostBody(t, sp, func(request *saml.AuthnRequest) {
		request.ProtocolBinding = saml.HTTPArtifactBinding

		if mutate != nil {
			mutate(request)
		}
	})

	return serveSSO(test, replayPostRequest(body, url.Values{"RelayState": {"relay state&"}})), authnRequestID(t, body)
}

func redirectedArtifact(t *testing.T, w *httptest.ResponseRecorder) (*url.URL, string) {
	t.Helper()

	require.Equal(t, w.Code, http.StatusFound, "body: %s", w.Body.String())
	assert.Equal(t, w.Header().Get("Cache-Control"), "no-cache, no-store")
	assert.Equal(t, w.Header().Get("Pragma"), "no-cache")

	location, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)

	artifact := location.Query().Get("SAMLart")
	require.True(t, artifact != "")

	return location, artifact
}

func postedArtifact(t *testing.T, w *httptest.ResponseRecorder) url.Values {
	t.Helper()

	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())
	assert.Equal(t, w.Header().Get("Location"), "")
	assert.Equal(t, w.Header().Get("Cache-Control"), "no-cache, no-store")
	assert.Equal(t, w.Header().Get("Pragma"), "no-cache")

	body := w.Body.String()
	form := url.Values{}

	for _, name := range []string{"SAMLart", "RelayState"} {
		marker := `<input type="hidden" name="` + name + `" value="`

		_, after, ok := strings.Cut(body, marker)
		if !ok {
			continue
		}

		value, _, _ := strings.Cut(after, `"`)
		form.Set(name, html.UnescapeString(value))
	}

	require.True(t, form.Get("SAMLart") != "", "body: %s", body)

	return form
}

func issueTestArtifact(t *testing.T, test *IdentityProviderTest, sp *Provider) (string, string) {
	t.Helper()

	w, id := artifactSSO(t, test, sp, nil)

	if test.Config().ArtifactRedirectEncoding {
		_, artifact := redirectedArtifact(t, w)

		return artifact, id
	}

	return postedArtifact(t, w).Get("SAMLart"), id
}

func artifactResolvePost(t *testing.T, sp *Provider, artifact string, mutate func(*saml.ArtifactResolve)) (*http.Request, string) { //nolint:unparam // The helper is as it is in the tests of package samlidp, which use all of it.
	t.Helper()

	unsigned := *cloneSP(sp)
	spConfig(&unsigned).SignatureMethod, spConfig(&unsigned).Key = "", nil
	request, err := unsigned.MakeArtifactResolveRequest(context.Background(), "", artifact)
	require.NoError(t, err)

	if mutate != nil {
		mutate(request)
	}

	if spConfig(sp).SignatureMethod != "" {
		require.NoError(t, sp.SignArtifactResolve(context.Background(), request))
	}

	return artifactSOAPPost(soapLogoutEnvelope(t, request.Element())), request.ID
}

func artifactSOAPPost(body []byte) *http.Request {
	r := httptest.NewRequest(http.MethodPost, artifactTestURL, bytes.NewReader(body))
	r.Header.Set("Content-Type", "text/xml")

	return r
}

func serveArtifactResolution(test *IdentityProviderTest, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	test.IDP.ServeArtifactResolution(w, r)

	return w
}

func artifactResponse(t *testing.T, w *httptest.ResponseRecorder) (*saml.ArtifactResponse, *etree.Element) {
	t.Helper()

	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	envelope := soapTestParseResponse(t, w)

	var body *etree.Element

	for _, child := range envelope.ChildElements() {
		if child.Tag == "Body" && child.NamespaceURI() == xmlutil.SOAPEnvelopeNS {
			body = child
		}
	}

	require.NotNil(t, body)
	require.Len(t, body.ChildElements(), 1)

	el := samlcore.DetachSOAPBodyChild(body.ChildElements()[0])
	require.Equal(t, el.Tag, "ArtifactResponse")

	names := make([]string, 0, 4)
	for _, child := range el.ChildElements() {
		names = append(names, child.Tag)
	}

	require.True(t, len(names) >= 3)
	assert.Equal(t, names[:3], []string{"Issuer", "Signature", "Status"})

	verified, err := sigverify.VerifyEnveloped(el, sigverify.CertificateKeys([]*x509.Certificate{mustParseCertificate(golden.Get(t, "keys/idp_cert.pem"))}), anySignaturePolicy)
	require.NoError(t, err)

	response := &saml.ArtifactResponse{}
	require.NoError(t, samlcore.UnmarshalElement(verified, response))

	assert.Equal(t, response.Version, "2.0")
	require.NotNil(t, response.Issuer)
	assert.Equal(t, response.Issuer.Value, "https://idp.example.com/saml/metadata")
	assert.True(t, statusSaysNothingOfTheRequest(response.Status))
	assert.Equal(t, verified.SelectAttrValue("Destination", ""), "")

	var message *etree.Element

	for _, child := range verified.ChildElements() {
		if child.Tag == "Issuer" || child.Tag == "Status" {
			continue
		}

		require.True(t, message == nil, "more than one message")

		message = child
	}

	return response, message
}

func assertResolvedArtifactResponse(t *testing.T, w *httptest.ResponseRecorder, id, inResponseTo string) *etree.Element {
	t.Helper()

	response, message := artifactResponse(t, w)

	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	require.True(t, message != nil, "the response has no message")
	assert.Equal(t, message.Tag, "Response")
	assert.Equal(t, message.SelectAttrValue("InResponseTo", ""), inResponseTo)
	require.NotNil(t, response.Response)
	assert.Equal(t, response.Response.Status.StatusCode.Value, saml.StatusSuccess)

	return message
}

func artifactEndToEnd(t *testing.T, test *IdentityProviderTest, logs *bytes.Buffer) {
	t.Helper()

	server := httptest.NewTestServer(t, test.IDP.Handler(context.Background()))
	server.Start()

	test.Config().ArtifactResolutionURL = mustParseURL(server.URL + "/saml/artifact")
	server.Config.Handler = test.IDP.Handler(context.Background())
	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())
	spConfig(&test.SP).HTTPClient = server.Client()

	require.Equal(t, test.SP.GetArtifactBindingLocation(context.Background(), saml.SOAPBinding), server.URL+"/saml/artifact")

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), test.SP.GetSSOBindingLocation(context.Background(), saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPArtifactBinding)
	require.NoError(t, err)

	redirect, err := test.SP.RedirectURL(context.Background(), request, "relay-state")
	require.NoError(t, err)

	w := serveSSO(test, httptest.NewRequest(http.MethodGet, redirect.String(), nil))

	var acs *http.Request

	if test.Config().ArtifactRedirectEncoding {
		location, _ := redirectedArtifact(t, w)
		acs = httptest.NewRequest(http.MethodGet, location.String(), nil)
	} else {
		acs = httptest.NewRequest(http.MethodPost, spConfig(&test.SP).AcsURL.String(), strings.NewReader(postedArtifact(t, w).Encode()))
		acs.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	require.NoError(t, acs.ParseForm())
	assert.Equal(t, acs.Form.Get("RelayState"), "relay-state")

	assertion, err := test.SP.ParseResponse(acs, []string{request.ID})
	if err != nil {
		if invalid, ok := errors.AsType[*InvalidResponseError](err); ok {
			require.NoError(t, invalid.PrivateErr, "the service provider refused the response\nidentity provider log: %s", logs)
		}
	}

	require.NoError(t, err)
	require.True(t, assertion.Assertion().Subject != nil && assertion.Assertion().Subject.NameID != nil)
	assert.Equal(t, assertion.Assertion().Issuer.Value, "https://idp.example.com/saml/metadata")

	require.Len(t, assertion.Assertion().Subject.SubjectConfirmations, 1)
	assert.Equal(t, assertion.Assertion().Subject.SubjectConfirmations[0].Method, samlcore.BearerSubjectConfirmationMethod)
	assert.Equal(t, assertion.Assertion().Subject.SubjectConfirmations[0].SubjectConfirmationData.Recipient, spConfig(&test.SP).AcsURL.String())
	assert.Equal(t, assertion.Assertion().Subject.SubjectConfirmations[0].SubjectConfirmationData.InResponseTo, request.ID)

	replayed := httptest.NewRequest(http.MethodGet, spConfig(&test.SP).AcsURL.String()+"?"+url.Values{"SAMLart": {acs.Form.Get("SAMLart")}}.Encode(), nil)
	require.NoError(t, replayed.ParseForm())

	_, err = test.SP.ParseResponse(replayed, []string{request.ID})
	require.ErrorIs(t, err, saml.ErrReplayed)
	assert.NotContains(t, logs.String(), "already resolved")

	spStore(&test.SP).ReplayStore = newTestReplayStore(0)

	_, err = test.SP.ParseResponse(replayed, []string{request.ID})
	require.Error(t, err)
	assert.NotErrorIs(t, err, saml.ErrReplayed)
	assert.Contains(t, logs.String(), "unknown, expired or already resolved")
}
