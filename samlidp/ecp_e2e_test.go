// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/samlsp"
)

func TestECPEndToEnd(t *testing.T) {
	test, provider, sp := newECPEndToEnd(t)

	idpURL := sp.GetSSOBindingLocation(context.Background(), saml.SOAPBinding)
	require.Equal(t, idpURL, test.Config().ECPURL.String())

	request, err := sp.MakeAuthenticationRequest(context.Background(), "", saml.HTTPPostBinding, saml.PAOSBinding)
	require.NoError(t, err)
	require.NotNil(t, request.Signature)

	client := &ecpTestClient{t: t, username: "alice", password: "secret"}
	responseXML := client.exchange(ecpTestPAOSRequest(t, request, ecpTestPAOSURL), idpURL)

	assert.Equal(t, client.statuses, []int{http.StatusUnauthorized, http.StatusOK})

	assertion, err := sp.ParseXMLResponse(context.Background(), responseXML, []string{request.ID}, spConfig(sp).AcsURL)
	if invalid, ok := errors.AsType[*samlsp.InvalidResponseError](err); ok {
		require.NoError(t, invalid.PrivateErr, "the service provider refused the response")
	}

	require.NoError(t, err)

	assert.Equal(t, assertion.Assertion().Subject.NameID.SPNameQualifier, spConfig(sp).MetadataURL.String())
	assert.Equal(t, assertion.Assertion().Subject.SubjectConfirmations[0].SubjectConfirmationData.Recipient, ecpTestPAOSURL)
	assert.Equal(t, assertion.Assertion().AuthnStatements[0].SessionIndex, "index-one")

	assert.Len(t, provider.requests, 2, "once for the challenge and once with credentials")
	require.Len(t, provider.participants, 1)
	assert.Equal(t, provider.participants[0].ServiceProviderEntityID, spConfig(sp).MetadataURL.String())
	assert.Equal(t, provider.participants[0].NameID, *assertion.Assertion().Subject.NameID)
}

func TestECPEndToEndWrongCredentials(t *testing.T) {
	_, provider, sp := newECPEndToEnd(t)

	request, err := sp.MakeAuthenticationRequest(context.Background(), "", saml.HTTPPostBinding, saml.PAOSBinding)
	require.NoError(t, err)

	_, _, message, err := samlcore.ParseSOAPEnvelope(ecpTestPAOSRequest(t, request, ecpTestPAOSURL))
	require.NoError(t, err)

	client := &ecpTestClient{t: t, username: "alice", password: "wrong"}

	res := client.post(sp.GetSSOBindingLocation(context.Background(), saml.SOAPBinding), ecpEnvelope(t, message), true)
	defer res.Body.Close()

	assert.Equal(t, res.StatusCode, http.StatusUnauthorized)
	assert.Len(t, provider.participants, 0)
}

type ecpTestClient struct {
	t                  *testing.T
	username, password string

	statuses []int
}

func ecpTestPAOSRequest(t *testing.T, request *saml.AuthnRequest, responseConsumerURL string) []byte {
	t.Helper()

	paos := etree.NewElement("paos:Request")
	paos.CreateAttr("xmlns:paos", "urn:liberty:paos:2003-08")
	paos.CreateAttr("responseConsumerURL", responseConsumerURL)
	paos.CreateAttr("service", ecpNS)
	paos.CreateAttr("soapenv:mustUnderstand", "1")
	paos.CreateAttr("soapenv:actor", samlcore.SoapActorNext)

	ecp := etree.NewElement("ecp:Request")
	ecp.CreateAttr("xmlns:ecp", ecpNS)
	ecp.CreateAttr("soapenv:mustUnderstand", "1")
	ecp.CreateAttr("soapenv:actor", samlcore.SoapActorNext)

	relayState := etree.NewElement("ecp:RelayState")
	relayState.CreateAttr("xmlns:ecp", ecpNS)
	relayState.CreateAttr("soapenv:mustUnderstand", "1")
	relayState.CreateAttr("soapenv:actor", samlcore.SoapActorNext)
	relayState.SetText("state")

	return ecpEnvelope(t, request.Element(), paos, ecp, relayState)
}

func (c *ecpTestClient) exchange(paosRequest []byte, idpURL string) []byte {
	c.t.Helper()

	_, headers, message, err := samlcore.ParseSOAPEnvelope(paosRequest)
	require.NoError(c.t, err)

	responseConsumerURL := ""

	for _, header := range headers {
		if header.Tag == "Request" && header.NamespaceURI() == "urn:liberty:paos:2003-08" {
			responseConsumerURL = header.SelectAttrValue("responseConsumerURL", "")
		}
	}

	envelope := ecpEnvelope(c.t, message)

	res := c.post(idpURL, envelope, false)
	if res.StatusCode == http.StatusUnauthorized {
		assert.Equal(c.t, res.Header.Get("WWW-Authenticate"), `Basic realm="idp"`)
		res.Body.Close()

		res = c.post(idpURL, envelope, true)
	}

	defer res.Body.Close()

	require.Equal(c.t, res.StatusCode, http.StatusOK)

	body, err := io.ReadAll(res.Body)
	require.NoError(c.t, err)

	_, headers, response, err := samlcore.ParseSOAPEnvelope(body)
	require.NoError(c.t, err)

	var ecpResponseHeader *etree.Element

	for _, header := range headers {
		if samlcore.SoapHeaderMustBeUnderstood(header, nil) {
			require.True(c.t, header.Tag == "Response" && header.NamespaceURI() == ecpNS, "header block %s is not understood", header.Tag)

			ecpResponseHeader = header
		}
	}

	require.True(c.t, ecpResponseHeader != nil)
	require.Equal(c.t, ecpResponseHeader.SelectAttrValue("AssertionConsumerServiceURL", ""), responseConsumerURL)

	doc := etree.NewDocument()
	doc.SetRoot(response)

	buf, err := doc.WriteToBytes()
	require.NoError(c.t, err)

	return buf
}

func (c *ecpTestClient) post(idpURL string, envelope []byte, authenticate bool) *http.Response {
	c.t.Helper()

	r, err := http.NewRequestWithContext(c.t.Context(), http.MethodPost, idpURL, bytes.NewReader(envelope))
	require.NoError(c.t, err)

	r.Header.Set("Content-Type", "text/xml; charset=utf-8")
	r.Header.Set("SOAPAction", `"`+samlcore.SoapActionSAML+`"`)

	if authenticate {
		r.SetBasicAuth(c.username, c.password)
	}

	res, err := http.DefaultClient.Do(r)
	require.NoError(c.t, err)

	c.statuses = append(c.statuses, res.StatusCode)

	return res
}

func newECPEndToEnd(t *testing.T) (*IdentityProviderTest, *ecpSessionProvider, *samlsp.Provider) {
	t.Helper()

	test := signatureTestIDP(t)
	test.Config().Observer = logObserver(io.Discard)

	sp := *cloneSP(&test.SP)
	spConfig(&sp).AcsURL = mustParseURL(ecpTestPAOSURL)
	spConfig(&sp).SignatureMethod = dsig.RSASHA256SignatureMethod
	spConfig(&sp).SendUnsignedAuthnRequests = false

	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			if serviceProviderID != spConfig(&sp).MetadataURL.String() {
				return nil, os.ErrNotExist
			}

			metadata := sp.Metadata(context.Background())
			metadata.SPSSODescriptors[0].AssertionConsumerServices = []saml.IndexedEndpoint{
				{Binding: saml.PAOSBinding, Location: ecpTestPAOSURL, Index: 1},
			}

			return metadata, nil
		},
	}

	provider := &ecpSessionProvider{session: &saml.Session{
		ID:         "session-one",
		CreateTime: testNow(),
		Index:      "index-one",
		NameID:     "alice",
		UserName:   "alice",
	}}
	useSessionProvider(&test.IDP, provider)

	server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		test.IDP.Handler(samlcore.RequestContext(r)).ServeHTTP(w, r)
	}))
	server.Start()

	test.Config().MetadataURL = mustParseURL(server.URL + "/saml/metadata")
	test.Config().SSOURL = mustParseURL(server.URL + "/saml/sso")
	test.Config().ECPURL = mustParseURL(server.URL + "/saml/ecp")

	spStore(&sp).IDPMetadata = test.IDP.Metadata(context.Background())

	return test, provider, &sp
}
