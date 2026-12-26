// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/samlsp"
)

func TestQueryEndToEnd(t *testing.T) {
	e := newQueryE2E(t)
	f, sp := e.f, &e.f.test.SP

	issued := e.sso(t)
	require.True(t, issued.Subject != nil && issued.Subject.NameID != nil)
	require.Len(t, issued.AuthnStatements, 1)
	assert.Empty(t, issued.Subject.NameID.SPNameQualifier)

	subject := &saml.Subject{NameID: issued.Subject.NameID}

	t.Run("AssertionIDRequest returns the assertion of single sign-on", func(t *testing.T) {
		request := f.assertionIDRequest(issued.ID)
		request.Destination = e.assertionIDRequestService

		response := e.post(t, sp, e.assertionIDRequestService, request.Element())
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		assert.Equal(t, response.Response.InResponseTo, request.ID)
		require.Len(t, response.Assertions, 1)
		assert.Equal(t, response.Encrypted, 1)

		fetched := response.Assertions[0]
		assert.Equal(t, fetched.ID, issued.ID)
		assert.Equal(t, fetched.Subject.NameID, issued.Subject.NameID)
		assert.Equal(t, fetched.AttributeStatements, issued.AttributeStatements)
		assert.Equal(t, fetched.AuthnStatements[0].SessionIndex, "index-e2e")
	})

	t.Run("AttributeQuery states what single sign-on stated", func(t *testing.T) {
		query := f.attributeQuery()
		query.Destination, query.Subject = e.attributeService, subject

		response := e.post(t, sp, e.attributeService, query.Element())
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		assert.Equal(t, response.Response.InResponseTo, query.ID)
		assert.Equal(t, response.Response.Issuer.Value, f.test.Config().MetadataURL.String())
		require.Len(t, response.Assertions, 1)
		assert.Equal(t, response.Encrypted, 1)

		assertion := response.Assertions[0]
		f.assertQueryAssertion(t, assertion, subject)
		assert.True(t, assertion.ID != issued.ID)
		assert.Equal(t, assertion.AttributeStatements, issued.AttributeStatements)
		assert.Equal(t, attributeNames(assertion.AttributeStatements[0].Attributes), []string{mailAttributeName, affiliationAttributeName})
	})

	t.Run("AttributeQuery for one value", func(t *testing.T) {
		query := f.attributeQuery(saml.Attribute{
			Name:       affiliationAttributeName,
			NameFormat: uriAttrNameFormat,
			Values:     []saml.AttributeValue{{Type: "xs:string", Value: "Administrators"}},
		})
		query.Destination, query.Subject = e.attributeService, subject

		response := e.post(t, sp, e.attributeService, query.Element())
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		require.Len(t, response.Assertions, 1)

		attributes := response.Assertions[0].AttributeStatements[0].Attributes
		require.Len(t, attributes, 1)
		assert.Equal(t, queryAttributeValues(attributes[0]), []string{"Administrators"})
	})

	t.Run("AuthnQuery states the session of single sign-on", func(t *testing.T) {
		query := f.authnQuery()
		query.Destination, query.Subject = e.authnQueryService, subject
		query.SessionIndex = issued.AuthnStatements[0].SessionIndex
		query.RequestedAuthnContext = &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}}

		response := e.post(t, sp, e.authnQueryService, query.Element())
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		require.Len(t, response.Assertions, 1)

		assertion := response.Assertions[0]
		f.assertQueryAssertion(t, assertion, subject)
		require.Len(t, assertion.AuthnStatements, 1)

		statement := assertion.AuthnStatements[0]
		assert.Equal(t, statement.SessionIndex, issued.AuthnStatements[0].SessionIndex)
		assert.True(t, statement.AuthnInstant.Equal(issued.AuthnStatements[0].AuthnInstant.Time))
		assert.Equal(t, statement.AuthnContext.AuthnContextClassRef, issued.AuthnStatements[0].AuthnContext.AuthnContextClassRef)

		request := f.assertionIDRequest(assertion.ID)
		request.Destination = e.assertionIDRequestService

		fetched := e.post(t, sp, e.assertionIDRequestService, request.Element())
		require.Len(t, fetched.Assertions, 1)
		assert.Equal(t, elementString(t, fetched.AssertionEls[0]), elementString(t, response.AssertionEls[0]))
	})

	t.Run("AuthnQuery for a context the session does not have", func(t *testing.T) {
		query := f.authnQuery()
		query.Destination, query.Subject = e.authnQueryService, subject
		query.RequestedAuthnContext = &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{weakClass}}

		response := e.post(t, sp, e.authnQueryService, query.Element())
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		assert.Len(t, response.Assertions, 0)
	})

	other := *cloneSP(sp)
	spConfig(&other).MetadataURL = mustParseURL("https://sp-b.example.com/saml2/metadata")
	spConfig(&other).AcsURL = mustParseURL("https://sp-b.example.com/saml2/acs")
	spConfig(&other).Key, spConfig(&other).Certificate = propagationServiceProviderKey(t)
	f.entities[spConfig(&other).MetadataURL.String()] = other.Metadata(context.Background())

	otherIssuer := &saml.Issuer{Value: spConfig(&other).MetadataURL.String()}

	t.Run("another service provider cannot fetch the assertion", func(t *testing.T) {
		request := f.assertionIDRequest(issued.ID)
		request.Destination, request.Issuer = e.assertionIDRequestService, otherIssuer

		response := e.post(t, &other, e.assertionIDRequestService, request.Element())
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		assert.Len(t, response.Assertions, 0)
	})

	t.Run("another service provider cannot query the NameID", func(t *testing.T) {
		qualified := *subject.NameID
		qualified.SPNameQualifier = spConfig(sp).MetadataURL.String()

		query := f.attributeQuery()
		query.Destination, query.Subject, query.Issuer = e.attributeService, &saml.Subject{NameID: &qualified}, otherIssuer

		assertQueryStatus(t, e.post(t, &other, e.attributeService, query.Element()), saml.StatusRequester, saml.StatusRequestDenied)
	})

	t.Run("another service provider cannot pass for the first", func(t *testing.T) {
		query := f.attributeQuery()
		query.Destination, query.Subject = e.attributeService, subject

		assertQueryStatus(t, e.post(t, &other, e.attributeService, query.Element()), saml.StatusRequester, saml.StatusRequestDenied)
	})

	t.Run("an unsigned query is refused", func(t *testing.T) {
		unsigned := *cloneSP(sp)
		spConfig(&unsigned).SignatureMethod = ""
		spConfig(&unsigned).SendUnsignedAuthnRequests = true

		query := f.attributeQuery()
		query.Destination, query.Subject = e.attributeService, subject

		assertQueryStatus(t, e.post(t, &unsigned, e.attributeService, query.Element()), saml.StatusRequester, saml.StatusRequestDenied)
	})

	t.Run("a query sent to another service is refused", func(t *testing.T) {
		query := f.attributeQuery()
		query.Destination, query.Subject = e.attributeService, subject

		assertQueryStatus(t, e.post(t, sp, e.authnQueryService, query.Element()), saml.StatusRequester, saml.StatusRequestUnsupported)
	})

	t.Run("a GET is not SOAP", func(t *testing.T) {
		res, err := e.server.Client().Get(e.attributeService)
		require.NoError(t, err)

		defer res.Body.Close()

		assert.Equal(t, res.StatusCode, http.StatusMethodNotAllowed)
	})

	t.Run("a body that is not an envelope is a fault", func(t *testing.T) {
		res, err := e.server.Client().Post(e.attributeService, "text/xml", strings.NewReader("<not-soap/>"))
		require.NoError(t, err)

		defer res.Body.Close()

		body, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.Equal(t, res.StatusCode, http.StatusInternalServerError)
		assert.Contains(t, string(body), "soapenv:Client")
	})
}

func TestSPQueriesEndToEnd(t *testing.T) {
	e := newQueryE2E(t)
	sp := &e.f.test.SP
	spConfig(sp).HTTPClient = e.server.Client()

	issued := e.sso(t)
	require.True(t, issued.Subject != nil && issued.Subject.NameID != nil)
	require.Len(t, issued.AuthnStatements, 1)

	nameID := *issued.Subject.NameID

	t.Run("AttributeQuery", func(t *testing.T) {
		result, err := sp.QueryAttributes(context.Background(), nameID)
		require.NoError(t, err)
		require.Len(t, result.Assertions, 1)
		assert.Equal(t, nameID, *result.Assertions[0].Subject.NameID)
		assert.Equal(t, issued.AttributeStatements[0].Attributes, result.Attributes)
	})

	t.Run("AuthnQuery", func(t *testing.T) {
		result, err := sp.QueryAuthentications(context.Background(), nameID, issued.AuthnStatements[0].SessionIndex, &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}})
		require.NoError(t, err)
		require.Len(t, result.Assertions, 1)
		assert.Equal(t, nameID, *result.Assertions[0].Subject.NameID)
		require.Len(t, result.AuthnStatements, 1)
		assert.Equal(t, issued.AuthnStatements[0].SessionIndex, result.AuthnStatements[0].SessionIndex)
		assert.True(t, result.AuthnStatements[0].AuthnInstant.Equal(issued.AuthnStatements[0].AuthnInstant.Time))
		assert.Equal(t, issued.AuthnStatements[0].AuthnContext.AuthnContextClassRef, result.AuthnStatements[0].AuthnContext.AuthnContextClassRef)

		fetched, err := sp.RequestAssertions(context.Background(), result.Assertions[0].ID)
		require.NoError(t, err)
		require.Len(t, fetched.Assertions, 1)
		assert.Equal(t, result.Assertions[0], fetched.Assertions[0])
	})

	t.Run("AuthnQuery for a context the session does not have", func(t *testing.T) {
		result, err := sp.QueryAuthentications(context.Background(), nameID, "", &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{weakClass}})
		require.NoError(t, err)
		assert.Empty(t, result.Assertions)
		assert.Empty(t, result.AuthnStatements)
	})

	t.Run("AuthnQuery with an encrypted NameID", func(t *testing.T) {
		encrypting := *cloneSP(sp)
		spConfig(&encrypting).EncryptNameID = true

		result, err := encrypting.QueryAuthentications(context.Background(), nameID, "", nil)
		require.NoError(t, err)
		require.Len(t, result.AuthnStatements, 1)
	})

	t.Run("AssertionIDRequest returns the assertion of single sign-on", func(t *testing.T) {
		result, err := sp.RequestAssertions(context.Background(), issued.ID, "id-unknown")
		require.NoError(t, err)
		require.Len(t, result.Assertions, 1)

		fetched := result.Assertions[0]
		assert.Equal(t, issued.ID, fetched.ID)
		assert.Equal(t, issued.Subject.NameID, fetched.Subject.NameID)
		assert.Empty(t, fetched.Subject.SubjectConfirmations)
		assert.Equal(t, issued.AttributeStatements, fetched.AttributeStatements)
		assert.Equal(t, issued.AuthnStatements, fetched.AuthnStatements)
	})

	t.Run("an unsigned request is refused", func(t *testing.T) {
		unsigned := *cloneSP(sp)
		spConfig(&unsigned).Key, spConfig(&unsigned).SignatureMethod = nil, ""
		spConfig(&unsigned).SendUnsignedAuthnRequests = true

		_, err := unsigned.RequestAssertions(context.Background(), issued.ID)
		require.ErrorIs(t, err, saml.ErrReceivedStatus)

		status, ok := errors.AsType[*saml.StatusError](err)
		require.True(t, ok)
		assert.Equal(t, saml.StatusRequester, status.TopLevelField)
		assert.Equal(t, saml.StatusRequestDenied, status.SecondLevelField)
	})
}

type queryE2ESessionProvider struct {
	session *saml.Session
}

func (p *queryE2ESessionProvider) GetSession(context.Context, http.ResponseWriter, *http.Request, *AuthnRequest) (*saml.Session, error) {
	return p.session, nil
}

func (p *queryE2ESessionProvider) matches(req *QueryRequest, nameID *saml.NameID) bool {
	return nameID.Value == p.session.NameID && nameID.Format == p.session.NameIDFormat &&
		samlcore.FirstSet(nameID.SPNameQualifier, req.serviceProviderMetadata.EntityID) == req.serviceProviderMetadata.EntityID
}

func (p *queryE2ESessionProvider) GetQuerySubject(_ context.Context, _ *http.Request, req *QueryRequest, nameID *saml.NameID) (*saml.Session, error) {
	if !p.matches(req, nameID) {
		return nil, nil
	}

	return p.session, nil
}

func (p *queryE2ESessionProvider) GetAuthnSessions(_ context.Context, _ *http.Request, req *QueryRequest, nameID *saml.NameID) ([]*saml.Session, error) {
	if !p.matches(req, nameID) {
		return nil, nil
	}

	return []*saml.Session{p.session}, nil
}

type queryE2E struct {
	f      *queryFixture
	server *httptest.Server

	attributeService          string
	authnQueryService         string
	assertionIDRequestService string
}

func newQueryE2E(t *testing.T) *queryE2E {
	t.Helper()

	e := &queryE2E{f: newQueryFixture(t)}

	var handler http.Handler

	e.server = httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	e.server.Start()

	session := attributeReleaseSession()
	session.NameID = "alice@example.com"
	session.Index = "index-e2e"
	session.CreateTime = testNow().Add(-10 * 60 * 1e9)
	session.AuthnContextClassRef = strongClass

	idp := &e.f.test.IDP
	useSessionProvider(idp, &queryE2ESessionProvider{session: session})
	idpConfig(idp).MetadataURL = mustParseURL(e.server.URL + "/saml/metadata")
	idpConfig(idp).SSOURL = mustParseURL(e.server.URL + "/saml/sso")
	idpConfig(idp).AttributeServiceURL = mustParseURL(e.server.URL + "/saml/attributes")
	idpConfig(idp).AuthnQueryServiceURL = mustParseURL(e.server.URL + "/saml/authn-query")
	idpConfig(idp).AssertionIDRequestServiceURL = mustParseURL(e.server.URL + "/saml/assertion-id")

	handler = idp.Handler(context.Background())

	spConfig(&e.f.test.SP).AuthnNameIDFormat = saml.EmailAddressNameIDFormat
	e.f.requestAttributes(requested(mailAttributeName, uriAttrNameFormat), requested(affiliationAttributeName, uriAttrNameFormat))

	res, err := http.Get(idpConfig(idp).MetadataURL.String())
	require.NoError(t, err)

	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)

	metadata := &saml.EntityDescriptor{}
	require.NoError(t, xml.Unmarshal(body, metadata))

	spStore(&e.f.test.SP).IDPMetadata = metadata

	soapLocation := func(endpoints []saml.Endpoint) string {
		t.Helper()

		require.Len(t, endpoints, 1)
		require.Equal(t, endpoints[0].Binding, saml.SOAPBinding)

		return endpoints[0].Location
	}

	require.Len(t, metadata.AttributeAuthorityDescriptors, 1)
	require.Len(t, metadata.AuthnAuthorityDescriptors, 1)

	e.attributeService = soapLocation(metadata.AttributeAuthorityDescriptors[0].AttributeServices)
	e.authnQueryService = soapLocation(metadata.AuthnAuthorityDescriptors[0].AuthnQueryServices)
	e.assertionIDRequestService = soapLocation(metadata.IDPSSODescriptors[0].AssertionIDRequestServices)

	return e
}

func (e *queryE2E) sso(t *testing.T) *saml.Assertion {
	t.Helper()

	sp := &e.f.test.SP

	request, err := sp.MakeAuthenticationRequest(context.Background(), sp.GetSSOBindingLocation(context.Background(), saml.HTTPPostBinding), saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	res, err := http.PostForm(request.Destination, url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}})
	require.NoError(t, err)

	defer res.Body.Close()

	page, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.Equal(t, res.StatusCode, http.StatusOK, "body: %s", page)

	posted, _ := postedResponse(t, string(page))
	responseXML, err := posted.WriteToBytes()
	require.NoError(t, err)

	assertion, err := sp.ParseXMLResponse(context.Background(), responseXML, []string{request.ID}, spConfig(sp).AcsURL)
	require.NoError(t, err)

	return assertion.Assertion()
}

func (e *queryE2E) post(t *testing.T, sp *samlsp.Provider, location string, message *etree.Element) *queryResponse {
	t.Helper()

	if spConfig(sp).SignatureMethod != "" {
		message = signQueryElement(t, sp, message)
	}

	req, err := http.NewRequest(http.MethodPost, location, bytes.NewReader(soapLogoutEnvelope(t, message)))
	require.NoError(t, err)

	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("SOAPAction", `"`+samlcore.SoapActionSAML+`"`)

	res, err := e.server.Client().Do(req)
	require.NoError(t, err)

	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)

	return parseQueryResponse(t, sp, res.StatusCode, res.Header, body)
}
