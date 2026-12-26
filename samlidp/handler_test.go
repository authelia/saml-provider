// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"context"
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
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestHandlerServesSOAPServicesAtOnePath(t *testing.T) {
	f := newHandlerFixture(t, func(field string) string {
		if field == "MetadataURL" {
			return "https://idp.example.com/saml/metadata"
		}

		return handlerTestSharedURL
	})

	sp := &f.test.SP
	handler := f.test.IDP.Handler(context.Background())

	serve := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)

		return w
	}

	for _, service := range queryServices {
		t.Run(service.name, func(t *testing.T) {
			message := service.message(f)
			message.CreateAttr("Destination", handlerTestSharedURL)

			response := f.answer(t, serve(queryPost(t, handlerTestSharedURL, signQueryElement(t, sp, message))))
			assertQueryStatus(t, response, saml.StatusSuccess, "")
			assert.Len(t, response.Assertions, 1)
		})
	}

	t.Run("LogoutRequest", func(t *testing.T) {
		el, id := soapLogoutRequestElement(t, sp, func(request *saml.LogoutRequest) { request.Destination = handlerTestSharedURL })

		message := handlerAnswer(t, serve(handlerSOAPPost(soapLogoutEnvelope(t, el))))
		assert.Equal(t, message.Tag, "LogoutResponse")
		assert.Equal(t, message.SelectAttrValue("InResponseTo", ""), id)
	})

	t.Run("AuthnRequest", func(t *testing.T) {
		request := ecpAuthnRequest(t, sp, nil)

		response := parseECPResponse(t, serve(handlerSOAPPost(ecpEnvelope(t, request.Element()))))
		assertECPResponseHeader(t, response, ecpTestPAOSURL)
		assert.NotNil(t, response.header("RequestAuthenticated"))
		assert.Equal(t, response.Response.InResponseTo, request.ID)
		assert.Equal(t, response.Response.Status.StatusCode.Value, saml.StatusSuccess)
	})

	t.Run("ArtifactResolve", func(t *testing.T) {
		request, err := sp.MakeArtifactResolveRequest(context.Background(), "", "unknown")
		require.NoError(t, err)

		message := handlerAnswer(t, serve(handlerSOAPPost(soapLogoutEnvelope(t, request.Element()))))
		assert.Equal(t, message.Tag, "ArtifactResponse")
		assert.Equal(t, message.SelectAttrValue("InResponseTo", ""), request.ID)
	})

	t.Run("another message", func(t *testing.T) {
		el, _ := soapLogoutRequestElement(t, sp, nil)
		el.Tag = "ManageNameIDRequest"

		message := handlerAnswer(t, serve(handlerSOAPPost(soapLogoutEnvelope(t, el))))
		assert.Equal(t, message.Tag, "LogoutResponse")
		assert.Equal(t, message.FindElement("./Status/StatusCode/StatusCode").SelectAttrValue("Value", ""), saml.StatusRequestUnsupported)
	})

	t.Run("message of another namespace", func(t *testing.T) {
		el := etree.NewElement("x:AttributeQuery")
		el.CreateAttr("xmlns:x", "urn:example")

		message := handlerAnswer(t, serve(handlerSOAPPost(soapLogoutEnvelope(t, el))))
		assert.Equal(t, message.Tag, "LogoutResponse")
	})

	t.Run("not an envelope", func(t *testing.T) {
		w := serve(handlerSOAPPost([]byte("<not-soap/>")))
		assert.Equal(t, w.Code, http.StatusInternalServerError)
		assert.Contains(t, w.Body.String(), "soapenv:Client")
	})

	t.Run("too large", func(t *testing.T) {
		message := queryServices[0].message(f)
		message.CreateElement("saml:Padding").SetText(strings.Repeat("a", samlcore.SoapMaxMessageSize))

		w := serve(queryPost(t, handlerTestSharedURL, message))
		assert.Equal(t, w.Code, http.StatusInternalServerError)
		assert.Contains(t, w.Body.String(), "soapenv:Client")
	})

	t.Run("front channel", func(t *testing.T) {
		w := serve(httptest.NewRequest(http.MethodGet, handlerTestSharedURL, nil))
		assert.Equal(t, w.Code, http.StatusBadRequest)
		assert.False(t, strings.Contains(w.Body.String(), "soapenv"))

		r := httptest.NewRequest(http.MethodPost, handlerTestSharedURL, strings.NewReader(url.Values{"SAMLRequest": {"AAAA"}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		w = serve(r)
		assert.Equal(t, w.Code, http.StatusBadRequest)
		assert.False(t, strings.Contains(w.Body.String(), "soapenv"))
	})

	t.Run("metadata", func(t *testing.T) {
		w := serve(httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/metadata", nil))
		assert.Equal(t, w.Code, http.StatusOK)
		assert.Contains(t, w.Body.String(), "EntityDescriptor")
	})
}

func TestHandlerSOAPServicesWithoutFrontChannel(t *testing.T) {
	const soapURL = "https://idp.example.com/saml/soap"

	f := newHandlerFixture(t, func(field string) string {
		switch field {
		case "MetadataURL", "SSOURL", "LogoutURL":
			return "https://idp.example.com/saml/" + field
		default:
			return soapURL
		}
	})

	handler := f.test.IDP.Handler(context.Background())

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, soapURL, nil))
	assert.Equal(t, w.Code, http.StatusMethodNotAllowed)
	assert.Equal(t, w.Header().Get("Allow"), http.MethodPost)

	r := httptest.NewRequest(http.MethodPost, soapURL, strings.NewReader("SAMLRequest=AAAA"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	assert.Equal(t, w.Code, http.StatusInternalServerError)
	assert.Contains(t, w.Body.String(), "soapenv:Client")

	message := queryServices[1].message(f)
	message.CreateAttr("Destination", soapURL)

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, queryPost(t, soapURL, signQueryElement(t, &f.test.SP, message)))
	assertQueryStatus(t, f.answer(t, w), saml.StatusSuccess, "")
}

func TestHandlerDoesNotPanicOnSharedPaths(t *testing.T) {
	t.Run("nothing set", func(t *testing.T) {
		assert.True(t, (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}).Handler(context.Background()) != nil)

		f := newQueryFixture(t)
		f.test.Config().MetadataURL, f.test.Config().SSOURL = url.URL{}, url.URL{}
		f.test.Config().EntityID = "https://idp.example.com/metadata"

		w := httptest.NewRecorder()
		f.test.IDP.Handler(context.Background()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/anything", nil))

		assert.Equal(t, w.Code, http.StatusOK)
		assert.Contains(t, w.Body.String(), "EntityDescriptor")
	})

	t.Run("every URL the same", func(t *testing.T) {
		f := newHandlerFixture(t, func(string) string { return handlerTestSharedURL })
		handler := f.test.IDP.Handler(context.Background())

		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, handlerTestSharedURL, nil))
		assert.Contains(t, w.Body.String(), "EntityDescriptor")

		message := queryServices[0].message(f)
		message.CreateAttr("Destination", handlerTestSharedURL)

		w = httptest.NewRecorder()
		handler.ServeHTTP(w, queryPost(t, handlerTestSharedURL, signQueryElement(t, &f.test.SP, message)))
		assertQueryStatus(t, f.answer(t, w), saml.StatusSuccess, "")
	})
}

type handlerSessionProvider struct {
	*querySessionProvider
}

func (p *handlerSessionProvider) GetECPSession(context.Context, http.ResponseWriter, *http.Request, *AuthnRequest) (*saml.Session, error) {
	return &saml.Session{ID: "session-one", Index: "index-one", CreateTime: testNow(), NameID: "alice", UserName: "alice"}, nil
}

func newHandlerFixture(t *testing.T, urlOf func(field string) string) *queryFixture {
	t.Helper()

	f := newQueryFixture(t)
	f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())

	f.metadata = func(metadata *saml.EntityDescriptor) {
		descriptor := &metadata.SPSSODescriptors[0]
		descriptor.AttributeConsumingServices = []saml.AttributeConsumingService{service(1, nil, requested(mailAttributeName, uriAttrNameFormat))}
		descriptor.AssertionConsumerServices = append(descriptor.AssertionConsumerServices, saml.IndexedEndpoint{
			Binding:  saml.PAOSBinding,
			Location: ecpTestPAOSURL,
			Index:    3,
		})
	}

	idp := &f.test.IDP
	useSessionProvider(idp, &handlerSessionProvider{f.provider})
	idpConfig(idp).MetadataURL = mustParseURL(urlOf("MetadataURL"))
	idpConfig(idp).SSOURL = mustParseURL(urlOf("SSOURL"))
	idpConfig(idp).LogoutURL = mustParseURL(urlOf("LogoutURL"))
	idpConfig(idp).SOAPLogoutURL = mustParseURL(urlOf("SOAPLogoutURL"))
	idpConfig(idp).ECPURL = mustParseURL(urlOf("ECPURL"))
	idpConfig(idp).ArtifactResolutionURL = mustParseURL(urlOf("ArtifactResolutionURL"))
	idpConfig(idp).AttributeServiceURL = mustParseURL(urlOf("AttributeServiceURL"))
	idpConfig(idp).AuthnQueryServiceURL = mustParseURL(urlOf("AuthnQueryServiceURL"))
	idpConfig(idp).AssertionIDRequestServiceURL = mustParseURL(urlOf("AssertionIDRequestServiceURL"))

	return f
}

func handlerSOAPPost(body []byte) *http.Request {
	r := httptest.NewRequest(http.MethodPost, handlerTestSharedURL, bytes.NewReader(body))
	r.Header.Set("Content-Type", "text/xml; charset=utf-8")
	r.SetBasicAuth("alice", "secret")

	return r
}

func handlerAnswer(t *testing.T, w *httptest.ResponseRecorder) *etree.Element {
	t.Helper()

	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	_, _, message, err := samlcore.ParseSOAPEnvelope(w.Body.Bytes())
	require.NoError(t, err)
	require.Equal(t, message.NamespaceURI(), xmlutil.SAMLProtocolNS)

	return message
}
