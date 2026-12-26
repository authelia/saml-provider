// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/samlsp"
)

func TestHTTPErrorHandler(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	var handled *saml.StatusError

	test.Config().HTTPErrorHandler = func(w http.ResponseWriter, r *http.Request, err *saml.StatusError) {
		handled = err

		assert.NotNil(t, r)
		http.Error(w, "our own page", err.HTTPStatus())
	}

	w, _ := serveSSOModified(t, test, func(request *saml.AuthnRequest) { request.Issuer.Value = "https://unknown.example.com" })

	assert.Equal(t, w.Code, http.StatusBadRequest)
	assert.Equal(t, w.Body.String(), "our own page\n")
	require.NotNil(t, handled)
	assert.True(t, errors.Is(handled, saml.ErrUnknownServiceProvider))
	assert.Contains(t, handled.Debug(), "https://unknown.example.com")

	handled = nil

	w, id := serveSSOModified(t, test, func(request *saml.AuthnRequest) { request.Version = "1.1" })
	assertRequestStatus(t, w, id, saml.StatusVersionMismatch, saml.StatusRequestVersionTooLow)
	assert.Nil(t, handled)

	w = serveSSO(test, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso?SAMLRequest=%21", nil))
	assert.Equal(t, w.Body.String(), "our own page\n")
	assert.True(t, errors.Is(handled, saml.ErrMalformedRequest))

	handled = nil

	w = serveSLO(test, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/slo?SAMLRequest=%21", nil))
	assert.Equal(t, w.Code, http.StatusBadRequest)
	assert.True(t, errors.Is(handled, saml.ErrMalformedRequest))
}

func TestServeSSOReportsOneEvent(t *testing.T) {
	t.Run("Success", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		useSession(test)

		w, id := serveSSOModified(t, test, func(*saml.AuthnRequest) {})
		assertAssertionResponse(t, w, id)

		event := lastEvent(t, test)
		assert.Equal(t, event.Kind, saml.EventSSO)
		assert.Equal(t, event.Outcome, saml.OutcomeSuccess)
		assert.Nil(t, event.Err)
		assert.Equal(t, event.ServiceProvider, spConfig(&test.SP).MetadataURL.String())
		assert.Equal(t, event.RequestID, id)
		assert.False(t, event.Time.IsZero())

		assert.False(t, event.Verified)
	})

	t.Run("Signed", func(t *testing.T) {
		test := signatureTestIDP(t)
		useSession(test)

		w := serveSSO(test, replayPostRequest(signedPostBody(t, &test.SP, nil), nil))
		assert.Equal(t, w.Code, http.StatusOK)

		event := lastEvent(t, test)
		assert.Equal(t, event.Outcome, saml.OutcomeSuccess)
		assert.True(t, event.Verified)
	})

	t.Run("LoginForm", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().SessionProvider = &mockSessionProvider{
			GetSessionFunc: func(w http.ResponseWriter, _ *http.Request, _ *AuthnRequest) *saml.Session {
				w.WriteHeader(http.StatusOK)

				return nil
			},
		}

		serveSSOModified(t, test, func(*saml.AuthnRequest) {})

		assert.Len(t, test.Events.Events(), 0)
	})

	t.Run("RefusedByTheAssertionMaker", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		useSession(test)

		test.Config().AssertionMaker = assertionMakerFunc(func(*AuthnRequest, *saml.Session) error {
			return fmt.Errorf("%w: no format for %s", saml.ErrInvalidNameIDPolicy, hostileMarker)
		})

		w, id := serveSSOModified(t, test, func(*saml.AuthnRequest) {})
		assertRequestStatus(t, w, id, saml.StatusRequester, saml.StatusInvalidNameIDPolicy)
		assert.False(t, strings.Contains(w.Body.String(), hostileMarker))

		event := lastEvent(t, test)
		assert.Equal(t, event.Outcome, saml.OutcomeFailure)
		assert.True(t, errors.Is(event.Err, saml.ErrInvalidNameIDPolicy))
		assert.Contains(t, event.Err.Debug(), hostileMarker)
	})

	t.Run("IDPInitiated", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		useSession(test)

		w := httptest.NewRecorder()
		test.IDP.ServeIDPInitiated(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/services/sp", nil), IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String()})
		assert.Equal(t, w.Code, http.StatusOK)

		event := lastEvent(t, test)
		assert.Equal(t, event.Kind, saml.EventIDPInitiatedSSO)
		assert.Equal(t, event.Outcome, saml.OutcomeSuccess)
		assert.True(t, event.Verified)

		test.Events.Reset()

		w = httptest.NewRecorder()
		test.IDP.ServeIDPInitiated(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/services/sp", nil), IDPInitiatedRequest{ServiceProviderID: "https://unknown.example.com"})
		assert.Equal(t, w.Code, http.StatusNotFound)

		event = lastEvent(t, test)
		assert.Equal(t, event.Outcome, saml.OutcomeFailure)
		assert.True(t, errors.Is(event.Err, saml.ErrUnknownServiceProvider))
		assert.False(t, event.Verified)
	})
}

func TestSOAPErrorsOfUnverifiedRequestersSayNothing(t *testing.T) {
	t.Run("Logout", func(t *testing.T) {
		test, _ := soapLogoutTestIDP(t)
		test.Config().Observer = test.Events
		test.Config().ExposeDebug = true

		unsigned := *cloneSP(&test.SP)
		spConfig(&unsigned).SignatureMethod, spConfig(&unsigned).Key = "", nil

		r, id := soapLogoutRequest(t, &unsigned, func(request *saml.LogoutRequest) {
			request.Destination = "https://" + hostileMarker + ".example.com/slo"
		})

		w := serveSOAPLogout(test, r)
		response := soapLogoutResponse(t, w)

		assert.Equal(t, response.InResponseTo, id)
		assertLogoutStatus(t, response, saml.StatusRequester, saml.StatusRequestDenied)
		assert.Nil(t, response.Status.StatusMessage)
		assert.Nil(t, response.Status.StatusDetail)
		assert.False(t, strings.Contains(w.Body.String(), hostileMarker))

		event := lastEvent(t, test)
		assert.Equal(t, event.Kind, saml.EventLogout)
		assert.True(t, errors.Is(event.Err, saml.ErrSignatureRequired))
		assert.False(t, event.Verified)
	})

	t.Run("LogoutOfAVerifiedRequester", func(t *testing.T) {
		test, _ := soapLogoutTestIDP(t)
		test.Config().Observer = test.Events
		test.Config().ExposeDebug = true

		r, _ := soapLogoutRequest(t, &test.SP, func(request *saml.LogoutRequest) {
			request.Destination = "https://" + hostileMarker + ".example.com/slo"
		})

		response := soapLogoutResponse(t, serveSOAPLogout(test, r))

		assertLogoutStatus(t, response, saml.StatusRequester, saml.StatusRequestDenied)
		assert.Equal(t, response.Status.StatusMessage.Value, saml.ErrDestinationMismatch.StatusMessageField)
		assert.Contains(t, debugDetail(response.Status), hostileMarker)
		assert.True(t, lastEvent(t, test).Verified)

		test.Config().ExposeDebug = false

		r, _ = soapLogoutRequest(t, &test.SP, func(request *saml.LogoutRequest) {
			request.Destination = "https://" + hostileMarker + ".example.com/slo"
		})

		w := serveSOAPLogout(test, r)
		response = soapLogoutResponse(t, w)

		assert.Equal(t, response.Status.StatusMessage.Value, saml.ErrDestinationMismatch.StatusMessageField)
		assert.Nil(t, response.Status.StatusDetail)
		assert.False(t, strings.Contains(w.Body.String(), hostileMarker))
	})

	for _, service := range queryServices {
		t.Run(service.name, func(t *testing.T) {
			f := newQueryFixture(t)
			f.test.Config().Observer = f.test.Events
			f.test.Config().ExposeDebug = true

			message := service.message(f)
			message.CreateAttr("Destination", "https://"+hostileMarker+".example.com/query")

			w := f.serve(service, queryPost(t, service.url, message))
			response := f.answer(t, w)

			assertQueryStatus(t, response, saml.StatusRequester, saml.StatusRequestDenied)
			assert.Nil(t, response.Response.Status.StatusMessage)
			assert.Nil(t, response.Response.Status.StatusDetail)
			assert.False(t, strings.Contains(w.Body.String(), hostileMarker))

			event := lastEvent(t, f.test)
			assert.True(t, errors.Is(event.Err, saml.ErrSignatureRequired))
			assert.False(t, event.Verified)

			f.test.Events.Reset()

			message = service.message(f)
			message.CreateAttr("Destination", "https://"+hostileMarker+".example.com/query")

			response = f.answer(t, f.serve(service, queryPost(t, service.url, signQueryElement(t, &f.test.SP, message))))

			top, second := statusCodes(response.Response.Status)
			assert.Equal(t, top, saml.StatusRequester)
			assert.Equal(t, second, saml.StatusRequestDenied)
			assert.Equal(t, response.Response.Status.StatusMessage.Value, saml.ErrDestinationMismatch.StatusMessageField)
			assert.Contains(t, debugDetail(response.Response.Status), hostileMarker)

			event = lastEvent(t, f.test)
			assert.True(t, errors.Is(event.Err, saml.ErrDestinationMismatch))
			assert.True(t, event.Verified)
			assert.Equal(t, string(event.Kind), map[string]string{
				samlcore.AttributeQueryMessage:     "attribute_query",
				samlcore.AuthnQueryMessage:         "authn_query",
				samlcore.AssertionIDRequestMessage: "assertion_id_request",
			}[service.name])
		})
	}
}

func TestServeArtifactResolutionReportsEvents(t *testing.T) {
	test, _ := artifactTestIDP(t)
	test.Config().Observer = test.Events
	test.Config().ExposeDebug = true

	artifact, authnRequestID := issueTestArtifact(t, test, &test.SP)
	test.Events.Reset()

	r, id := artifactResolvePost(t, &test.SP, artifact, nil)
	assertResolvedArtifactResponse(t, serveArtifactResolution(test, r), id, authnRequestID)

	event := lastEvent(t, test)
	assert.Equal(t, event.Kind, saml.EventArtifactResolve)
	assert.Equal(t, event.Outcome, saml.OutcomeSuccess)
	assert.True(t, event.Verified)

	test.Events.Reset()

	r, id = artifactResolvePost(t, &test.SP, artifact, nil)
	response, message := artifactResponse(t, serveArtifactResolution(test, r))
	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	assert.Nil(t, message)
	assert.Nil(t, response.Status.StatusMessage)
	assert.Nil(t, response.Status.StatusDetail)

	event = lastEvent(t, test)
	assert.Equal(t, event.Outcome, saml.OutcomeWarning)
	assert.Contains(t, event.Err.Debug(), "artifact not resolved")

	test.Events.Reset()

	other, _ := soapLogoutRequestElement(t, &test.SP, nil)
	other.CreateAttr("ID", "id-other")

	response, _ = artifactResponse(t, serveArtifactResolution(test, artifactSOAPPost(soapLogoutEnvelope(t, other))))
	assert.Equal(t, response.InResponseTo, "id-other")

	top, second := statusCodes(response.Status)
	assert.Equal(t, top, saml.StatusRequester)
	assert.Equal(t, second, saml.StatusRequestUnsupported)
	assert.Nil(t, response.Status.StatusMessage)
	assert.Nil(t, response.Status.StatusDetail)

	event = lastEvent(t, test)
	assert.Equal(t, event.Outcome, saml.OutcomeFailure)
	assert.True(t, errors.Is(event.Err, saml.ErrRequestUnsupported))
	assert.False(t, event.Verified)

	test.Events.Reset()

	w := serveArtifactResolution(test, artifactSOAPPost([]byte("<not-an-envelope/>")))
	assert.Equal(t, w.Code, http.StatusInternalServerError)
	assert.Equal(t, soapFaultCode(t, w), "soapenv:Client")

	event = lastEvent(t, test)
	assert.Equal(t, event.Kind, saml.EventArtifactResolve)
	assert.True(t, errors.Is(event.Err, saml.ErrMalformedRequest))
}

func TestServeSOAPManageNameIDReportsEvents(t *testing.T) {
	test, _ := manageNameIDTestIDP(t)
	test.Config().Observer = test.Events

	serve := func(opts manageNameIDOptions, signer *samlsp.Provider) *httptest.ResponseRecorder {
		el, _ := manageNameIDRequestElement(test, soapManageNameIDTestURL, opts)

		w := httptest.NewRecorder()
		test.IDP.ServeSOAPManageNameID(w, nameIDTestSOAPPost(t, soapManageNameIDTestURL, signTestElement(t, signer, el)))

		return w
	}

	w := serve(manageNameIDOptions{}, &test.SP)
	assert.Equal(t, w.Code, http.StatusOK)

	event := lastEvent(t, test)
	assert.Equal(t, event.Kind, saml.EventNameIDManagement)
	assert.Equal(t, event.Outcome, saml.OutcomeSuccess, "%+v", event)
	assert.True(t, event.Verified)

	test.Events.Reset()

	w = serve(manageNameIDOptions{}, nil)

	message := nameIDTestSOAPMessage(t, w, "ManageNameIDResponse")
	assert.Nil(t, message.FindElement("./Status/StatusMessage"))
	assert.Nil(t, message.FindElement("./Status/StatusDetail"))
	assert.Equal(t, message.FindElement("./Status/StatusCode/StatusCode").SelectAttrValue("Value", ""), saml.StatusRequestDenied)

	event = lastEvent(t, test)
	assert.Equal(t, event.Outcome, saml.OutcomeFailure)
	assert.True(t, errors.Is(event.Err, saml.ErrSignatureRequired))
	assert.False(t, event.Verified)
}

func TestFrontChannelServicesAnswerMalformedRequestsWithHTTP(t *testing.T) {
	test, _ := manageNameIDTestIDP(t)
	test.Config().Observer = test.Events
	test.Config().LogoutURL = mustParseURL(logoutTestSLOURL)

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte("<" + hostileMarker))}}

	testCases := []struct {
		name     string
		have     http.HandlerFunc
		expected saml.EventKind
	}{
		{"SSO", test.IDP.ServeSSO, saml.EventSSO},
		{"SLO", test.IDP.ServeSLO, saml.EventLogout},
		{"NameIDManagement", test.IDP.ServeManageNameID, saml.EventNameIDManagement},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test.Events.Reset()

			r := httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			w := httptest.NewRecorder()
			tc.have(w, r)

			assert.Equal(t, w.Code, http.StatusBadRequest)
			assert.Equal(t, w.Body.String(), "Bad Request\n")

			event := lastEvent(t, test)
			assert.Equal(t, event.Kind, tc.expected)
			assert.True(t, errors.Is(event.Err, saml.ErrMalformedRequest), "%+v", event.Err)
			assert.Equal(t, event.ServiceProvider, "")
			assert.Equal(t, event.RequestID, "")
		})
	}
}

func lastEvent(t *testing.T, test *IdentityProviderTest) saml.Event {
	t.Helper()

	events := test.Events.Events()
	require.Len(t, events, 1, "%v", events)

	return events[0]
}

func debugDetail(status saml.Status) string {
	for _, child := range statusDetailChildren(status) {
		if child.Tag == "Debug" && child.NamespaceURI() == saml.StatusDetailDebugNamespace {
			return child.Text()
		}
	}

	return ""
}
