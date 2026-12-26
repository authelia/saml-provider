// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/xmlenc"
)

func TestMessageObserverSeesTheAuthnRequestAndTheResponse(t *testing.T) {
	f := newPropagationFixture(t)
	recorder := &messageRecorder{}
	f.test.Config().MessageObserver = recorder
	f.provider.GetSessionFunc = func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session { return f.session }

	request, err := f.a.MakeAuthenticationRequest(context.Background(), messageTraceSSOURL, saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
	r := httptest.NewRequest(http.MethodPost, messageTraceSSOURL, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	f.test.IDP.ServeSSO(w, r)
	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	traces := recorder.all()
	require.Len(t, traces, 2)

	received, sent := traces[0], traces[1]
	assert.Equal(t, received.Direction, saml.MessageReceived)
	assert.Equal(t, received.Binding, saml.HTTPPostBinding)
	assert.Equal(t, received.ServiceProvider, spConfig(f.a).MetadataURL.String())
	assert.Equal(t, received.Name, "AuthnRequest")
	assert.Equal(t, received.ID, request.ID)
	assert.Equal(t, received.InResponseTo, "")
	assert.Equal(t, string(received.XML), string(body))
	assert.Nil(t, received.Assertion)

	assert.Equal(t, sent.Direction, saml.MessageSent)
	assert.Equal(t, sent.Binding, saml.HTTPPostBinding)
	assert.Equal(t, sent.ServiceProvider, spConfig(f.a).MetadataURL.String())
	assert.Equal(t, sent.Name, "Response")
	assert.Equal(t, sent.InResponseTo, request.ID)
	assert.Equal(t, string(sent.XML), formMessage(t, w.Body.Bytes(), "SAMLResponse"))
	assert.Contains(t, string(sent.XML), "EncryptedAssertion")

	var assertion saml.Assertion
	require.NoError(t, xml.Unmarshal(sent.Assertion, &assertion))
	require.True(t, assertion.Subject != nil && assertion.Subject.NameID != nil)
	assert.NotEqual(t, assertion.Subject.NameID.Value, "")
	assert.NotContains(t, string(sent.XML), assertion.Subject.NameID.Value)
	assert.NotContains(t, string(sent.Assertion), "SignatureValue")

	posted, _ := postedResponse(t, w.Body.String())
	decrypted, err := xmlenc.Decrypt(spConfig(f.a).Key, posted.FindElement("//EncryptedAssertion/EncryptedData"))
	require.NoError(t, err)

	var delivered saml.Assertion
	require.NoError(t, xml.Unmarshal(decrypted, &delivered))
	assert.Equal(t, assertion.ID, delivered.ID)
	assert.Equal(t, assertion.Subject.NameID.Value, delivered.Subject.NameID.Value)
	assert.NotNil(t, delivered.Signature)
}

func TestMessageObserverSeesLogoutMessagesBothWaysOnTheFrontChannel(t *testing.T) {
	f := newPropagationFixture(t)
	recorder := &messageRecorder{}
	f.test.Config().MessageObserver = recorder

	w, id := f.serveSLOFromA(t)
	toB := sentLogoutRequest(t, w)
	fromB := respondAsSP(t, f.b, toB)
	w = serveSLO(f.test, fromB)
	toA, _ := redirectedLogoutResponse(t, w)

	traces := recorder.all()
	require.Len(t, traces, 4)

	assert.Equal(t, traces[0].Direction, saml.MessageReceived)
	assert.Equal(t, traces[0].Binding, saml.HTTPRedirectBinding)
	assert.Equal(t, traces[0].ServiceProvider, spConfig(f.a).MetadataURL.String())
	assert.Equal(t, traces[0].Name, "LogoutRequest")
	assert.Equal(t, traces[0].ID, id)

	assert.Equal(t, traces[1].Direction, saml.MessageSent)
	assert.Equal(t, traces[1].Binding, saml.HTTPRedirectBinding)
	assert.Equal(t, traces[1].ServiceProvider, spConfig(f.b).MetadataURL.String())
	assert.Equal(t, traces[1].Name, "LogoutRequest")
	assert.Equal(t, string(traces[1].XML), inflatedQueryMessage(t, toB, "SAMLRequest"))

	assert.Equal(t, traces[2].Direction, saml.MessageReceived)
	assert.Equal(t, traces[2].Binding, saml.HTTPRedirectBinding)
	assert.Equal(t, traces[2].ServiceProvider, spConfig(f.b).MetadataURL.String())
	assert.Equal(t, traces[2].Name, "LogoutResponse")
	assert.Equal(t, traces[2].InResponseTo, traces[1].ID)
	assert.Equal(t, string(traces[2].XML), inflatedQueryMessage(t, fromB.URL, "SAMLResponse"))

	assert.Equal(t, traces[3].Direction, saml.MessageSent)
	assert.Equal(t, traces[3].Binding, saml.HTTPRedirectBinding)
	assert.Equal(t, traces[3].ServiceProvider, spConfig(f.a).MetadataURL.String())
	assert.Equal(t, traces[3].Name, "LogoutResponse")
	assert.Equal(t, traces[3].InResponseTo, id)
	assert.Equal(t, string(traces[3].XML), inflatedQueryMessage(t, toA, "SAMLResponse"))

	for _, trace := range traces {
		assert.Nil(t, trace.Assertion)
	}
}

func TestMessageObserverSeesLogoutMessagesBothWaysOverSOAP(t *testing.T) {
	f, _, sp := newSOAPLogoutFixture(t, nil)
	recorder := &messageRecorder{}
	f.test.Config().MessageObserver = recorder

	f.serveSOAPLogoutFromA(t)

	traces := recorder.all()
	require.Len(t, traces, 2)
	assert.Equal(t, []any{traces[0].Direction, traces[0].Binding, traces[0].Name, traces[0].ServiceProvider}, []any{saml.MessageReceived, saml.SOAPBinding, "LogoutRequest", spConfig(f.a).MetadataURL.String()})
	assert.Equal(t, []any{traces[1].Direction, traces[1].Binding, traces[1].Name, traces[1].ServiceProvider}, []any{saml.MessageSent, saml.SOAPBinding, "LogoutResponse", spConfig(f.a).MetadataURL.String()})
	assert.Equal(t, traces[1].InResponseTo, traces[0].ID)

	recorder.reset()
	f.sendToB(t)

	received := sp.Received()
	require.Len(t, received, 1)

	traces = recorder.all()
	require.Len(t, traces, 2)
	assert.Equal(t, []any{traces[0].Direction, traces[0].Binding, traces[0].Name, traces[0].ServiceProvider}, []any{saml.MessageSent, saml.SOAPBinding, "LogoutRequest", spConfig(f.b).MetadataURL.String()})
	assert.Equal(t, traces[0].ID, received[0].Request.ID)
	assert.Equal(t, []any{traces[1].Direction, traces[1].Binding, traces[1].Name, traces[1].ServiceProvider}, []any{saml.MessageReceived, saml.SOAPBinding, "LogoutResponse", spConfig(f.b).MetadataURL.String()})
	assert.Equal(t, traces[1].InResponseTo, traces[0].ID)
}

func TestMessageObserverCannotChangeTheMessage(t *testing.T) {
	f := newPropagationFixture(t)
	f.test.Config().MessageObserver = saml.MessageObserverFunc(func(_ context.Context, trace saml.MessageTrace) {
		clear(trace.XML)
	})

	f.sso(t, f.a, nil)
}

func TestMessageObserverIsNotShownWhatIsNotAMessage(t *testing.T) {
	f := newPropagationFixture(t)
	recorder := &messageRecorder{}
	f.test.Config().MessageObserver = recorder

	w := httptest.NewRecorder()
	f.test.IDP.ServeSSO(w, httptest.NewRequest(http.MethodGet, messageTraceSSOURL, nil))
	assert.Equal(t, w.Code, http.StatusBadRequest)
	assert.Empty(t, recorder.all())
}

func TestMessageObserverSeesAResponseOnlyWhenItIsPublished(t *testing.T) {
	session := &saml.Session{ID: "f00df00df00d", NameID: "alice", UserName: "alice", Index: "index-trace"}
	test, provider, req := participantRequest(t, session)
	recorder := &messageRecorder{}
	test.Config().MessageObserver = recorder

	_, err := req.PostBinding()
	require.NoError(t, err)
	assert.Empty(t, recorder.all())

	require.NoError(t, req.PublishResponse(func() error { return nil }))

	traces := recorder.all()
	require.Len(t, traces, 1)
	assert.Equal(t, traces[0].Direction, saml.MessageSent)
	assert.Equal(t, traces[0].Binding, req.acsEndpoint.Binding)
	assert.Equal(t, traces[0].Name, "Response")
	assert.NotNil(t, traces[0].Assertion)

	recorder.reset()

	_, err = provider.CloseSessionParticipants(context.Background(), session)
	require.NoError(t, err)

	w := httptest.NewRecorder()
	require.ErrorIs(t, req.WriteResponse(w), saml.ErrSessionParticipantsClosed)
	assert.Equal(t, w.Body.Len(), 0)
	assert.Empty(t, recorder.all())
}

func TestMessageObserverSeesTheAssertionOfAQueryInPlaintext(t *testing.T) {
	testCases := []struct {
		name string
		have func(f *queryFixture) *queryResponse
	}{
		{"AttributeQuery", func(f *queryFixture) *queryResponse { return f.queryAttributes(t, f.attributeQuery()) }},
		{"AuthnQuery", func(f *queryFixture) *queryResponse { return f.queryAuthn(t, f.authnQuery()) }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newQueryFixture(t)
			f.requestAttributes(requested(mailAttributeName, uriAttrNameFormat))

			recorder := &messageRecorder{}
			f.test.Config().MessageObserver = recorder

			response := tc.have(f)
			assertQueryStatus(t, response, saml.StatusSuccess, "")
			require.Len(t, response.Assertions, 1)
			require.Equal(t, response.Encrypted, 1)

			traces := recorder.all()
			require.NotEmpty(t, traces)

			sent := traces[len(traces)-1]
			assert.Equal(t, sent.Direction, saml.MessageSent)
			assert.Equal(t, sent.Name, "Response")
			assert.Contains(t, string(sent.XML), "EncryptedAssertion")
			assert.NotContains(t, string(sent.Assertion), "SignatureValue")

			var assertion saml.Assertion
			require.NoError(t, xml.Unmarshal(sent.Assertion, &assertion))
			assert.Equal(t, assertion.ID, response.Assertions[0].ID)
		})
	}
}

func TestPlaintextAssertionIsOnlyForAResponseThatCarriesOne(t *testing.T) {
	response := etree.NewElement("samlp:Response")
	response.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")

	req := &AuthnRequest{Assertion: &saml.Assertion{ID: "id-assertion", Version: "2.0"}, responseEl: response}
	assert.Nil(t, req.plaintextAssertion())

	assertion := response.CreateElement("saml:EncryptedAssertion")
	assertion.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	assert.Contains(t, string(req.plaintextAssertion()), `ID="id-assertion"`)

	req.Assertion = nil
	assert.Nil(t, req.plaintextAssertion())
}

func TestMessageHeader(t *testing.T) {
	testCases := []struct {
		name                                                               string
		haveMessage                                                        string
		expectedElement, expectedID, expectedInResponseTo, haveIssuerValue string
	}{
		{"Request", `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="id-1"><saml:Issuer> https://sp.example.com </saml:Issuer></samlp:LogoutRequest>`, "LogoutRequest", "id-1", "", "https://sp.example.com"},
		{"Response", `<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol" ID="id-2" InResponseTo="id-1"><Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">https://sp.example.com</Issuer></Response>`, "Response", "id-2", "id-1", "https://sp.example.com"},
		{"IssuerNotFirst", `<Response ID="id-2"><Status/><Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">https://sp.example.com</Issuer></Response>`, "Response", "id-2", "", ""},
		{"IssuerWithinFirstChild", `<Response ID="id-2"><Extensions><Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">https://sp.example.com</Issuer></Extensions></Response>`, "Response", "id-2", "", ""},
		{"IssuerInAnotherNamespace", `<Response ID="id-2"><Issuer>https://sp.example.com</Issuer></Response>`, "Response", "id-2", "", ""},
		{"NamespacedAttributes", `<Response xmlns:x="urn:x" x:ID="id-2" x:InResponseTo="id-1"/>`, "Response", "", "", ""},
		{"Truncated", `<Response ID="id-2"><Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">https://sp`, "Response", "id-2", "", ""},
		{"NotXML", `SAMLRequest`, "", "", "", ""},
		{"Empty", ``, "", "", "", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			element, id, inResponseTo, issuer := messageHeader([]byte(tc.haveMessage))
			assert.Equal(t, []string{element, id, inResponseTo, issuer}, []string{tc.expectedElement, tc.expectedID, tc.expectedInResponseTo, tc.haveIssuerValue})
		})
	}
}

type messageRecorder struct {
	mu     sync.Mutex
	traces []saml.MessageTrace
}

func (m *messageRecorder) ObserveMessage(_ context.Context, trace saml.MessageTrace) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.traces = append(m.traces, trace)
}

func (m *messageRecorder) all() []saml.MessageTrace {
	m.mu.Lock()
	defer m.mu.Unlock()

	return append([]saml.MessageTrace(nil), m.traces...)
}

func (m *messageRecorder) reset() {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.traces = nil
}

func inflatedQueryMessage(t *testing.T, location *url.URL, parameter string) string {
	t.Helper()

	compressed, err := base64.StdEncoding.DecodeString(location.Query().Get(parameter))
	require.NoError(t, err)

	buf, err := io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
	require.NoError(t, err)

	return string(buf)
}
