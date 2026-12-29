// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xhtml"
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestSPRequiresLogoutRequestDestinationOnTheFrontChannel(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected bool
	}{{name: "HTTPRedirectBinding", have: saml.HTTPRedirectBinding, expected: true}, {name: "HTTPPostBinding", have: saml.HTTPPostBinding, expected: true}, {name: "HTTPPostSimpleSignBinding", have: saml.HTTPPostSimpleSignBinding, expected: true}, {name: "SOAPBinding", have: saml.SOAPBinding, expected: false}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, peer := logoutReceiver(t)
			request := idpLogoutRequest(test)
			sent := sendLogoutRequest(t, peer, tc.have, withoutDestination(request))

			_, _, err := receiveLogoutRequest(t, test, sent, nil)
			if !tc.expected {
				assert.NoError(t, err)

				return
			}

			assert.ErrorIs(t, err, saml.ErrDestinationMismatch)

			spConfig(&test.SP).SloURL = url.URL{}
			_, _, err = receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, tc.have, withoutDestination(idpLogoutRequest(test))), nil)
			assert.ErrorIs(t, err, saml.ErrDestinationMismatch)
		})
	}
}

func TestSPRefusesReplayedLogoutRequest(t *testing.T) {
	test, peer := logoutReceiver(t)
	request := idpLogoutRequest(test)

	ended := 0
	count := func(*saml.LogoutRequest) error {
		ended++

		return nil
	}

	_, _, err := receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, saml.HTTPRedirectBinding, request), count)
	require.NoError(t, err)

	for _, binding := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding, saml.HTTPPostSimpleSignBinding, saml.SOAPBinding} {
		_, _, err = receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, binding, request), count)
		assert.ErrorIs(t, err, saml.ErrReplayed)
	}

	assert.Equal(t, 1, ended)
}

func TestSPRefusesLogoutRequestWithOneInvalidSignature(t *testing.T) {
	test, peer := logoutReceiver(t)
	other := *cloneSP(peer)
	otherSP := serviceProviderWithOtherKey(t, test)
	spConfig(&other).Key, spConfig(&other).Certificate = spConfig(&otherSP).Key, spConfig(&otherSP).Certificate

	testCases := []struct {
		name                   string
		haveMessage, haveQuery *Provider
		expected               bool
	}{
		{"BothValid", peer, peer, true},
		{"InvalidMessage", &other, peer, false},
		{"InvalidQuery", peer, &other, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			request := idpLogoutRequest(test)
			request.ID += tc.name
			require.NoError(t, tc.haveMessage.SignLogoutRequest(context.Background(), request))

			signingContext, err := tc.haveQuery.defaultSigningContext(context.Background())
			require.NoError(t, err)
			u, err := samlcore.RedirectURLWithContext(request.Destination, "SAMLRequest", request.Element(), "relay", signingContext)
			require.NoError(t, err)

			_, _, err = receiveLogoutRequest(t, test, httptest.NewRequest(http.MethodGet, u.String(), nil), nil)
			assert.Equal(t, tc.expected, err == nil, "%v", err)

			if !tc.expected {
				assert.ErrorIs(t, err, saml.ErrInvalidSignature)
			}
		})
	}
}

func TestSPRefusesLogoutRequestWithoutOneKnownIdentifier(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{name: "BaseID", have: `<saml:BaseID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>`},
		{name: "TwoNameIDs", have: `<x xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:NameID>bob</saml:NameID><saml:NameID>alice</saml:NameID></x>`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, peer := logoutReceiver(t)
			request := idpLogoutRequest(test)
			request.NameID = nil
			el := request.Element()

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromString(tc.have))

			added := []*etree.Element{doc.Root()}
			if doc.Root().Tag == "x" {
				added = doc.Root().ChildElements()
			}

			for _, child := range added {
				child.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)
				el.AddChild(child)
			}

			signingContext, err := peer.defaultSigningContext(context.Background())
			require.NoError(t, err)
			signed, err := signingContext.SignEnveloped(el)
			require.NoError(t, err)

			_, answered, err := receiveLogoutRequest(t, test, soapLogoutPost(soapLogoutEnvelope(t, signed)), nil)
			assert.True(t, answered)
			assert.ErrorIs(t, err, saml.ErrRequestDenied)
		})
	}
}

func TestSPReturnsTheRelayStateOfALogoutRequestExactly(t *testing.T) {
	test, peer := logoutReceiver(t)
	request := idpLogoutRequest(test)

	u, err := peer.RedirectURL(context.Background(), request, "")
	require.NoError(t, err)

	signed := "SAMLRequest=" + url.QueryEscape(u.Query().Get("SAMLRequest")) + "&RelayState=one;two&SigAlg=" + url.QueryEscape(dsig.RSASHA256SignatureMethod)
	digest := sha256.Sum256([]byte(signed))
	signature, err := spConfig(peer).Key.Sign(saml.RandReader, digest[:], crypto.SHA256)
	require.NoError(t, err)

	u.RawQuery = signed + "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(signature))

	w, _, err := receiveLogoutRequest(t, test, httptest.NewRequest(http.MethodGet, u.String(), nil), nil)
	require.NoError(t, err)

	location, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "one;two", location.Query().Get("RelayState"))

	u.RawQuery += "&RelayState=other"
	_, answered, err := receiveLogoutRequest(t, test, httptest.NewRequest(http.MethodGet, u.String(), nil), nil)
	assert.False(t, answered)
	assert.ErrorIs(t, err, saml.ErrMalformedRequest)
}

func TestSPAnswersLogoutRequestAtTheResponseLocation(t *testing.T) {
	const location = "https://idp.example.com/saml/slo/response"

	testCases := []struct {
		name     string
		have     []saml.Endpoint
		expected string
	}{
		{
			name:     "BindingOfTheRequest",
			have:     []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: "https://idp.example.com/other"}, {Binding: saml.HTTPPostBinding, Location: logoutTestSLOURL, ResponseLocation: location}},
			expected: saml.HTTPPostBinding,
		},
		{
			name:     "AnotherBinding",
			have:     []saml.Endpoint{{Binding: saml.SOAPBinding, Location: "https://idp.example.com/soap"}, {Binding: saml.HTTPRedirectBinding, Location: logoutTestSLOURL, ResponseLocation: location}},
			expected: saml.HTTPRedirectBinding,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, peer := logoutReceiver(t)
			spStore(&test.SP).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = tc.have

			w, answered, err := receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, saml.HTTPPostBinding, idpLogoutRequest(test)), nil)
			require.NoError(t, err)
			require.True(t, answered)

			if tc.expected == saml.HTTPPostBinding {
				assert.Contains(t, w.Body.String(), `action="`+location+`"`)
			} else {
				assert.True(t, strings.HasPrefix(w.Header().Get("Location"), location+"?"))
			}

			redirect, err := spRedirectLogoutResponse(context.Background(), &test.SP, "id-request", "")
			if tc.expected == saml.HTTPRedirectBinding {
				require.NoError(t, err)
				assert.True(t, strings.HasPrefix(redirect.String(), location+"?"))
			}
		})
	}

	t.Run("None", func(t *testing.T) {
		test, peer := logoutReceiver(t)
		spStore(&test.SP).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = nil

		w, answered, err := receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, saml.HTTPPostBinding, idpLogoutRequest(test)), nil)
		assert.ErrorIs(t, err, saml.ErrServerError)
		assert.False(t, answered)
		assert.Zero(t, w.Body.Len())
	})
}

func TestSPLogoutResponsePageAllowsOnlyItsScript(t *testing.T) {
	test, peer := logoutReceiver(t)
	spStore(&test.SP).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = []saml.Endpoint{{Binding: saml.HTTPPostBinding, Location: logoutTestSLOURL}}

	w, _, err := receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, saml.HTTPPostBinding, idpLogoutRequest(test)), nil)
	require.NoError(t, err)

	_, rest, found := strings.Cut(w.Body.String(), `<script type="text/javascript">`)
	require.True(t, found)
	assert.True(t, strings.HasPrefix(w.Body.String(), xhtml.Head))
	assert.True(t, strings.HasSuffix(w.Body.String(), xhtml.Foot))

	script, _, _ := strings.Cut(rest, "</script>")
	digest := sha256.Sum256([]byte(script))
	assert.Contains(t, w.Header().Get("Content-Security-Policy"), "'sha256-"+base64.StdEncoding.EncodeToString(digest[:])+"'")
	assert.Equal(t, "no-cache, no-store", w.Header().Get("Cache-Control"))
}

func TestSPLogoutResponsePageHasTheScriptNonce(t *testing.T) {
	test, peer := logoutReceiver(t)
	spStore(&test.SP).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = []saml.Endpoint{{Binding: saml.HTTPPostBinding, Location: logoutTestSLOURL}}
	spConfig(&test.SP).ScriptNonce = func(r *http.Request) string { return r.Method + `"><script>` }

	w, _, err := receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, saml.HTTPPostBinding, idpLogoutRequest(test)), nil)
	require.NoError(t, err)
	assert.Contains(t, w.Body.String(), `<script type="text/javascript" nonce="POST&#34;&gt;&lt;script&gt;">`)
	assert.Equal(t, 1, strings.Count(w.Body.String(), "<script"))
}

func TestMakeSessionLogoutRequest(t *testing.T) {
	test, _ := logoutReceiver(t)
	nameID := saml.NameID{Format: string(saml.PersistentNameIDFormat), Value: "alice", NameQualifier: "https://nq.example.com", SPNameQualifier: "https://affiliation.example.com", SPProvidedID: "alias"}

	request, err := test.SP.MakeSessionLogoutRequest(context.Background(), logoutTestSLOURL, nameID, "index-one", "index-two")
	require.NoError(t, err)
	assert.Equal(t, &nameID, request.NameID)
	assert.Equal(t, []saml.SessionIndex{{Value: "index-one"}, {Value: "index-two"}}, request.SessionIndexes)
	assert.NotNil(t, request.Signature)
}

func TestMakeLogoutRequestRefusesAnEmptyNameID(t *testing.T) {
	test, _ := logoutReceiver(t)

	for _, have := range []string{"", " \n"} {
		_, err := test.SP.MakeSessionLogoutRequest(t.Context(), logoutTestSLOURL, saml.NameID{Value: have}, "index")
		require.ErrorContains(t, err, "the NameID is empty")

		_, err = test.SP.MakeLogoutRequest(t.Context(), logoutTestSLOURL, have)
		require.ErrorContains(t, err, "the NameID is empty")

		_, err = test.SP.MakeLogoutRequestForBinding(t.Context(), saml.HTTPRedirectBinding, have)
		assert.ErrorContains(t, err, "the NameID is empty")
	}
}

func logoutReceiver(t *testing.T) (*IdentityProviderTest, *Provider) {
	t.Helper()

	test, _ := logoutTestIDP(t)
	spConfig(&test.SP).SignatureMethod = ""
	spConfig(&test.SP).SendUnsignedAuthnRequests = true

	return test, &Provider{Store: &Store{
		IDPMetadata: spStore(&test.SP).IDPMetadata,
	}, Config: &Config{
		Clock:           testClock{},
		EntityID:        spStore(&test.SP).IDPMetadata.EntityID,
		Key:             test.Config().SigningKeys[0].Signer,
		Certificate:     test.Config().SigningKeys[0].Certificate,
		SignatureMethod: dsig.RSASHA256SignatureMethod,
	}}
}

func idpLogoutRequest(test *IdentityProviderTest) *saml.LogoutRequest {
	return &saml.LogoutRequest{
		ID:             "id-logout",
		Version:        "2.0",
		IssueInstant:   saml.RelaxedTime{Time: testNow()},
		Destination:    spConfig(&test.SP).SloURL.String(),
		Issuer:         &saml.Issuer{Value: spStore(&test.SP).IDPMetadata.EntityID},
		NameID:         &saml.NameID{Value: "alice"},
		SessionIndexes: []saml.SessionIndex{{Value: "index-one"}},
	}
}

func withoutDestination(request *saml.LogoutRequest) *saml.LogoutRequest {
	request.Destination = ""

	return request
}

func sendLogoutRequest(t *testing.T, peer *Provider, binding string, request *saml.LogoutRequest) *http.Request {
	t.Helper()

	request.Signature = nil

	if binding == saml.HTTPRedirectBinding {
		sent := *cloneSP(peer)
		if spConfig(&sent).Key == nil {
			spConfig(&sent).SignatureMethod = ""
			spConfig(&sent).SendUnsignedAuthnRequests = true
		}

		u, err := sent.RedirectURL(context.Background(), request, "relay")
		require.NoError(t, err)

		return httptest.NewRequest(http.MethodGet, "https://sp.example.com/saml2/slo?"+u.RawQuery, nil)
	}

	if binding == saml.HTTPPostSimpleSignBinding && spConfig(peer).Key != nil {
		return postForm("https://sp.example.com/saml2/slo", simpleSignedForm(t, peer, "SAMLRequest", elementXML(t, request.Element()), "relay"))
	}

	if spConfig(peer).Key != nil {
		require.NoError(t, peer.SignLogoutRequest(context.Background(), request))
	}

	if binding == saml.SOAPBinding {
		return soapLogoutPost(soapLogoutEnvelope(t, request.Element()))
	}

	return postLogoutBody([]byte(elementXML(t, request.Element())))
}

func receiveLogoutRequest(t *testing.T, test *IdentityProviderTest, r *http.Request, endSessions func(*saml.LogoutRequest) error) (*httptest.ResponseRecorder, bool, error) {
	t.Helper()

	if endSessions == nil {
		endSessions = func(*saml.LogoutRequest) error { return nil }
	}

	called := false
	w := httptest.NewRecorder()
	answered, err := test.SP.HandleLogoutRequest(w, r, func(request *saml.LogoutRequest) error {
		called = true

		return endSessions(request)
	})
	assert.Equal(t, err == nil || errors.Is(err, saml.ErrServerError), called)

	return w, answered, err
}
