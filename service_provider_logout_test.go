// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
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
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/xhtml"
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestSPAnswersLogoutStartedByTheIdentityProvider(t *testing.T) {
	for _, binding := range []string{HTTPRedirectBinding, HTTPPostBinding, HTTPPostSimpleSignBinding} {
		for name, tc := range map[string]struct {
			err     error
			outcome LogoutOutcome
		}{
			"sessions ended":      {outcome: LogoutOutcomeSuccess},
			"sessions may remain": {err: errors.New("store unavailable"), outcome: LogoutOutcomeFailed},
		} {
			t.Run(binding+"/"+name, func(t *testing.T) {
				f := newPropagationFixture(t)
				spConfig(f.a).LogoutBindings, spConfig(f.a).SignatureMethod = []string{binding}, ""

				sent := sentLogoutMessage(t, binding, f.startLogout(t))

				var ended []*LogoutRequest

				w := httptest.NewRecorder()
				answered, err := f.a.HandleLogoutRequest(w, sent, func(request *LogoutRequest) error {
					ended = append(ended, request)

					return tc.err
				})
				assert.True(t, answered)
				assert.ErrorIs(t, err, tc.err)

				require.Len(t, ended, 1)
				assert.Equal(t, "alice", ended[0].NameID.Value)
				assert.Equal(t, []SessionIndex{{Value: "index-one"}}, ended[0].SessionIndexes)

				w = serveSLO(f.test, deliveredLogoutResponse(binding, w))
				serveSLO(f.test, respondAsSP(t, f.b, sentLogoutRequest(t, w)))

				require.NotNil(t, f.provider.result)
				assert.Equal(t, map[string]LogoutOutcome{
					spConfig(f.a).MetadataURL.String(): tc.outcome,
					spConfig(f.b).MetadataURL.String(): LogoutOutcomeSuccess,
				}, participantOutcomes(f.provider.result.Participants))
			})
		}
	}
}

func TestSPAnswersLogoutOverSOAP(t *testing.T) {
	for name, tc := range map[string]struct {
		err     error
		outcome LogoutOutcome
	}{
		"sessions ended":      {outcome: LogoutOutcomeSuccess},
		"sessions may remain": {err: errors.New("store unavailable"), outcome: LogoutOutcomeFailed},
	} {
		t.Run(name, func(t *testing.T) {
			f, _, _ := newSOAPLogoutFixture(t, nil)
			spConfig(f.b).SignatureMethod = ""
			spConfig(f.b).SendUnsignedAuthnRequests = true

			var ended []*LogoutRequest

			server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				answered, err := f.b.HandleLogoutRequest(w, r, func(request *LogoutRequest) error {
					ended = append(ended, request)

					return tc.err
				})
				assert.True(t, answered)
				assert.ErrorIs(t, err, tc.err)
			}))
			server.StartTLS()

			spConfig(f.b).SloURL = mustParseURL(server.URL + "/saml2/slo")
			f.test.Config().HTTPClient = server.Client()

			assert.Equal(t, tc.outcome, f.sendToB(t).Participants[0].Outcome)
			require.Len(t, ended, 1)
			assert.Equal(t, "alice", ended[0].NameID.Value)
		})
	}
}

func TestSPRefusesLogoutRequest(t *testing.T) {
	other := func(t *testing.T, test *IdentityProviderTest, peer *ServiceProvider) {
		t.Helper()

		sp := serviceProviderWithOtherKey(t, test)
		spConfig(peer).Key, spConfig(peer).Certificate = spConfig(&sp).Key, spConfig(&sp).Certificate
	}

	for name, tc := range map[string]struct {
		peer     func(*testing.T, *IdentityProviderTest, *ServiceProvider)
		mutate   func(*LogoutRequest)
		expected *StatusError
		trusted  bool
	}{
		"unsigned":                 {peer: func(_ *testing.T, _ *IdentityProviderTest, peer *ServiceProvider) { spConfig(peer).Key = nil }, expected: ErrSignatureRequired},
		"another key":              {peer: other, expected: ErrInvalidSignature},
		"another issuer":           {mutate: func(r *LogoutRequest) { r.Issuer.Value = "https://other.example.com/" }, expected: ErrMalformedRequest},
		"no issuer":                {mutate: func(r *LogoutRequest) { r.Issuer = nil }, expected: ErrMalformedRequest},
		"issuer of another format": {mutate: func(r *LogoutRequest) { r.Issuer.Format = string(EmailAddressNameIDFormat) }, expected: ErrMalformedRequest},
		"another version":          {mutate: func(r *LogoutRequest) { r.Version = "3.0" }, expected: ErrRequestVersionTooHigh, trusted: true},
		"old":                      {mutate: func(r *LogoutRequest) { r.IssueInstant = RelaxedTime{Time: r.IssueInstant.Add(-time.Hour)} }, expected: ErrRequestNotCurrent, trusted: true},
		"expired":                  {mutate: func(r *LogoutRequest) { at := testNow().Add(-4 * time.Minute); r.NotOnOrAfter = &RelaxedTime{Time: at} }, expected: ErrRequestNotCurrent, trusted: true},
		"another destination":      {mutate: func(r *LogoutRequest) { r.Destination = "https://other.example.com/slo" }, expected: ErrDestinationMismatch, trusted: true},
		"no name id":               {mutate: func(r *LogoutRequest) { r.NameID = nil }, expected: ErrRequestDenied, trusted: true},
		"empty name id":            {mutate: func(r *LogoutRequest) { r.NameID.Value = "" }, expected: ErrRequestDenied, trusted: true},
	} {
		for _, binding := range []string{HTTPRedirectBinding, HTTPPostBinding, HTTPPostSimpleSignBinding, SOAPBinding} {
			t.Run(name+"/"+binding, func(t *testing.T) {
				test, peer := logoutReceiver(t)
				store := newRecordingReplayStore()
				spStore(&test.SP).ReplayStore = store

				if tc.peer != nil {
					tc.peer(t, test, peer)
				}

				request := idpLogoutRequest(test)
				if tc.mutate != nil {
					tc.mutate(request)
				}

				w, answered, err := receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, binding, request), nil)
				assert.ErrorIs(t, err, tc.expected)
				assert.Equal(t, 0, store.calls())

				if !tc.trusted && binding != SOAPBinding {
					assert.False(t, answered)
					assert.Empty(t, w.Header())
					assert.Zero(t, w.Body.Len())

					return
				}

				require.True(t, answered)

				response := answeredLogoutResponse(t, test, binding, w)
				assert.Equal(t, tc.expected.TopLevelField, response.Status.StatusCode.Value)
				assert.NotEqual(t, StatusSuccess, response.Status.StatusCode.Value)

				if !tc.trusted {
					assert.Nil(t, response.Status.StatusMessage)
				}
			})
		}
	}
}

func TestSPRequiresLogoutRequestDestinationOnTheFrontChannel(t *testing.T) {
	for binding, refused := range map[string]bool{HTTPRedirectBinding: true, HTTPPostBinding: true, HTTPPostSimpleSignBinding: true, SOAPBinding: false} {
		t.Run(binding, func(t *testing.T) {
			test, peer := logoutReceiver(t)
			request := idpLogoutRequest(test)
			sent := sendLogoutRequest(t, peer, binding, withoutDestination(request))

			_, _, err := receiveLogoutRequest(t, test, sent, nil)
			if !refused {
				assert.NoError(t, err)

				return
			}

			assert.ErrorIs(t, err, ErrDestinationMismatch)

			spConfig(&test.SP).SloURL = url.URL{}
			_, _, err = receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, binding, withoutDestination(idpLogoutRequest(test))), nil)
			assert.ErrorIs(t, err, ErrDestinationMismatch)
		})
	}
}

func TestSPRefusesReplayedLogoutRequest(t *testing.T) {
	test, peer := logoutReceiver(t)
	request := idpLogoutRequest(test)

	ended := 0
	count := func(*LogoutRequest) error {
		ended++

		return nil
	}

	_, _, err := receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, HTTPRedirectBinding, request), count)
	require.NoError(t, err)

	for _, binding := range []string{HTTPRedirectBinding, HTTPPostBinding, HTTPPostSimpleSignBinding, SOAPBinding} {
		_, _, err = receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, binding, request), count)
		assert.ErrorIs(t, err, ErrReplayed)
	}

	assert.Equal(t, 1, ended)
}

func TestSPRefusesLogoutRequestWithOneInvalidSignature(t *testing.T) {
	test, peer := logoutReceiver(t)
	other := *cloneSP(peer)
	otherSP := serviceProviderWithOtherKey(t, test)
	spConfig(&other).Key, spConfig(&other).Certificate = spConfig(&otherSP).Key, spConfig(&otherSP).Certificate

	for name, tc := range map[string]struct {
		message, query *ServiceProvider
		valid          bool
	}{
		"both valid":      {peer, peer, true},
		"invalid message": {&other, peer, false},
		"invalid query":   {peer, &other, false},
	} {
		t.Run(name, func(t *testing.T) {
			request := idpLogoutRequest(test)
			request.ID += strings.ReplaceAll(name, " ", "-")
			require.NoError(t, tc.message.SignLogoutRequest(context.Background(), request))

			signingContext, err := tc.query.defaultSigningContext(context.Background())
			require.NoError(t, err)
			u, err := redirectURLWithContext(request.Destination, "SAMLRequest", request.Element(), "relay", signingContext)
			require.NoError(t, err)

			_, _, err = receiveLogoutRequest(t, test, httptest.NewRequest(http.MethodGet, u.String(), nil), nil)
			assert.Equal(t, tc.valid, err == nil, "%v", err)

			if !tc.valid {
				assert.ErrorIs(t, err, ErrInvalidSignature)
			}
		})
	}
}

func TestSPDecryptsTheNameIDOfALogoutRequest(t *testing.T) {
	f := newPropagationFixture(t)
	f.provider.participants[f.session.ID][0].NameIDEncrypted = true

	sent := sentLogoutMessage(t, HTTPRedirectBinding, f.startLogout(t))

	message, _, _, err := readRedirectRequest(sent.URL.RawQuery)
	require.NoError(t, err)
	require.Contains(t, string(message), "EncryptedID")

	other := *cloneSP(f.a)
	spConfig(&other).EncryptionKey, spConfig(&other).EncryptionCertificate = spConfig(f.b).Key, spConfig(f.b).Certificate
	spConfig(&other).Key, spConfig(&other).Certificate = spConfig(f.b).Key, spConfig(f.b).Certificate

	w := httptest.NewRecorder()
	answered, err := other.HandleLogoutRequest(w, sent.Clone(t.Context()), func(*LogoutRequest) error {
		t.Error("the sessions of an unknown principal were ended")

		return nil
	})
	assert.True(t, answered)
	assert.ErrorIs(t, err, ErrUnknownPrincipal)

	var value string

	_, err = f.a.HandleLogoutRequest(httptest.NewRecorder(), sent, func(request *LogoutRequest) error {
		value = request.NameID.Value

		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, "alice", value)
}

func TestSPRefusesLogoutRequestWithoutOneKnownIdentifier(t *testing.T) {
	for name, identifiers := range map[string]string{
		"BaseID":      `<saml:BaseID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>`,
		"two NameIDs": `<x xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:NameID>bob</saml:NameID><saml:NameID>alice</saml:NameID></x>`,
	} {
		t.Run(name, func(t *testing.T) {
			test, peer := logoutReceiver(t)
			request := idpLogoutRequest(test)
			request.NameID = nil
			el := request.Element()

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromString(identifiers))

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
			assert.ErrorIs(t, err, ErrRequestDenied)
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
	signature, err := spConfig(peer).Key.Sign(RandReader, digest[:], crypto.SHA256)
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
	assert.ErrorIs(t, err, ErrMalformedRequest)
}

func TestSPAnswersLogoutRequestAtTheResponseLocation(t *testing.T) {
	const location = "https://idp.example.com/saml/slo/response"

	for name, tc := range map[string]struct {
		endpoints []Endpoint
		binding   string
	}{
		"binding of the request": {
			endpoints: []Endpoint{{Binding: HTTPRedirectBinding, Location: "https://idp.example.com/other"}, {Binding: HTTPPostBinding, Location: logoutTestSLOURL, ResponseLocation: location}},
			binding:   HTTPPostBinding,
		},
		"another binding": {
			endpoints: []Endpoint{{Binding: SOAPBinding, Location: "https://idp.example.com/soap"}, {Binding: HTTPRedirectBinding, Location: logoutTestSLOURL, ResponseLocation: location}},
			binding:   HTTPRedirectBinding,
		},
	} {
		t.Run(name, func(t *testing.T) {
			test, peer := logoutReceiver(t)
			spStore(&test.SP).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = tc.endpoints

			w, answered, err := receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, HTTPPostBinding, idpLogoutRequest(test)), nil)
			require.NoError(t, err)
			require.True(t, answered)

			if tc.binding == HTTPPostBinding {
				assert.Contains(t, w.Body.String(), `action="`+location+`"`)
			} else {
				assert.True(t, strings.HasPrefix(w.Header().Get("Location"), location+"?"))
			}

			redirect, err := spRedirectLogoutResponse(context.Background(), &test.SP, "id-request", "")
			if tc.binding == HTTPRedirectBinding {
				require.NoError(t, err)
				assert.True(t, strings.HasPrefix(redirect.String(), location+"?"))
			}
		})
	}

	t.Run("none", func(t *testing.T) {
		test, peer := logoutReceiver(t)
		spStore(&test.SP).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = nil

		w, answered, err := receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, HTTPPostBinding, idpLogoutRequest(test)), nil)
		assert.ErrorIs(t, err, ErrServerError)
		assert.False(t, answered)
		assert.Zero(t, w.Body.Len())
	})
}

func TestSPLogoutResponsePageAllowsOnlyItsScript(t *testing.T) {
	test, peer := logoutReceiver(t)
	spStore(&test.SP).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = []Endpoint{{Binding: HTTPPostBinding, Location: logoutTestSLOURL}}

	w, _, err := receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, HTTPPostBinding, idpLogoutRequest(test)), nil)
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
	spStore(&test.SP).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = []Endpoint{{Binding: HTTPPostBinding, Location: logoutTestSLOURL}}
	spConfig(&test.SP).ScriptNonce = func(r *http.Request) string { return r.Method + `"><script>` }

	w, _, err := receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, HTTPPostBinding, idpLogoutRequest(test)), nil)
	require.NoError(t, err)
	assert.Contains(t, w.Body.String(), `<script type="text/javascript" nonce="POST&#34;&gt;&lt;script&gt;">`)
	assert.Equal(t, 1, strings.Count(w.Body.String(), "<script"))
}

func TestSPAnswersSOAPThatIsNotALogoutRequest(t *testing.T) {
	test, peer := logoutReceiver(t)

	w, answered, err := receiveLogoutRequest(t, test, soapLogoutPost([]byte("<x/>")), nil)
	assert.True(t, answered)
	assert.ErrorIs(t, err, ErrMalformedRequest)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Contains(t, w.Body.String(), "soapenv:Client")

	message, err := peer.MakeLogoutResponse(context.Background(), spConfig(&test.SP).SloURL.String(), "id-request")
	require.NoError(t, err)

	w, answered, err = receiveLogoutRequest(t, test, soapLogoutPost(soapLogoutEnvelope(t, message.Element())), nil)
	assert.True(t, answered)
	assert.ErrorIs(t, err, ErrRequestUnsupported)

	response := answeredLogoutResponse(t, test, SOAPBinding, w)
	assert.Equal(t, message.ID, response.InResponseTo)
	assertLogoutStatus(t, &response, StatusRequester, StatusRequestUnsupported)
}

func TestMakeSessionLogoutRequest(t *testing.T) {
	test, _ := logoutReceiver(t)
	nameID := NameID{Format: string(PersistentNameIDFormat), Value: "alice", NameQualifier: "https://nq.example.com", SPNameQualifier: "https://affiliation.example.com", SPProvidedID: "alias"}

	request, err := test.SP.MakeSessionLogoutRequest(context.Background(), logoutTestSLOURL, nameID, "index-one", "index-two")
	require.NoError(t, err)
	assert.Equal(t, &nameID, request.NameID)
	assert.Equal(t, []SessionIndex{{Value: "index-one"}, {Value: "index-two"}}, request.SessionIndexes)
	assert.NotNil(t, request.Signature)
}

func TestSigningALogoutMessageAgainReplacesItsSignature(t *testing.T) {
	test, _ := logoutReceiver(t)
	keys, err := serviceProviderSigningKeys(test.SP.Metadata(context.Background()))
	require.NoError(t, err)

	request, err := test.SP.MakeLogoutRequest(context.Background(), logoutTestSLOURL, "alice")
	require.NoError(t, err)

	request.NotOnOrAfter = &RelaxedTime{Time: testNow()}
	require.NoError(t, test.SP.SignLogoutRequest(context.Background(), request))

	response, err := test.SP.MakeLogoutResponse(context.Background(), logoutTestSLOURL, "id-request")
	require.NoError(t, err)

	response.Status.StatusCode.Value = StatusResponder
	require.NoError(t, test.SP.SignLogoutResponse(context.Background(), response))

	for _, el := range []*etree.Element{request.Element(), response.Element()} {
		root, err := rootElement([]byte(elementXML(t, el)))
		require.NoError(t, err)

		_, err = sigverify.VerifyEnveloped(root, keys, anySignaturePolicy)
		assert.NoError(t, err)
	}
}

func logoutReceiver(t *testing.T) (*IdentityProviderTest, *ServiceProvider) {
	t.Helper()

	test, _ := logoutTestIDP(t)
	spConfig(&test.SP).SignatureMethod = ""
	spConfig(&test.SP).SendUnsignedAuthnRequests = true

	return test, &ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadata: spStore(&test.SP).IDPMetadata,
	}, Config: &ServiceProviderConfig{
		Clock:           testClock{},
		EntityID:        spStore(&test.SP).IDPMetadata.EntityID,
		Key:             test.Config().SigningKeys[0].Signer,
		Certificate:     test.Config().SigningKeys[0].Certificate,
		SignatureMethod: dsig.RSASHA256SignatureMethod,
	}}
}

func idpLogoutRequest(test *IdentityProviderTest) *LogoutRequest {
	return &LogoutRequest{
		ID:             "id-logout",
		Version:        "2.0",
		IssueInstant:   RelaxedTime{Time: testNow()},
		Destination:    spConfig(&test.SP).SloURL.String(),
		Issuer:         &Issuer{Value: spStore(&test.SP).IDPMetadata.EntityID},
		NameID:         &NameID{Value: "alice"},
		SessionIndexes: []SessionIndex{{Value: "index-one"}},
	}
}

func withoutDestination(request *LogoutRequest) *LogoutRequest {
	request.Destination = ""

	return request
}

func sendLogoutRequest(t *testing.T, peer *ServiceProvider, binding string, request *LogoutRequest) *http.Request {
	t.Helper()

	request.Signature = nil

	if binding == HTTPRedirectBinding {
		sent := *cloneSP(peer)
		if spConfig(&sent).Key == nil {
			spConfig(&sent).SignatureMethod = ""
			spConfig(&sent).SendUnsignedAuthnRequests = true
		}

		u, err := sent.RedirectURL(context.Background(), request, "relay")
		require.NoError(t, err)

		return httptest.NewRequest(http.MethodGet, "https://sp.example.com/saml2/slo?"+u.RawQuery, nil)
	}

	if binding == HTTPPostSimpleSignBinding && spConfig(peer).Key != nil {
		return postForm("https://sp.example.com/saml2/slo", simpleSignedForm(t, peer, "SAMLRequest", elementXML(t, request.Element()), "relay"))
	}

	if spConfig(peer).Key != nil {
		require.NoError(t, peer.SignLogoutRequest(context.Background(), request))
	}

	if binding == SOAPBinding {
		return soapLogoutPost(soapLogoutEnvelope(t, request.Element()))
	}

	return postLogoutBody([]byte(elementXML(t, request.Element())))
}

func receiveLogoutRequest(t *testing.T, test *IdentityProviderTest, r *http.Request, endSessions func(*LogoutRequest) error) (*httptest.ResponseRecorder, bool, error) {
	t.Helper()

	if endSessions == nil {
		endSessions = func(*LogoutRequest) error { return nil }
	}

	called := false
	w := httptest.NewRecorder()
	answered, err := test.SP.HandleLogoutRequest(w, r, func(request *LogoutRequest) error {
		called = true

		return endSessions(request)
	})
	assert.Equal(t, err == nil || errors.Is(err, ErrServerError), called)

	return w, answered, err
}

func answeredLogoutResponse(t *testing.T, test *IdentityProviderTest, binding string, w *httptest.ResponseRecorder) LogoutResponse {
	t.Helper()

	if binding == SOAPBinding {
		return *soapLogoutResponse(t, w)
	}

	if w.Code == http.StatusFound {
		location, response := redirectedLogoutResponse(t, w)
		assert.Equal(t, "relay", location.Query().Get("RelayState"))

		keys, err := serviceProviderSigningKeys(test.SP.Metadata(context.Background()))
		require.NoError(t, err)
		require.NoError(t, sigverify.VerifyRedirect(location.RawQuery, "SAMLResponse", keys, anySignaturePolicy))

		return response
	}

	fields := formFields(w.Body.String())
	assert.Equal(t, "relay", fields["RelayState"])

	buf, err := base64.StdEncoding.DecodeString(fields["SAMLResponse"])
	require.NoError(t, err)

	root, err := rootElement(buf)
	require.NoError(t, err)

	keys, err := serviceProviderSigningKeys(test.SP.Metadata(context.Background()))
	require.NoError(t, err)
	verified, err := sigverify.VerifyEnveloped(root, keys, anySignaturePolicy)
	require.NoError(t, err)

	var response LogoutResponse

	require.NoError(t, unmarshalElement(verified, &response))

	return response
}

func sentLogoutMessage(t *testing.T, binding string, w *httptest.ResponseRecorder) *http.Request {
	t.Helper()

	location := sentLogoutRequest(t, w)
	if binding == HTTPRedirectBinding {
		return httptest.NewRequest(http.MethodGet, location.String(), nil)
	}

	r := httptest.NewRequest(http.MethodPost, location.Scheme+"://"+location.Host+location.Path, bytes.NewBufferString(location.RawQuery))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return r
}

func deliveredLogoutResponse(binding string, w *httptest.ResponseRecorder) *http.Request {
	if binding == HTTPRedirectBinding {
		return httptest.NewRequest(http.MethodGet, w.Header().Get("Location"), nil)
	}

	return postForm(logoutTestSLOURL, formValues(w.Body.String()))
}
