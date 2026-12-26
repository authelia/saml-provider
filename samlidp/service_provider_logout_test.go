// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/samlsp"
)

func TestSPAnswersLogoutStartedByTheIdentityProvider(t *testing.T) {
	for _, binding := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding, saml.HTTPPostSimpleSignBinding} {
		testCases := []struct {
			name     string
			expected error
			have     saml.LogoutOutcome
		}{
			{name: "SessionsEnded", have: saml.LogoutOutcomeSuccess},
			{name: "SessionsMayRemain", expected: errors.New("store unavailable"), have: saml.LogoutOutcomeFailed},
		}

		for _, tc := range testCases {
			t.Run(binding+"/"+tc.name, func(t *testing.T) {
				f := newPropagationFixture(t)
				spConfig(f.a).LogoutBindings, spConfig(f.a).SignatureMethod = []string{binding}, ""

				sent := sentLogoutMessage(t, binding, f.startLogout(t))

				var ended []*saml.LogoutRequest

				w := httptest.NewRecorder()
				answered, err := f.a.HandleLogoutRequest(w, sent, func(request *saml.LogoutRequest) error {
					ended = append(ended, request)

					return tc.expected
				})
				assert.True(t, answered)
				assert.ErrorIs(t, err, tc.expected)

				require.Len(t, ended, 1)
				assert.Equal(t, "alice", ended[0].NameID.Value)
				assert.Equal(t, []saml.SessionIndex{{Value: "index-one"}}, ended[0].SessionIndexes)

				w = serveSLO(f.test, deliveredLogoutResponse(binding, w))
				serveSLO(f.test, respondAsSP(t, f.b, sentLogoutRequest(t, w)))

				require.NotNil(t, f.provider.result)
				assert.Equal(t, map[string]saml.LogoutOutcome{
					spConfig(f.a).MetadataURL.String(): tc.have,
					spConfig(f.b).MetadataURL.String(): saml.LogoutOutcomeSuccess,
				}, participantOutcomes(f.provider.result.Participants))
			})
		}
	}
}

func TestSPAnswersLogoutOverSOAP(t *testing.T) {
	testCases := []struct {
		name            string
		expectedErr     error
		expectedOutcome saml.LogoutOutcome
	}{
		{name: "SessionsEnded", expectedOutcome: saml.LogoutOutcomeSuccess},
		{name: "SessionsMayRemain", expectedErr: errors.New("store unavailable"), expectedOutcome: saml.LogoutOutcomeFailed},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f, _, _ := newSOAPLogoutFixture(t, nil)
			spConfig(f.b).SignatureMethod = ""
			spConfig(f.b).SendUnsignedAuthnRequests = true

			var ended []*saml.LogoutRequest

			server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				answered, err := f.b.HandleLogoutRequest(w, r, func(request *saml.LogoutRequest) error {
					ended = append(ended, request)

					return tc.expectedErr
				})
				assert.True(t, answered)
				assert.ErrorIs(t, err, tc.expectedErr)
			}))
			server.StartTLS()

			spConfig(f.b).SloURL = mustParseURL(server.URL + "/saml2/slo")
			f.test.Config().HTTPClient = server.Client()

			assert.Equal(t, tc.expectedOutcome, f.sendToB(t).Participants[0].Outcome)
			require.Len(t, ended, 1)
			assert.Equal(t, "alice", ended[0].NameID.Value)
		})
	}
}

func TestSPRefusesLogoutRequest(t *testing.T) {
	other := func(t *testing.T, test *IdentityProviderTest, peer *samlsp.Provider) {
		t.Helper()

		sp := serviceProviderWithOtherKey(t, test)
		spConfig(peer).Key, spConfig(peer).Certificate = spConfig(&sp).Key, spConfig(&sp).Certificate
	}

	testCases := []struct {
		name     string
		peer     func(*testing.T, *IdentityProviderTest, *samlsp.Provider)
		mutate   func(*saml.LogoutRequest)
		expected *saml.StatusError
		trusted  bool
	}{
		{name: "Unsigned", peer: func(_ *testing.T, _ *IdentityProviderTest, peer *samlsp.Provider) { spConfig(peer).Key = nil }, expected: saml.ErrSignatureRequired},
		{name: "AnotherKey", peer: other, expected: saml.ErrInvalidSignature},
		{name: "AnotherIssuer", mutate: func(r *saml.LogoutRequest) { r.Issuer.Value = "https://other.example.com/" }, expected: saml.ErrMalformedRequest},
		{name: "NoIssuer", mutate: func(r *saml.LogoutRequest) { r.Issuer = nil }, expected: saml.ErrMalformedRequest},
		{name: "IssuerOfAnotherFormat", mutate: func(r *saml.LogoutRequest) { r.Issuer.Format = string(saml.EmailAddressNameIDFormat) }, expected: saml.ErrMalformedRequest},
		{name: "AnotherVersion", mutate: func(r *saml.LogoutRequest) { r.Version = "3.0" }, expected: saml.ErrRequestVersionTooHigh, trusted: true},
		{name: "Old", mutate: func(r *saml.LogoutRequest) { r.IssueInstant = saml.RelaxedTime{Time: r.IssueInstant.Add(-time.Hour)} }, expected: saml.ErrRequestNotCurrent, trusted: true},
		{name: "Expired", mutate: func(r *saml.LogoutRequest) {
			at := testNow().Add(-4 * time.Minute)
			r.NotOnOrAfter = &saml.RelaxedTime{Time: at}
		}, expected: saml.ErrRequestNotCurrent, trusted: true},
		{name: "AnotherDestination", mutate: func(r *saml.LogoutRequest) { r.Destination = "https://other.example.com/slo" }, expected: saml.ErrDestinationMismatch, trusted: true},
		{name: "NoNameID", mutate: func(r *saml.LogoutRequest) { r.NameID = nil }, expected: saml.ErrRequestDenied, trusted: true},
		{name: "EmptyNameID", mutate: func(r *saml.LogoutRequest) { r.NameID.Value = "" }, expected: saml.ErrRequestDenied, trusted: true},
	}

	for _, tc := range testCases {
		for _, binding := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding, saml.HTTPPostSimpleSignBinding, saml.SOAPBinding} {
			t.Run(tc.name+"/"+binding, func(t *testing.T) {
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

				if !tc.trusted && binding != saml.SOAPBinding {
					assert.False(t, answered)
					assert.Empty(t, w.Header())
					assert.Zero(t, w.Body.Len())

					return
				}

				require.True(t, answered)

				response := answeredLogoutResponse(t, test, binding, w)
				assert.Equal(t, tc.expected.TopLevelField, response.Status.StatusCode.Value)
				assert.NotEqual(t, saml.StatusSuccess, response.Status.StatusCode.Value)

				if !tc.trusted {
					assert.Nil(t, response.Status.StatusMessage)
				}
			})
		}
	}
}

func TestSPDecryptsTheNameIDOfALogoutRequest(t *testing.T) {
	f := newPropagationFixture(t)
	f.provider.participants[f.session.ID][0].NameIDEncrypted = true

	sent := sentLogoutMessage(t, saml.HTTPRedirectBinding, f.startLogout(t))

	message, _, _, err := samlcore.ReadRedirectRequest(sent.URL.RawQuery)
	require.NoError(t, err)
	require.Contains(t, string(message), "EncryptedID")

	other := *cloneSP(f.a)
	spConfig(&other).EncryptionKey, spConfig(&other).EncryptionCertificate = spConfig(f.b).Key, spConfig(f.b).Certificate
	spConfig(&other).Key, spConfig(&other).Certificate = spConfig(f.b).Key, spConfig(f.b).Certificate

	w := httptest.NewRecorder()
	answered, err := other.HandleLogoutRequest(w, sent.Clone(t.Context()), func(*saml.LogoutRequest) error {
		assert.Fail(t, "the sessions of an unknown principal were ended")

		return nil
	})
	assert.True(t, answered)
	assert.ErrorIs(t, err, saml.ErrUnknownPrincipal)

	var value string

	_, err = f.a.HandleLogoutRequest(httptest.NewRecorder(), sent, func(request *saml.LogoutRequest) error {
		value = request.NameID.Value

		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, "alice", value)
}

func TestSPAnswersSOAPThatIsNotALogoutRequest(t *testing.T) {
	test, peer := logoutReceiver(t)

	w, answered, err := receiveLogoutRequest(t, test, soapLogoutPost([]byte("<x/>")), nil)
	assert.True(t, answered)
	assert.ErrorIs(t, err, saml.ErrMalformedRequest)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Contains(t, w.Body.String(), "soapenv:Client")

	message, err := peer.MakeLogoutResponse(context.Background(), spConfig(&test.SP).SloURL.String(), "id-request")
	require.NoError(t, err)

	w, answered, err = receiveLogoutRequest(t, test, soapLogoutPost(soapLogoutEnvelope(t, message.Element())), nil)
	assert.True(t, answered)
	assert.ErrorIs(t, err, saml.ErrRequestUnsupported)

	response := answeredLogoutResponse(t, test, saml.SOAPBinding, w)
	assert.Equal(t, message.ID, response.InResponseTo)
	assertLogoutStatus(t, &response, saml.StatusRequester, saml.StatusRequestUnsupported)
}

func TestSigningALogoutMessageAgainReplacesItsSignature(t *testing.T) {
	test, _ := logoutReceiver(t)
	keys, err := serviceProviderSigningKeys(test.SP.Metadata(context.Background()))
	require.NoError(t, err)

	request, err := test.SP.MakeLogoutRequest(context.Background(), logoutTestSLOURL, "alice")
	require.NoError(t, err)

	request.NotOnOrAfter = &saml.RelaxedTime{Time: testNow()}
	require.NoError(t, test.SP.SignLogoutRequest(context.Background(), request))

	response, err := test.SP.MakeLogoutResponse(context.Background(), logoutTestSLOURL, "id-request")
	require.NoError(t, err)

	response.Status.StatusCode.Value = saml.StatusResponder
	require.NoError(t, test.SP.SignLogoutResponse(context.Background(), response))

	for _, el := range []*etree.Element{request.Element(), response.Element()} {
		root, err := samlcore.RootElement([]byte(elementXML(t, el)))
		require.NoError(t, err)

		_, err = sigverify.VerifyEnveloped(root, keys, anySignaturePolicy)
		assert.NoError(t, err)
	}
}

func logoutReceiver(t *testing.T) (*IdentityProviderTest, *samlsp.Provider) {
	t.Helper()

	test, _ := logoutTestIDP(t)
	spConfig(&test.SP).SignatureMethod = ""
	spConfig(&test.SP).SendUnsignedAuthnRequests = true

	return test, &samlsp.Provider{Store: &samlsp.Store{
		IDPMetadata: spStore(&test.SP).IDPMetadata,
	}, Config: &samlsp.Config{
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

func sendLogoutRequest(t *testing.T, peer *samlsp.Provider, binding string, request *saml.LogoutRequest) *http.Request {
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

func receiveLogoutRequest(t *testing.T, test *IdentityProviderTest, r *http.Request, endSessions func(*saml.LogoutRequest) error) (*httptest.ResponseRecorder, bool, error) { //nolint:unparam // The helper is as it is in the tests of package samlsp, which use all of it.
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

func answeredLogoutResponse(t *testing.T, test *IdentityProviderTest, binding string, w *httptest.ResponseRecorder) saml.LogoutResponse {
	t.Helper()

	if binding == saml.SOAPBinding {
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

	root, err := samlcore.RootElement(buf)
	require.NoError(t, err)

	keys, err := serviceProviderSigningKeys(test.SP.Metadata(context.Background()))
	require.NoError(t, err)
	verified, err := sigverify.VerifyEnveloped(root, keys, anySignaturePolicy)
	require.NoError(t, err)

	var response saml.LogoutResponse

	require.NoError(t, samlcore.UnmarshalElement(verified, &response))

	return response
}

func sentLogoutMessage(t *testing.T, binding string, w *httptest.ResponseRecorder) *http.Request {
	t.Helper()

	location := sentLogoutRequest(t, w)
	if binding == saml.HTTPRedirectBinding {
		return httptest.NewRequest(http.MethodGet, location.String(), nil)
	}

	r := httptest.NewRequest(http.MethodPost, location.Scheme+"://"+location.Host+location.Path, bytes.NewBufferString(location.RawQuery))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return r
}

func deliveredLogoutResponse(binding string, w *httptest.ResponseRecorder) *http.Request {
	if binding == saml.HTTPRedirectBinding {
		return httptest.NewRequest(http.MethodGet, w.Header().Get("Location"), nil)
	}

	return postForm(logoutTestSLOURL, formValues(w.Body.String()))
}
