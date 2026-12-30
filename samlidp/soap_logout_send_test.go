// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/samlsp"
)

func TestSendSOAPLogoutRequestSuccess(t *testing.T) {
	f, _, recorder := newSOAPLogoutFixture(t, nil)

	state := f.sendToB(t)
	assert.Equal(t, state.Participants[0].Outcome, saml.LogoutOutcomeSuccess)
	assert.Equal(t, state.Participants[0].Reason, "")

	received := recorder.Received()
	require.Len(t, received, 1)
	assert.Equal(t, received[0].SOAPAction, `"`+samlcore.SoapActionSAML+`"`)

	mediaType, _, err := mime.ParseMediaType(received[0].ContentType)
	require.NoError(t, err)
	assert.Equal(t, mediaType, "text/xml")

	request := received[0].Request
	require.NotNil(t, request)
	require.NotNil(t, request.NameID)
	assert.Equal(t, request.NameID.Value, "alice")
	assert.Equal(t, request.SessionIndexes, []saml.SessionIndex{{Value: "index-one"}})
	assert.Equal(t, request.Destination, spConfig(f.b).SloURL.String())
	require.NotNil(t, request.NotOnOrAfter)
	assert.True(t, request.NotOnOrAfter.Equal(state.ExpireTime))
	require.NotNil(t, request.Issuer)
	assert.Equal(t, request.Issuer.Value, f.test.Config().MetadataURL.String())
}

func TestSendSOAPLogoutRequestUnsignedResponseAccepted(t *testing.T) {
	f, _, _ := newSOAPLogoutFixture(t, nil)
	spConfig(f.b).SignatureMethod = ""
	spConfig(f.b).SendUnsignedAuthnRequests = true

	state := f.sendToB(t)
	assert.Equal(t, state.Participants[0].Outcome, saml.LogoutOutcomeSuccess)
	assert.Equal(t, state.Participants[0].Reason, "")
}

func TestSendSOAPLogoutRequestOverHTTP(t *testing.T) {
	testCases := []struct {
		name     string
		unsigned bool
		expected saml.LogoutOutcome
	}{
		{"ShouldRefuseUnsignedResponse", true, saml.LogoutOutcomeFailed},
		{"ShouldAcceptSignedResponse", false, saml.LogoutOutcomeSuccess},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f, server, recorder := newSOAPLogoutFixture(t, nil)
			serveLoopbackHTTP(t, f.b, server)
			f.test.Config().AllowInsecureServiceProviderEndpoints = true

			if tc.unsigned {
				spConfig(f.b).SignatureMethod = ""
				spConfig(f.b).SendUnsignedAuthnRequests = true
			}

			state := f.sendToB(t)
			assert.Len(t, recorder.Received(), 1)
			assert.Equal(t, state.Participants[0].Outcome, tc.expected)

			if tc.expected == saml.LogoutOutcomeFailed {
				assert.Contains(t, state.Participants[0].Reason, "response is not signed")
			}
		})
	}
}

func TestBackChannelLogoutOutlivesCancelledRequest(t *testing.T) {
	f, _, recorder := newSOAPLogoutFixture(t, nil)

	state := newLogoutState(context.Background(), &f.test.IDP, f.provider.participants[f.session.ID], spConfig(f.a).MetadataURL.String())
	require.Len(t, state.Participants, 1)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	r := httptest.NewRequestWithContext(ctx, http.MethodPost, soapLogoutTestURL, nil)
	f.test.IDP.backChannelLogout(r, state)

	assert.Len(t, recorder.Received(), 1)
	assert.Equal(t, state.Participants[0].Outcome, saml.LogoutOutcomeSuccess)
	assert.Equal(t, state.Participants[0].Reason, "")
}

func TestSendSOAPLogoutRequestIgnoresDestination(t *testing.T) {
	f, _, _ := newSOAPLogoutFixture(t, func(_ http.ResponseWriter, _ *saml.LogoutRequest, response *saml.LogoutResponse) bool {
		response.Destination = "https://elsewhere.example.com/slo"

		return true
	})

	state := f.sendToB(t)
	assert.Equal(t, state.Participants[0].Outcome, saml.LogoutOutcomeSuccess)
	assert.Equal(t, state.Participants[0].Reason, "")
}

func TestSendSOAPLogoutRequestStatus(t *testing.T) {
	testCases := []struct {
		name     string
		have     saml.StatusCode
		expected string
	}{
		{"ShouldFailResponder", saml.StatusCode{Value: saml.StatusResponder}, saml.StatusResponder},
		{"ShouldFailPartialLogout", saml.StatusCode{Value: saml.StatusSuccess, StatusCode: &saml.StatusCode{Value: saml.StatusPartialLogout}}, saml.StatusPartialLogout},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f, _, _ := newSOAPLogoutFixture(t, func(_ http.ResponseWriter, _ *saml.LogoutRequest, response *saml.LogoutResponse) bool {
				response.Status.StatusCode = tc.have

				return true
			})

			state := f.sendToB(t)
			assert.Equal(t, state.Participants[0].Outcome, saml.LogoutOutcomeFailed)
			assert.Equal(t, state.Participants[0].Reason, tc.expected)
		})
	}
}

func TestSendSOAPLogoutRequestFails(t *testing.T) {
	testCases := []struct {
		name        string
		expected    string
		haveHandler soapLogoutSPHandler
		haveSetup   func(t *testing.T, f *propagationFixture, server *httptest.Server)
		haveCheck   func(t *testing.T, received []soapLogoutSPReceived)
	}{
		{
			name:     "ShouldFailOnTimeout",
			expected: "Client.Timeout exceeded",
			haveHandler: func(http.ResponseWriter, *saml.LogoutRequest, *saml.LogoutResponse) bool {
				time.Sleep(200 * time.Millisecond)

				return true
			},
			haveSetup: func(_ *testing.T, f *propagationFixture, server *httptest.Server) {
				f.test.Config().HTTPClient = &http.Client{Transport: server.Client().Transport, Timeout: 50 * time.Millisecond}
			},
		},
		{
			name:     "ShouldFailOnRedirect",
			expected: "HTTP status 302",
			haveHandler: func(w http.ResponseWriter, _ *saml.LogoutRequest, _ *saml.LogoutResponse) bool {
				w.Header().Set("Location", "/other")
				w.WriteHeader(http.StatusFound)

				return false
			},
			haveCheck: func(t *testing.T, received []soapLogoutSPReceived) {
				require.Len(t, received, 1)
				assert.Equal(t, received[0].Path, "/saml2/slo")
			},
		},
		{
			name:     "ShouldFailOnNon200",
			expected: "HTTP status 500",
			haveHandler: func(w http.ResponseWriter, _ *saml.LogoutRequest, _ *saml.LogoutResponse) bool {
				samlcore.WriteSOAPFault(w, &samlcore.SoapFault{Code: "Server", String: samlcore.SoapFaultStringProcessing})

				return false
			},
		},
		{
			name:     "ShouldFailOnOversizedResponse",
			expected: "larger than 65536 bytes",
			haveHandler: func(w http.ResponseWriter, _ *saml.LogoutRequest, response *saml.LogoutResponse) bool {
				w.Header().Set("Content-Type", "text/xml")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, soapTestEnvelope("", strings.Repeat(" ", samlcore.SoapMaxMessageSize)+`<samlp:LogoutResponse xmlns:samlp="`+soapTestProtocolNS+`" InResponseTo="`+response.InResponseTo+`"/>`))

				return false
			},
		},
		{
			name:     "ShouldFailOnFaultWithStatus200",
			expected: "SOAP Fault",
			haveHandler: func(w http.ResponseWriter, _ *saml.LogoutRequest, _ *saml.LogoutResponse) bool {
				w.Header().Set("Content-Type", "text/xml")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, soapTestEnvelope("", `<soapenv:Fault><faultcode>soapenv:Server</faultcode><faultstring>failed</faultstring></soapenv:Fault>`))

				return false
			},
		},
		{
			name:     "ShouldFailOnResponseNotAnEnvelope",
			expected: "not a SOAP 1.1 Envelope",
			haveHandler: func(w http.ResponseWriter, _ *saml.LogoutRequest, response *saml.LogoutResponse) bool {
				w.Header().Set("Content-Type", "text/xml")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `<samlp:LogoutResponse xmlns:samlp="`+soapTestProtocolNS+`" Version="2.0" InResponseTo="`+response.InResponseTo+`"/>`)

				return false
			},
		},
		{
			name:     "ShouldFailOnWrongInResponseTo",
			expected: "not to the outstanding logout request",
			haveHandler: func(_ http.ResponseWriter, _ *saml.LogoutRequest, response *saml.LogoutResponse) bool {
				response.InResponseTo = "id-other"

				return true
			},
		},
		{
			name:     "ShouldFailOnWrongIssuer",
			expected: "not from the service provider",
			haveSetup: func(_ *testing.T, f *propagationFixture, _ *httptest.Server) {
				spConfig(f.b).EntityID = spConfig(f.a).MetadataURL.String()
			},
		},
		{
			name:     "ShouldFailOnBadSignature",
			expected: "invalid response signature",
			haveSetup: func(t *testing.T, f *propagationFixture, _ *httptest.Server) {
				spConfig(f.b).Key, _ = propagationServiceProviderKey(t)
			},
		},
		{
			name:     "ShouldFailOnConnectionRefused",
			expected: "connection refused",
			haveSetup: func(_ *testing.T, _ *propagationFixture, server *httptest.Server) {
				server.Close()
			},
			haveCheck: func(t *testing.T, received []soapLogoutSPReceived) {
				assert.Len(t, received, 0)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f, server, recorder := newSOAPLogoutFixture(t, tc.haveHandler)

			endpoint, err := f.test.IDP.logoutRequestEndpoint(context.Background(), f.b.Metadata(context.Background()), backChannelLogoutBindings...)
			require.NoError(t, err)

			if tc.haveSetup != nil {
				tc.haveSetup(t, f, server)
			}

			state := newLogoutState(context.Background(), &f.test.IDP, f.provider.participants[f.session.ID], spConfig(f.a).MetadataURL.String())
			require.Len(t, state.Participants, 1)

			r := httptest.NewRequest(http.MethodGet, "/logout", nil)

			f.test.IDP.sendSOAPLogoutRequests(r, state, []*soapLogoutExchange{{participant: 0, request: r, metadata: f.b.Metadata(context.Background()), endpoint: endpoint}})

			assert.Equal(t, state.Participants[0].Outcome, saml.LogoutOutcomeFailed)
			assert.Contains(t, state.Participants[0].Reason, tc.expected)
			assert.Equal(t, outstandingIndex(state), -1)
			assert.Equal(t, outstandingRequestID(state), "")

			if tc.haveCheck != nil {
				tc.haveCheck(t, recorder.Received())
			}
		})
	}
}

func TestHTTPClientDefault(t *testing.T) {
	client := (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}).httpClient(context.Background())
	assert.Same(t, saml.PublicTransport(), client.Transport)
	assert.Equal(t, client.Timeout, 10*time.Second)
	require.NotNil(t, client.CheckRedirect)
	assert.True(t, errors.Is(client.CheckRedirect(nil, nil), http.ErrUseLastResponse))
}

func TestHTTPClientSet(t *testing.T) {
	t.Run("ShouldNotFollowRedirectsAndDefaultTheTimeout", func(t *testing.T) {
		transport := &http.Transport{}
		set := &http.Client{Transport: transport}

		client := (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, HTTPClient: set}}).httpClient(context.Background())
		assert.True(t, client != set)
		assert.True(t, client.Transport == transport)
		assert.Equal(t, client.Timeout, 10*time.Second)
		require.NotNil(t, client.CheckRedirect)
		assert.True(t, errors.Is(client.CheckRedirect(nil, nil), http.ErrUseLastResponse))

		assert.True(t, set.CheckRedirect == nil, "the client that was set is not changed")
		assert.Equal(t, set.Timeout, time.Duration(0))
	})

	t.Run("ShouldKeepTheTimeout", func(t *testing.T) {
		set := &http.Client{Timeout: 5 * time.Second}

		assert.Equal(t, (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, HTTPClient: set}}).httpClient(context.Background()).Timeout, 5*time.Second)
	})

	t.Run("ShouldNotFollowARedirect", func(t *testing.T) {
		var paths []string

		server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			paths = append(paths, r.URL.Path)
			http.Redirect(w, r, "/other", http.StatusFound)
		}))
		server.StartTLS()

		res, err := (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, HTTPClient: server.Client()}}).httpClient(context.Background()).Get(server.URL + "/slo")
		require.NoError(t, err)
		require.NoError(t, res.Body.Close())
		assert.Equal(t, res.StatusCode, http.StatusFound)
		assert.Equal(t, paths, []string{"/slo"})
	})
}

func TestLogoutRequestEndpointBindings(t *testing.T) {
	testCases := []struct {
		name     string
		bindings []string
		prefer   []string
		expected string
	}{
		{"ShouldPreferPostToSOAPOnFrontChannel", []string{saml.SOAPBinding, saml.HTTPPostBinding}, frontChannelLogoutBindings, saml.HTTPPostBinding},
		{"ShouldFallBackToSOAPOnFrontChannel", []string{saml.SOAPBinding}, frontChannelLogoutBindings, saml.SOAPBinding},
		{"ShouldNotPickPostOnBackChannel", []string{saml.HTTPPostBinding}, backChannelLogoutBindings, ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPropagationFixture(t)
			spConfig(f.b).LogoutBindings = tc.bindings

			endpoint, err := f.test.IDP.logoutRequestEndpoint(context.Background(), f.b.Metadata(context.Background()), tc.prefer...)

			if tc.expected == "" {
				assert.NotNil(t, err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, endpoint.Binding, tc.expected)
			assert.Equal(t, endpoint.Location, spConfig(f.b).SloURL.String())
		})
	}
}

func TestContinueLogoutSOAPParticipantInline(t *testing.T) {
	t.Run("ShouldLogOutSOAPParticipantAfterFrontChannel", func(t *testing.T) {
		f, _, recorder := newSOAPLogoutFixture(t, nil)

		w := f.startLogout(t)
		assert.Len(t, recorder.Received(), 0)

		w = serveSLO(f.test, respondAsSP(t, f.a, sentLogoutRequest(t, w)))
		assert.Equal(t, w.Code, http.StatusNoContent)
		assert.Len(t, recorder.Received(), 1)

		require.NotNil(t, f.provider.result)
		assert.Equal(t, participantOutcomes(f.provider.result.Participants), map[string]saml.LogoutOutcome{
			spConfig(f.a).MetadataURL.String(): saml.LogoutOutcomeSuccess,
			spConfig(f.b).MetadataURL.String(): saml.LogoutOutcomeSuccess,
		})
	})

	t.Run("ShouldLogOutSOAPParticipantBeforeRedirect", func(t *testing.T) {
		f, _, recorder := newSOAPLogoutFixture(t, nil)
		f.provider.participants[f.session.ID][1].IssueInstant = testNow().Add(-time.Second)

		w := f.startLogout(t)
		assert.Len(t, recorder.Received(), 1)
		assert.Nil(t, f.provider.result)

		w = serveSLO(f.test, respondAsSP(t, f.a, sentLogoutRequest(t, w)))
		assert.Equal(t, w.Code, http.StatusNoContent)
		assert.Len(t, recorder.Received(), 1)

		require.NotNil(t, f.provider.result)
		assert.Equal(t, participantOutcomes(f.provider.result.Participants), map[string]saml.LogoutOutcome{
			spConfig(f.a).MetadataURL.String(): saml.LogoutOutcomeSuccess,
			spConfig(f.b).MetadataURL.String(): saml.LogoutOutcomeSuccess,
		})
	})

	t.Run("ShouldFinishInStartLogoutWithOnlySOAPParticipants", func(t *testing.T) {
		f, _, recorder := newSOAPLogoutFixture(t, nil)
		f.provider.participants[f.session.ID] = f.provider.participants[f.session.ID][1:]

		w := f.startLogout(t)
		assert.Equal(t, w.Code, http.StatusNoContent)
		assert.Len(t, recorder.Received(), 1)

		require.NotNil(t, f.provider.result)
		assert.Equal(t, participantOutcomes(f.provider.result.Participants), map[string]saml.LogoutOutcome{
			spConfig(f.b).MetadataURL.String(): saml.LogoutOutcomeSuccess,
		})
		assert.Len(t, f.provider.states, 0)
	})
}

func TestContinueLogoutPrefersFrontChannel(t *testing.T) {
	f, _, recorder := newSOAPLogoutFixture(t, nil)
	spConfig(f.b).LogoutBindings = []string{saml.HTTPRedirectBinding, saml.SOAPBinding}
	f.provider.participants[f.session.ID] = f.provider.participants[f.session.ID][1:]

	w := f.startLogout(t)
	assert.Equal(t, w.Code, http.StatusFound)

	location := sentLogoutRequest(t, w)
	assert.Equal(t, location.Scheme+"://"+location.Host+location.Path, spConfig(f.b).SloURL.String())
	assert.Len(t, recorder.Received(), 0)
}

func TestSOAPLogoutLoopbackHTTPEndpoint(t *testing.T) {
	testCases := []struct {
		name     string
		insecure bool
		expected saml.LogoutOutcome
		received int
	}{
		{"ShouldSkipWithoutAllowInsecure", false, saml.LogoutOutcomeSkipped, 0},
		{"ShouldLogOutWithAllowInsecure", true, saml.LogoutOutcomeSuccess, 1},
	}

	for _, tc := range testCases {
		t.Run("BackChannel"+tc.name, func(t *testing.T) {
			f, server, recorder := newSOAPLogoutFixture(t, nil)
			serveLoopbackHTTP(t, f.b, server)
			f.test.Config().AllowInsecureServiceProviderEndpoints = tc.insecure

			state := newLogoutState(context.Background(), &f.test.IDP, f.provider.participants[f.session.ID], spConfig(f.a).MetadataURL.String())
			require.Len(t, state.Participants, 1)

			f.test.IDP.backChannelLogout(httptest.NewRequest(http.MethodPost, soapLogoutTestURL, nil), state)

			assert.Equal(t, state.Participants[0].Outcome, tc.expected)
			assert.Len(t, recorder.Received(), tc.received)

			if tc.expected == saml.LogoutOutcomeSkipped {
				assert.Contains(t, state.Participants[0].Reason, saml.ErrInsecureEndpoint.Error())
			}
		})

		t.Run("FrontChannel"+tc.name, func(t *testing.T) {
			f, server, recorder := newSOAPLogoutFixture(t, nil)
			serveLoopbackHTTP(t, f.b, server)
			f.test.Config().AllowInsecureServiceProviderEndpoints = tc.insecure
			f.provider.participants[f.session.ID] = f.provider.participants[f.session.ID][1:]

			w := f.startLogout(t)
			assert.Equal(t, w.Code, http.StatusNoContent)
			assert.Len(t, recorder.Received(), tc.received)

			require.NotNil(t, f.provider.result)
			assert.Equal(t, participantOutcomes(f.provider.result.Participants), map[string]saml.LogoutOutcome{
				spConfig(f.b).MetadataURL.String(): tc.expected,
			})
		})
	}
}

type soapLogoutSPReceived struct {
	Path        string
	SOAPAction  string
	ContentType string

	Request *saml.LogoutRequest

	Element *etree.Element
}

type soapLogoutSPRecorder struct {
	mu       sync.Mutex
	received []soapLogoutSPReceived
}

func (r *soapLogoutSPRecorder) add(received soapLogoutSPReceived) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.received = append(r.received, received)
}

func (r *soapLogoutSPRecorder) Received() []soapLogoutSPReceived {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]soapLogoutSPReceived(nil), r.received...)
}

type soapLogoutSPHandler func(w http.ResponseWriter, request *saml.LogoutRequest, response *saml.LogoutResponse) bool

func soapLogoutSP(t *testing.T, sp *samlsp.Provider, handler soapLogoutSPHandler) (*httptest.Server, *soapLogoutSPRecorder) {
	t.Helper()

	recorder := &soapLogoutSPRecorder{}

	server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received := soapLogoutSPReceived{
			Path:        r.URL.Path,
			SOAPAction:  r.Header.Get("SOAPAction"),
			ContentType: r.Header.Get("Content-Type"),
		}

		request, element, err := soapLogoutSPReadRequest(sp, r)
		received.Request, received.Element = request, element
		recorder.add(received)

		if err != nil {
			assert.NoError(t, err, "the service provider could not read the logout request")
			samlcore.WriteSOAPFault(w, &samlcore.SoapFault{Code: "Client", String: samlcore.SoapFaultStringEnvelope})

			return
		}

		response, err := sp.MakeLogoutResponse(context.Background(), "", request.ID)
		if err != nil {
			assert.NoError(t, err, "the service provider could not make the logout response")
			samlcore.WriteSOAPFault(w, &samlcore.SoapFault{Code: "Server", String: samlcore.SoapFaultStringProcessing})

			return
		}

		response.Signature = nil

		if handler != nil && !handler(w, request, response) {
			return
		}

		if spConfig(sp).SignatureMethod != "" {
			if err = sp.SignLogoutResponse(context.Background(), response); err != nil {
				assert.NoError(t, err, "the service provider could not sign the logout response")
				samlcore.WriteSOAPFault(w, &samlcore.SoapFault{Code: "Server", String: samlcore.SoapFaultStringProcessing})

				return
			}
		}

		assert.NoError(t, samlcore.WriteSOAPResponse(w, nil, response.Element()), "the service provider could not write the logout response")
	}))
	server.StartTLS()

	spConfig(sp).SloURL = mustParseURL(server.URL + "/saml2/slo")
	spConfig(sp).LogoutBindings = []string{saml.SOAPBinding}

	return server, recorder
}

func soapLogoutSPReadRequest(sp *samlsp.Provider, r *http.Request) (*saml.LogoutRequest, *etree.Element, error) {
	if r.Method != http.MethodPost {
		return nil, nil, errors.New("the method is not POST")
	}

	message, fault := samlcore.ReadSOAPRequest(r)
	if fault != nil {
		return nil, nil, errors.New(fault.String)
	}

	certificates, err := spIDPSigningCerts(context.Background(), sp)
	if err != nil {
		return nil, nil, err
	}

	verified, err := sigverify.VerifyEnveloped(message.Message, sigverify.CertificateKeys(certificates), anySignaturePolicy)
	if err != nil {
		return nil, nil, err
	}

	request := &saml.LogoutRequest{}

	if err = samlcore.UnmarshalElement(verified, request); err != nil {
		return nil, nil, err
	}

	return request, verified, nil
}

func newSOAPLogoutFixture(t *testing.T, handler soapLogoutSPHandler) (*propagationFixture, *httptest.Server, *soapLogoutSPRecorder) {
	t.Helper()

	f := newPropagationFixture(t)
	f.test.Config().Observer = logObserver(io.Discard)

	server, recorder := soapLogoutSP(t, f.b, handler)
	f.test.Config().HTTPClient = server.Client()

	return f, server, recorder
}

func (f *propagationFixture) sendToB(t *testing.T) *LogoutState {
	t.Helper()

	state := newLogoutState(context.Background(), &f.test.IDP, f.provider.participants[f.session.ID], spConfig(f.a).MetadataURL.String())
	require.Len(t, state.Participants, 1)

	endpoint, err := f.test.IDP.logoutRequestEndpoint(context.Background(), f.b.Metadata(context.Background()), backChannelLogoutBindings...)
	require.NoError(t, err)

	r := httptest.NewRequest(http.MethodGet, "/logout", nil)

	f.test.IDP.sendSOAPLogoutRequests(r, state, []*soapLogoutExchange{{participant: 0, request: r, metadata: f.b.Metadata(context.Background()), endpoint: endpoint}})

	assert.Equal(t, outstandingIndex(state), -1)
	assert.Equal(t, outstandingRequestID(state), "")

	return state
}

func serveLoopbackHTTP(t *testing.T, sp *samlsp.Provider, server *httptest.Server) {
	t.Helper()

	plain := httptest.NewTestServer(t, server.Config.Handler)
	plain.Start()

	require.True(t, strings.HasPrefix(plain.URL, "http://127.0.0.1:"))

	spConfig(sp).SloURL = mustParseURL(plain.URL + "/saml2/slo")
}
