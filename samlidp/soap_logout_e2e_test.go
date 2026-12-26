// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
)

func TestServeSOAPLogoutPropagatesToSOAPParticipant(t *testing.T) {
	f, recorder := newSOAPPropagationFixture(t, nil)

	response := f.serveSOAPLogoutFromA(t)
	assertLogoutStatus(t, response, saml.StatusSuccess, "")

	received := recorder.Received()
	require.Len(t, received, 1)
	require.NotNil(t, received[0].Request)
	require.NotNil(t, received[0].Request.NameID)
	assert.Equal(t, received[0].Request.NameID.Value, "alice")
	assert.Equal(t, received[0].Request.NameID.SPNameQualifier, spConfig(f.b).MetadataURL.String())
	assert.Equal(t, received[0].Request.SessionIndexes, []saml.SessionIndex{{Value: "index-one"}})

	assert.Equal(t, f.provider.calls, []string{"participants session-one", "terminate session-one", "logout B"})
	assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})
	assert.Len(t, f.provider.states, 0)
	assert.True(t, f.provider.result == nil, "the service provider is answered, not the result handler")
}

func TestServeSOAPLogoutSkipsFrontChannelParticipant(t *testing.T) {
	f, recorder := newSOAPPropagationFixture(t, nil)
	spConfig(f.b).LogoutBindings = []string{saml.HTTPRedirectBinding}

	response := f.serveSOAPLogoutFromA(t)
	assertLogoutStatus(t, response, saml.StatusSuccess, saml.StatusPartialLogout)

	assert.Len(t, recorder.Received(), 0)
	assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})
}

func TestServeSOAPLogoutParticipantFails(t *testing.T) {
	f, recorder := newSOAPPropagationFixture(t, func(_ http.ResponseWriter, _ *saml.LogoutRequest, response *saml.LogoutResponse) bool {
		response.Status.StatusCode = saml.StatusCode{Value: saml.StatusResponder}

		return true
	})

	response := f.serveSOAPLogoutFromA(t)
	assertLogoutStatus(t, response, saml.StatusSuccess, saml.StatusPartialLogout)

	assert.Len(t, recorder.Received(), 1)
	assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})
}

func TestServeSOAPLogoutWithoutLogoutStateProvider(t *testing.T) {
	f, recorder := newSOAPPropagationFixture(t, nil)
	useSessionProvider(&f.test.IDP, withoutLogoutState{f.provider, f.provider, f.provider})

	response := f.serveSOAPLogoutFromA(t)
	assertLogoutStatus(t, response, saml.StatusSuccess, "")

	assert.Len(t, recorder.Received(), 1)
	assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})
}

func TestServeSOAPLogoutParticipantsError(t *testing.T) {
	f, recorder := newSOAPPropagationFixture(t, nil)
	f.provider.participantsErr = errors.New("storage unavailable")

	response := f.serveSOAPLogoutFromA(t)
	assertLogoutStatus(t, response, saml.StatusSuccess, saml.StatusPartialLogout)

	assert.Len(t, recorder.Received(), 0)
	assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})
}

func TestServeSOAPLogoutTerminationFailsStillPropagates(t *testing.T) {
	f, recorder := newSOAPPropagationFixture(t, nil)
	f.provider.terminateErr = errors.New("session store down")

	response := f.serveSOAPLogoutFromA(t)
	assertLogoutStatus(t, response, saml.StatusResponder, "")

	assert.Len(t, recorder.Received(), 1)
	assert.Equal(t, f.provider.calls, []string{"participants session-one", "terminate session-one", "logout B"})
}

func TestServeSOAPLogoutPropagatesToEverySOAPParticipant(t *testing.T) {
	f, recorder := newSOAPPropagationFixture(t, nil)

	c := *cloneSP(f.b)
	spConfig(&c).MetadataURL = mustParseURL("https://sp-c.example.com/saml2/metadata")
	spConfig(&c).AcsURL = mustParseURL("https://sp-c.example.com/saml2/acs")
	spConfig(&c).Key, spConfig(&c).Certificate = propagationServiceProviderKey(t)

	_, recorderC := soapLogoutSP(t, &c, nil)

	f.test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			for _, sp := range []*samlsp.Provider{f.a, f.b, &c} {
				if serviceProviderID == spConfig(sp).MetadataURL.String() {
					return sp.Metadata(context.Background()), nil
				}
			}

			return nil, os.ErrNotExist
		},
	}

	participants := f.provider.participants[f.session.ID]
	require.Len(t, participants, 2)

	participantC := participants[1]
	participantC.ServiceProviderEntityID = spConfig(&c).MetadataURL.String()
	participantC.NameID.SPNameQualifier = spConfig(&c).MetadataURL.String()
	participantC.IssueInstant = participants[1].IssueInstant.Add(-time.Second / 2)
	f.provider.participants[f.session.ID] = append(participants, participantC)

	response := f.serveSOAPLogoutFromA(t)
	assertLogoutStatus(t, response, saml.StatusSuccess, "")

	assert.Equal(t, f.provider.calls, []string{"participants session-one", "terminate session-one", "logout B"})
	assert.Len(t, recorder.Received(), 1)

	receivedC := recorderC.Received()
	require.Len(t, receivedC, 1)
	require.NotNil(t, receivedC[0].Request)
	assert.Equal(t, receivedC[0].Request.Destination, spConfig(&c).SloURL.String())
	require.NotNil(t, receivedC[0].Request.NameID)
	assert.Equal(t, receivedC[0].Request.NameID.SPNameQualifier, spConfig(&c).MetadataURL.String())
}

func newSOAPPropagationFixture(t *testing.T, handler soapLogoutSPHandler) (*propagationFixture, *soapLogoutSPRecorder) {
	t.Helper()

	var f *propagationFixture

	f, _, recorder := newSOAPLogoutFixture(t, func(w http.ResponseWriter, request *saml.LogoutRequest, response *saml.LogoutResponse) bool {
		f.provider.calls = append(f.provider.calls, "logout B")

		return handler == nil || handler(w, request, response)
	})

	f.test.Config().SOAPLogoutURL = mustParseURL(soapLogoutTestURL)

	return f, recorder
}

func (f *propagationFixture) serveSOAPLogoutFromA(t *testing.T) *saml.LogoutResponse {
	t.Helper()

	r, id := soapLogoutRequest(t, f.a, nil)

	response := soapLogoutResponse(t, serveSOAPLogout(f.test, r))
	assert.Equal(t, response.InResponseTo, id)

	return response
}
