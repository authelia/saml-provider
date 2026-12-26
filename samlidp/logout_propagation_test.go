// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/sigverify"
)

func TestContinueLogoutRedirect(t *testing.T) {
	test, _ := logoutTestIDP(t)
	provider := &memoryLogoutStateProvider{}
	state := propagationState(spConfig(&test.SP).MetadataURL.String())

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/logout", nil)
	require.NoError(t, test.IDP.continueLogout(w, r, provider, state))
	require.Equal(t, w.Code, http.StatusFound)

	location, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, location.Host, "sp.example.com")
	assert.Equal(t, location.Path, "/saml2/slo")
	assert.Equal(t, location.Query().Get("RelayState"), state.ID)
	assert.True(t, location.Query().Get("SigAlg") != "")
	assert.True(t, location.Query().Get("Signature") != "")
	require.NoError(t, sigverify.VerifyRedirect(location.RawQuery, "SAMLRequest", sigverify.CertificateKeys([]*x509.Certificate{test.Config().SigningKeys[0].Certificate}), anySignaturePolicy))
	assert.Equal(t, w.Header().Get("Cache-Control"), "no-cache, no-store")

	compressed, err := base64.StdEncoding.DecodeString(location.Query().Get("SAMLRequest"))
	require.NoError(t, err)
	buf, err := io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
	require.NoError(t, err)

	var request saml.LogoutRequest
	require.NoError(t, xml.Unmarshal(buf, &request))
	assert.Equal(t, request.NameID.Value, "alice")
	require.Len(t, request.SessionIndexes, 2)
	assert.Equal(t, request.SessionIndexes[0].Value, "index-one")
	assert.Equal(t, request.SessionIndexes[1].Value, "index-two")
	require.NotNil(t, request.NotOnOrAfter)
	assert.True(t, request.NotOnOrAfter.Equal(state.ExpireTime))
	assert.Equal(t, request.Destination, "https://sp.example.com/saml2/slo")
	assert.Equal(t, request.Issuer.Value, test.Config().MetadataURL.String())

	saved, err := provider.LoadLogoutState(r.Context(), state.ID)
	require.NoError(t, err)
	assert.Equal(t, outstandingIndex(saved), 0)
	assert.Equal(t, outstandingRequestID(saved), request.ID)
}

func TestContinueLogoutPost(t *testing.T) {
	test, _ := logoutTestIDP(t)
	spConfig(&test.SP).LogoutBindings = []string{saml.HTTPPostBinding}
	provider := &memoryLogoutStateProvider{}
	state := propagationState(spConfig(&test.SP).MetadataURL.String())

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/logout", nil)
	require.NoError(t, test.IDP.continueLogout(w, r, provider, state))
	require.Equal(t, w.Code, http.StatusOK)

	body := w.Body.String()
	assert.True(t, strings.Contains(body, `action="https://sp.example.com/saml2/slo"`), body)
	assert.True(t, strings.Contains(body, `name="RelayState" value="state-id"`), body)

	marker := `name="SAMLRequest" value="`
	start := strings.Index(body, marker)
	require.True(t, start >= 0, body)
	value, _, _ := strings.Cut(body[start+len(marker):], `"`)
	decoded, err := base64.StdEncoding.DecodeString(html.UnescapeString(value))
	require.NoError(t, err)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(decoded))

	children := doc.Root().ChildElements()
	assert.Equal(t, children[0].Tag, "Issuer")
	assert.Equal(t, children[1].Tag, "Signature")

	_, err = sigverify.VerifyEnveloped(doc.Root(), sigverify.CertificateKeys([]*x509.Certificate{test.Config().SigningKeys[0].Certificate}), anySignaturePolicy)
	require.NoError(t, err)

	saved, err := provider.LoadLogoutState(r.Context(), state.ID)
	require.NoError(t, err)
	assert.Equal(t, outstandingIndex(saved), 0)
	assert.True(t, outstandingRequestID(saved) != "")
}

func TestContinueLogoutSkipsUnknownServiceProvider(t *testing.T) {
	test, _ := logoutTestIDP(t)
	provider := &memoryLogoutStateProvider{}
	state := propagationState("https://unknown.example.com/metadata", spConfig(&test.SP).MetadataURL.String())

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/logout", nil)
	require.NoError(t, test.IDP.continueLogout(w, r, provider, state))
	require.Equal(t, w.Code, http.StatusFound)

	saved, err := provider.LoadLogoutState(r.Context(), state.ID)
	require.NoError(t, err)
	assert.Equal(t, saved.Participants[0].Outcome, saml.LogoutOutcomeSkipped)
	assert.True(t, saved.Participants[0].Reason != "")
	assert.Equal(t, saved.Participants[1].Outcome, saml.LogoutOutcomePending)
	assert.Equal(t, outstandingIndex(saved), 1)
}

func TestContinueLogoutSkipsInsecureEndpoint(t *testing.T) {
	test, _ := logoutTestIDP(t)
	metadata := test.SP.Metadata(context.Background())
	metadata.SPSSODescriptors[0].SingleLogoutServices = []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: "http://sp.example.com/slo"}}
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) { return metadata, nil },
	}

	provider := &memoryLogoutStateProvider{}
	state := propagationState(spConfig(&test.SP).MetadataURL.String())

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/logout", nil)
	require.NoError(t, test.IDP.continueLogout(w, r, provider, state))

	assert.Len(t, provider.deleted, 1)
	assert.Equal(t, state.Participants[0].Outcome, saml.LogoutOutcomeSkipped)
	assert.True(t, state.Participants[0].Reason != "")
}

func TestContinueLogoutNoPendingFinishes(t *testing.T) {
	test, _ := logoutTestIDP(t)
	provider := &memoryLogoutStateProvider{}
	state := propagationState(spConfig(&test.SP).MetadataURL.String())
	state.Participants[0].Outcome = saml.LogoutOutcomeSuccess

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/logout", nil)
	require.NoError(t, test.IDP.continueLogout(w, r, provider, state))
	require.Equal(t, provider.deleted, []string{state.ID})
}

func TestContinueLogoutSaveFailureFinishes(t *testing.T) {
	test, _ := logoutTestIDP(t)
	provider := &memoryLogoutStateProvider{saveErr: errors.New("boom")}
	state := propagationState(spConfig(&test.SP).MetadataURL.String(), spConfig(&test.SP).MetadataURL.String())
	state.SessionTerminated = true
	state.ReturnURL = "https://idp.example.com/done"

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/logout", nil)
	require.NoError(t, test.IDP.continueLogout(w, r, provider, state))
	assert.Equal(t, w.Code, http.StatusFound)
	assert.Equal(t, w.Header().Get("Location"), "https://idp.example.com/done")

	assert.Len(t, provider.deleted, 0)

	for _, participant := range state.Participants {
		assert.Equal(t, participant.Outcome, saml.LogoutOutcomeFailed)
		assert.Contains(t, participant.Reason, "boom")
	}

	assert.Equal(t, outstandingIndex(state), -1)
	assert.Equal(t, outstandingRequestID(state), "")
}

func TestContinueLogoutSigningFailureFinishes(t *testing.T) {
	test, _ := logoutTestIDP(t)
	test.Config().SigningKeys[0].Signer = nil
	provider := &memoryLogoutStateProvider{}
	state := propagationState(spConfig(&test.SP).MetadataURL.String())
	state.Participants = append(state.Participants, LogoutParticipant{ServiceProviderEntityID: "done", Outcome: saml.LogoutOutcomeSuccess})
	state.ReturnURL = "https://idp.example.com/done"

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/logout", nil)
	require.NoError(t, test.IDP.continueLogout(w, r, provider, state))
	assert.Equal(t, w.Code, http.StatusFound)
	assert.Equal(t, state.Participants[0].Outcome, saml.LogoutOutcomeFailed)
	assert.Contains(t, state.Participants[0].Reason, "cannot make the logout request")
	assert.Equal(t, state.Participants[1].Outcome, saml.LogoutOutcomeSuccess)
}

func TestFinishLogoutSaveFailureKeepsNewerState(t *testing.T) {
	test, _ := logoutTestIDP(t)

	newer := propagationState(spConfig(&test.SP).MetadataURL.String())
	newer.Revision, newer.Participants[0].RequestID = 5, "id-newer"
	provider := &memoryLogoutStateProvider{states: map[string]*LogoutState{newer.ID: newer}}

	stale := propagationState(spConfig(&test.SP).MetadataURL.String())
	stale.Revision = 4
	stale.Participants[0].Outcome = saml.LogoutOutcomeSuccess
	stale.ReturnURL = "https://idp.example.com/done"

	provider.saveErr = errors.New("boom")

	w := httptest.NewRecorder()
	require.NoError(t, test.IDP.continueLogout(w, httptest.NewRequest(http.MethodGet, "/logout", nil), provider, stale))
	assert.Equal(t, w.Code, http.StatusFound)
	assert.Len(t, provider.deleted, 0)
	require.NotNil(t, provider.states[newer.ID])
	assert.Equal(t, outstandingRequestID(provider.states[newer.ID]), "id-newer")
}

type memoryLogoutStateProvider struct {
	states  map[string]*LogoutState
	saveErr error
	deleted []string
}

func (p *memoryLogoutStateProvider) SaveLogoutState(_ context.Context, state *LogoutState) error {
	if p.saveErr != nil {
		return p.saveErr
	}

	if p.states == nil {
		p.states = map[string]*LogoutState{}
	}

	if stored, ok := p.states[state.ID]; (ok && stored.Revision+1 != state.Revision) || (!ok && state.Revision != 1) {
		return saml.ErrLogoutStateConflict
	}

	saved := *state
	saved.Participants = append([]LogoutParticipant(nil), state.Participants...)
	p.states[state.ID] = &saved

	return nil
}

func (p *memoryLogoutStateProvider) LoadLogoutState(_ context.Context, id string) (*LogoutState, error) {
	state, ok := p.states[id]
	if !ok {
		return nil, os.ErrNotExist
	}

	loaded := *state
	loaded.Participants = append([]LogoutParticipant(nil), state.Participants...)

	return &loaded, nil
}

func (p *memoryLogoutStateProvider) DeleteLogoutState(_ context.Context, id string) error {
	p.deleted = append(p.deleted, id)
	delete(p.states, id)

	return nil
}

func propagationState(entityIDs ...string) *LogoutState {
	state := &LogoutState{ID: "state-id", ExpireTime: testNow().Add(time.Minute)}

	for _, id := range entityIDs {
		state.Participants = append(state.Participants, LogoutParticipant{
			ServiceProviderEntityID: id,
			NameID:                  saml.NameID{Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", Value: "alice"},
			SessionIndexes:          []string{"index-one", "index-two"},
		})
	}

	return state
}
