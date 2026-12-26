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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestLogoutRequestsAreIssuedInTheContextOfEachParticipant(t *testing.T) {
	t.Run("front channel", func(t *testing.T) {
		f := newLogoutIdentityFixture(t, true)

		w := f.startLogout(t)
		location := sentLogoutRequest(t, w)
		assert.Equal(t, sentLogoutRequestIssuer(t, location), logoutIdentityA)

		w = serveSLO(f.test, respondAsSP(t, f.a, location))
		location = sentLogoutRequest(t, w)
		assert.Equal(t, sentLogoutRequestIssuer(t, location), logoutIdentityB)

		w = serveSLO(f.test, respondAsSP(t, f.b, location))
		assert.Equal(t, w.Code, http.StatusNoContent)

		require.NotNil(t, f.provider.result)
		assert.Equal(t, participantOutcomes(f.provider.result.Participants), map[string]saml.LogoutOutcome{
			spConfig(f.a).MetadataURL.String(): saml.LogoutOutcomeSuccess,
			spConfig(f.b).MetadataURL.String(): saml.LogoutOutcomeSuccess,
		})

		for _, participant := range f.provider.result.Participants {
			assert.Equal(t, participant.IdentityProviderEntityID, logoutIdentities[participant.ServiceProviderEntityID])
		}
	})

	t.Run("parallel", func(t *testing.T) {
		f := newLogoutIdentityFixture(t, true)
		handler := &recordingParallelLogoutHandler{}
		idpConfig(&f.test.IDP).ParallelLogoutHandler = handler

		f.startLogout(t)
		require.Len(t, handler.logouts, 1)
		require.Len(t, handler.logouts[0].Requests, 2)

		for _, request := range handler.logouts[0].Requests {
			assert.Equal(t, sentLogoutRequestIssuer(t, parallelLogoutLocation(t, request)), logoutIdentities[request.ServiceProviderEntityID])
		}
	})

	t.Run("back channel", func(t *testing.T) {
		f := newLogoutIdentityFixture(t, true)
		server, recorder := soapLogoutSP(t, f.b, nil)
		idpConfig(&f.test.IDP).HTTPClient = server.Client()
		f.provider.participants[f.session.ID] = f.provider.participants[f.session.ID][1:]

		w := f.startLogout(t)
		assert.Equal(t, w.Code, http.StatusNoContent)

		received := recorder.Received()
		require.Len(t, received, 1)
		require.NotNil(t, received[0].Request.Issuer)
		assert.Equal(t, received[0].Request.Issuer.Value, logoutIdentityB)

		require.NotNil(t, f.provider.result)
		assert.Equal(t, participantOutcomes(f.provider.result.Participants), map[string]saml.LogoutOutcome{
			spConfig(f.b).MetadataURL.String(): saml.LogoutOutcomeSuccess,
		})
	})

	t.Run("back channel started over SOAP", func(t *testing.T) {
		f := newLogoutIdentityFixture(t, true)
		server, recorder := soapLogoutSP(t, f.b, nil)
		idpConfig(&f.test.IDP).HTTPClient = server.Client()

		state := newLogoutState(context.Background(), &f.test.IDP, f.provider.participants[f.session.ID], spConfig(f.a).MetadataURL.String())
		f.test.IDP.backChannelLogout(httptest.NewRequest(http.MethodGet, "/logout", nil), state)

		received := recorder.Received()
		require.Len(t, received, 1)
		require.NotNil(t, received[0].Request.Issuer)
		assert.Equal(t, received[0].Request.Issuer.Value, logoutIdentityB)
		assert.Equal(t, state.Participants[0].Outcome, saml.LogoutOutcomeSuccess)
	})
}

func TestLogoutResponseToTheOriginIsIssuedInItsContext(t *testing.T) {
	f := newLogoutIdentityFixture(t, true)

	r, id := redirectLogoutRequest(t, f.a, nil)
	w := serveSLO(f.test, r.WithContext(context.WithValue(r.Context(), logoutIdentityKey{}, logoutIdentityA)))

	location := sentLogoutRequest(t, w)
	assert.Equal(t, sentLogoutRequestIssuer(t, location), logoutIdentityB)

	w = serveSLO(f.test, respondAsSP(t, f.b, location))

	_, response := redirectedLogoutResponse(t, w)
	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	require.NotNil(t, response.Issuer)
	assert.Equal(t, response.Issuer.Value, logoutIdentityA)
}

func TestLogoutResponseToTheOriginOfAnotherIdentityIsStillSent(t *testing.T) {
	f := newLogoutIdentityFixture(t, true)
	recorder := &saml.RecordingObserver{}
	idpConfig(&f.test.IDP).Observer = recorder

	r, id := redirectLogoutRequest(t, f.a, nil)
	w := serveSLO(f.test, r.WithContext(context.WithValue(r.Context(), logoutIdentityKey{}, logoutIdentityA)))
	location := sentLogoutRequest(t, w)

	idpConfig(&f.test.IDP).LogoutContext = func(ctx context.Context, serviceProviderEntityID, identityProviderEntityID string) context.Context {
		if serviceProviderEntityID == spConfig(f.a).MetadataURL.String() {
			return ctx
		}

		return context.WithValue(ctx, logoutIdentityKey{}, identityProviderEntityID)
	}

	w = serveSLO(f.test, respondAsSP(t, f.b, location))

	_, response := redirectedLogoutResponse(t, w)
	assert.Equal(t, response.InResponseTo, id)
	require.NotNil(t, response.Issuer)
	assert.Equal(t, response.Issuer.Value, f.test.Config().MetadataURL.String())

	event := auditEvent(t, recorder, saml.EventLogoutContext)
	assert.Equal(t, event.Outcome, saml.OutcomeWarning)
	assert.Contains(t, event.Err.Debug(), logoutIdentityA)
}

func TestLogoutSkipsAParticipantOfAnotherIdentity(t *testing.T) {
	t.Run("front channel", func(t *testing.T) {
		f := newLogoutIdentityFixture(t, false)
		f.provider.participants[f.session.ID][1].IdentityProviderEntityID = f.test.Config().MetadataURL.String()

		w := f.startLogout(t)
		location := sentLogoutRequest(t, w)
		assert.Equal(t, location.Host, spConfig(f.b).SloURL.Host)
		assert.Equal(t, sentLogoutRequestIssuer(t, location), f.test.Config().MetadataURL.String())

		w = serveSLO(f.test, respondAsSP(t, f.b, location))
		assert.Equal(t, w.Code, http.StatusNoContent)

		require.NotNil(t, f.provider.result)
		assert.Equal(t, participantOutcomes(f.provider.result.Participants), map[string]saml.LogoutOutcome{
			spConfig(f.a).MetadataURL.String(): saml.LogoutOutcomeSkipped,
			spConfig(f.b).MetadataURL.String(): saml.LogoutOutcomeSuccess,
		})
		assert.Contains(t, f.provider.result.Participants[0].Reason, logoutIdentityA)
	})

	t.Run("parallel", func(t *testing.T) {
		f := newLogoutIdentityFixture(t, false)
		handler := &recordingParallelLogoutHandler{}
		idpConfig(&f.test.IDP).ParallelLogoutHandler = handler

		w := f.startLogout(t)
		assert.Len(t, handler.logouts, 0)
		assert.Equal(t, w.Code, http.StatusNoContent)

		require.NotNil(t, f.provider.result)
		assert.Equal(t, participantOutcomes(f.provider.result.Participants), map[string]saml.LogoutOutcome{
			spConfig(f.a).MetadataURL.String(): saml.LogoutOutcomeSkipped,
			spConfig(f.b).MetadataURL.String(): saml.LogoutOutcomeSkipped,
		})
	})

	t.Run("back channel", func(t *testing.T) {
		f := newLogoutIdentityFixture(t, false)
		server, recorder := soapLogoutSP(t, f.b, nil)
		idpConfig(&f.test.IDP).HTTPClient = server.Client()

		state := newLogoutState(context.Background(), &f.test.IDP, f.provider.participants[f.session.ID], spConfig(f.a).MetadataURL.String())
		f.test.IDP.backChannelLogout(httptest.NewRequest(http.MethodGet, "/logout", nil), state)

		assert.Len(t, recorder.Received(), 0)
		assert.Equal(t, state.Participants[0].Outcome, saml.LogoutOutcomeSkipped)
		assert.Contains(t, state.Participants[0].Reason, logoutIdentityB)
	})

	t.Run("a participant recorded without an identity", func(t *testing.T) {
		f := newLogoutIdentityFixture(t, false)

		for i := range f.provider.participants[f.session.ID] {
			f.provider.participants[f.session.ID][i].IdentityProviderEntityID = ""
		}

		location := sentLogoutRequest(t, f.startLogout(t))
		assert.Equal(t, sentLogoutRequestIssuer(t, location), f.test.Config().MetadataURL.String())
	})
}

func TestLogoutResponseIsValidatedInTheContextOfItsParticipant(t *testing.T) {
	f := newLogoutIdentityFixture(t, true)

	location := sentLogoutRequest(t, f.startLogout(t))

	idpConfig(&f.test.IDP).LogoutContext = func(ctx context.Context, serviceProviderEntityID, identityProviderEntityID string) context.Context {
		if serviceProviderEntityID == spConfig(f.a).MetadataURL.String() {
			return ctx
		}

		return context.WithValue(ctx, logoutIdentityKey{}, identityProviderEntityID)
	}

	w := serveSLO(f.test, respondAsSP(t, f.a, location))

	location = sentLogoutRequest(t, w)
	assert.Equal(t, location.Host, spConfig(f.b).SloURL.Host)

	saved, err := f.provider.LoadLogoutState(context.Background(), location.Query().Get("RelayState"))
	require.NoError(t, err)
	assert.Equal(t, saved.Participants[0].Outcome, saml.LogoutOutcomeFailed)
	assert.Contains(t, saved.Participants[0].Reason, logoutIdentityA)
}

func TestSessionParticipantRecordsTheIdentityOfTheIdentityProvider(t *testing.T) {
	session := &saml.Session{ID: "session-one", NameID: "alice", Index: "index-one"}
	test, provider, capture := newParticipantTest(t, session)

	w := serveParticipantSSO(t, test, nil)
	require.Equal(t, w.Code, http.StatusOK, w.Body.String())

	participants := provider.participants()
	require.Len(t, participants, 1)
	assert.Equal(t, participants[0].IdentityProviderEntityID, test.Config().MetadataURL.String())
	require.NotNil(t, capture.assertion)
	assert.Equal(t, participants[0].IdentityProviderEntityID, capture.assertion.Issuer.Value)
}

func TestNewLogoutStateKeepsTheIdentityOfTheIdentityProvider(t *testing.T) {
	test, _ := logoutTestIDP(t)

	participants := []SessionParticipant{
		{ServiceProviderEntityID: "A", NameID: saml.NameID{Value: "alice"}, SessionIndex: "1", IdentityProviderEntityID: logoutIdentityA},
		{ServiceProviderEntityID: "A", NameID: saml.NameID{Value: "alice"}, SessionIndex: "2", IdentityProviderEntityID: logoutIdentityB},
		{ServiceProviderEntityID: "A", NameID: saml.NameID{Value: "alice"}, SessionIndex: "3", IdentityProviderEntityID: logoutIdentityA},
	}

	state := newLogoutState(context.Background(), &test.IDP, participants, "")
	require.Len(t, state.Participants, 2)
	assert.Equal(t, state.Participants[0].IdentityProviderEntityID, logoutIdentityA)
	assert.Equal(t, state.Participants[0].SessionIndexes, []string{"1", "3"})
	assert.Equal(t, state.Participants[1].IdentityProviderEntityID, logoutIdentityB)
	assert.Equal(t, state.Participants[1].SessionIndexes, []string{"2"})
}

func TestBackChannelLogoutIsSentInTheContextOfEachParticipant(t *testing.T) {
	t.Run("BackChannelLogout", func(t *testing.T) {
		f, recorder, lookups := newBackChannelLogoutIdentityFixture(t, true)

		state, err := f.test.IDP.BackChannelLogout(context.Background(), []*saml.Session{f.session})
		require.NoError(t, err)
		require.Len(t, state.Participants, 1)
		assert.Equal(t, saml.LogoutOutcomeSuccess, state.Participants[0].Outcome)
		assert.Equal(t, logoutIdentityB, state.Participants[0].IdentityProviderEntityID)

		received := recorder.Received()
		require.Len(t, received, 1)
		assert.Equal(t, logoutIdentityB, received[0].Request.Issuer.Value)

		assert.Equal(t, []string{logoutIdentityB + " " + logoutIdentityLogoutURLB}, lookups.requests)
	})

	t.Run("BackChannelLogout with a logout context that does not keep the values of its own", func(t *testing.T) {
		f, recorder, lookups := newBackChannelLogoutIdentityFixture(t, true)
		idpConfig(&f.test.IDP).LogoutContext = func(_ context.Context, _, identityProviderEntityID string) context.Context {
			return context.WithValue(context.Background(), logoutIdentityKey{}, identityProviderEntityID)
		}

		state, err := f.test.IDP.BackChannelLogout(context.Background(), []*saml.Session{f.session})
		require.NoError(t, err)
		require.Len(t, state.Participants, 1)
		assert.Equal(t, saml.LogoutOutcomeSuccess, state.Participants[0].Outcome)
		assert.Len(t, recorder.Received(), 1)

		assert.Equal(t, []string{logoutIdentityB + " " + logoutIdentityLogoutURLB}, lookups.requests)
	})

	t.Run("BackChannelLogoutParticipant", func(t *testing.T) {
		f, recorder, lookups := newBackChannelLogoutIdentityFixture(t, true)

		participant := f.test.IDP.BackChannelLogoutParticipant(context.Background(), backChannelLogoutIdentityParticipant(f))
		assert.Equal(t, saml.LogoutOutcomeSuccess, participant.Outcome)

		received := recorder.Received()
		require.Len(t, received, 1)
		assert.Equal(t, logoutIdentityB, received[0].Request.Issuer.Value)

		assert.Equal(t, []string{logoutIdentityB + " " + logoutIdentityLogoutURLB}, lookups.requests)
	})

	t.Run("BackChannelLogoutParticipant of another identity", func(t *testing.T) {
		f, recorder, _ := newBackChannelLogoutIdentityFixture(t, false)

		participant := f.test.IDP.BackChannelLogoutParticipant(context.Background(), backChannelLogoutIdentityParticipant(f))
		assert.Equal(t, saml.LogoutOutcomeSkipped, participant.Outcome)
		assert.Contains(t, participant.Reason, logoutIdentityB)
		assert.Len(t, recorder.Received(), 0)
	})
}

func TestParallelLogoutPolicyAndRefusedParticipantsUseTheContextOfEachParticipant(t *testing.T) {
	f := newLogoutIdentityFixture(t, true)
	handler := &recordingParallelLogoutHandler{}
	idpConfig(&f.test.IDP).ParallelLogoutHandler = handler

	asked := map[string]any{}

	idpConfig(&f.test.IDP).ParallelLogoutPolicy = func(ctx context.Context, participant *LogoutParticipant, _ *saml.EntityDescriptor) bool {
		asked[participant.ServiceProviderEntityID] = ctx.Value(logoutIdentityKey{})

		return participant.ServiceProviderEntityID != spConfig(f.b).MetadataURL.String()
	}

	f.startLogout(t)
	assert.Equal(t, map[string]any{
		spConfig(f.a).MetadataURL.String(): logoutIdentityA,
		spConfig(f.b).MetadataURL.String(): logoutIdentityB,
	}, asked)

	require.Len(t, handler.logouts, 1)
	logout := handler.logouts[0]
	require.Len(t, logout.Requests, 1)
	assert.Equal(t, logoutIdentityA, sentLogoutRequestIssuer(t, parallelLogoutLocation(t, logout.Requests[0])))

	serveSLO(f.test, respondAsSP(t, f.a, parallelLogoutLocation(t, logout.Requests[0])))

	w := httptest.NewRecorder()
	require.NoError(t, f.test.IDP.FinishParallelLogout(w, httptest.NewRequest(http.MethodGet, "/logout/done", nil), logout.StateID))

	location := sentLogoutRequest(t, w)
	assert.Equal(t, logoutIdentityB, sentLogoutRequestIssuer(t, location))

	w = serveSLO(f.test, respondAsSP(t, f.b, location))
	assert.Equal(t, http.StatusNoContent, w.Code)

	require.NotNil(t, f.provider.result)
	assert.Equal(t, map[string]saml.LogoutOutcome{
		spConfig(f.a).MetadataURL.String(): saml.LogoutOutcomeSuccess,
		spConfig(f.b).MetadataURL.String(): saml.LogoutOutcomeSuccess,
	}, participantOutcomes(f.provider.result.Participants))
}

func TestParallelLogoutPolicyIsTheOneOfTheContextOfEachParticipant(t *testing.T) {
	f := newLogoutIdentityFixture(t, true)
	handler := &recordingParallelLogoutHandler{}
	idpConfig(&f.test.IDP).ParallelLogoutHandler = handler
	f.test.IDP.Config.(*logoutIdentityConfig).parallelLogoutPolicies = map[string]ParallelLogoutPolicy{
		logoutIdentityB: func(context.Context, *LogoutParticipant, *saml.EntityDescriptor) bool { return false },
	}

	f.startLogout(t)

	require.Len(t, handler.logouts, 1)
	logout := handler.logouts[0]
	require.Len(t, logout.Requests, 1)
	assert.Equal(t, logoutIdentityA, sentLogoutRequestIssuer(t, parallelLogoutLocation(t, logout.Requests[0])))
}

func TestMessageFormWriterWritesTheLogoutRequestInTheContextOfTheParticipant(t *testing.T) {
	f := newLogoutIdentityFixture(t, true)
	spConfig(f.a).LogoutBindings = []string{saml.HTTPPostBinding}

	var (
		identities []any
		issuers    []string
	)

	idpConfig(&f.test.IDP).MessageFormWriter = func(w http.ResponseWriter, r *http.Request, form saml.MessageForm) error {
		identities = append(identities, r.Context().Value(logoutIdentityKey{}))

		location, err := url.Parse(form.URL)
		require.NoError(t, err)

		location.RawQuery = url.Values{"SAMLRequest": {form.Message}}.Encode()
		issuers = append(issuers, sentLogoutRequestIssuer(t, location))

		return writeTestMessageForm(w, form, "")
	}

	w := f.startLogout(t)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, []any{logoutIdentityA}, identities)
	assert.Equal(t, []string{logoutIdentityA}, issuers)
}

type logoutIdentityKey struct{}

type logoutIdentityConfig struct {
	*Config
	logoutURLs             map[string]url.URL
	parallelLogoutPolicies map[string]ParallelLogoutPolicy
}

func (c *logoutIdentityConfig) GetEntityID(ctx context.Context) string {
	if identity, ok := ctx.Value(logoutIdentityKey{}).(string); ok {
		return identity
	}

	return c.Config.GetEntityID(ctx)
}

func (c *logoutIdentityConfig) GetLogoutURL(ctx context.Context) url.URL {
	if identity, ok := ctx.Value(logoutIdentityKey{}).(string); ok {
		if logoutURL, ok := c.logoutURLs[identity]; ok {
			return logoutURL
		}
	}

	return c.Config.GetLogoutURL(ctx)
}

func (c *logoutIdentityConfig) GetParallelLogoutPolicy(ctx context.Context) ParallelLogoutPolicy {
	if identity, ok := ctx.Value(logoutIdentityKey{}).(string); ok {
		if policy, ok := c.parallelLogoutPolicies[identity]; ok {
			return policy
		}
	}

	return c.Config.GetParallelLogoutPolicy(ctx)
}

type logoutIdentityLookups struct {
	*nameIDManagementProvider
	requests []string
}

func (p *logoutIdentityLookups) SPProvidedID(ctx context.Context, r *http.Request, idp *Provider, serviceProviderEntityID string, nameID *saml.NameID) (string, error) {
	identity, _ := r.Context().Value(logoutIdentityKey{}).(string)
	p.requests = append(p.requests, identity+" "+r.URL.String())

	return p.nameIDManagementProvider.SPProvidedID(ctx, r, idp, serviceProviderEntityID, nameID)
}

func newLogoutIdentityFixture(t *testing.T, derive bool) *propagationFixture {
	t.Helper()

	f := newPropagationFixture(t)
	f.test.IDP.Config = &logoutIdentityConfig{Config: f.test.Config()}

	if derive {
		idpConfig(&f.test.IDP).LogoutContext = func(ctx context.Context, _, identityProviderEntityID string) context.Context {
			return context.WithValue(ctx, logoutIdentityKey{}, identityProviderEntityID)
		}
	}

	for i := range f.provider.participants[f.session.ID] {
		participant := &f.provider.participants[f.session.ID][i]
		participant.IdentityProviderEntityID = logoutIdentities[participant.ServiceProviderEntityID]
	}

	return f
}

func newBackChannelLogoutIdentityFixture(t *testing.T, derive bool) (*propagationFixture, *soapLogoutSPRecorder, *logoutIdentityLookups) {
	t.Helper()

	f := newLogoutIdentityFixture(t, derive)
	f.test.IDP.Config.(*logoutIdentityConfig).logoutURLs = map[string]url.URL{logoutIdentityB: mustParseURL(logoutIdentityLogoutURLB)}

	server, recorder := soapLogoutSP(t, f.b, nil)
	idpConfig(&f.test.IDP).HTTPClient = server.Client()
	f.provider.participants[f.session.ID] = f.provider.participants[f.session.ID][1:]

	lookups := &logoutIdentityLookups{nameIDManagementProvider: &nameIDManagementProvider{}}
	idpConfig(&f.test.IDP).NameIDProvider = lookups

	return f, recorder, lookups
}

func backChannelLogoutIdentityParticipant(f *propagationFixture) LogoutParticipant {
	participant := f.provider.participants[f.session.ID][0]

	return LogoutParticipant{
		ServiceProviderEntityID:  participant.ServiceProviderEntityID,
		NameID:                   participant.NameID,
		SessionIndexes:           []string{participant.SessionIndex},
		IdentityProviderEntityID: participant.IdentityProviderEntityID,
	}
}

func sentLogoutRequestIssuer(t *testing.T, location *url.URL) string {
	t.Helper()

	buf, err := base64.StdEncoding.DecodeString(location.Query().Get("SAMLRequest"))
	require.NoError(t, err)

	if location.Query().Has("SigAlg") {
		buf, err = io.ReadAll(flate.NewReader(bytes.NewReader(buf)))
		require.NoError(t, err)
	}

	var request saml.LogoutRequest
	require.NoError(t, xml.Unmarshal(buf, &request))
	require.NotNil(t, request.Issuer)

	return request.Issuer.Value
}
