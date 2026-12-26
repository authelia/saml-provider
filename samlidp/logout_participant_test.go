// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
)

func TestIdpLogoutRequestMatchesSessionRequiresParticipant(t *testing.T) {
	test := NewIdentityProviderTest(t)
	sp := test.SP.Metadata(context.Background())
	idpEntityID := test.IDP.Metadata(context.Background()).EntityID

	const other = "https://other-sp.example.com"

	email := func() *saml.NameID {
		return &saml.NameID{Format: string(saml.EmailAddressNameIDFormat), NameQualifier: idpEntityID, SPNameQualifier: sp.EntityID, Value: "alice@example.com"}
	}
	entity := &saml.NameID{Format: string(saml.EntityNameIDFormat), Value: "alice@example.com"}
	otherNameID := &saml.NameID{Format: string(saml.PersistentNameIDFormat), NameQualifier: idpEntityID, SPNameQualifier: other, Value: "p-" + other}

	participant := func(entityID string) SessionParticipant {
		return SessionParticipant{
			ServiceProviderEntityID: entityID,
			NameID:                  saml.NameID{Format: string(saml.PersistentNameIDFormat), NameQualifier: idpEntityID, SPNameQualifier: entityID, Value: "p-" + entityID},
			SessionIndex:            "i1",
		}
	}

	testCases := []struct {
		name              string
		haveNameID        *saml.NameID
		haveSessionFormat string
		haveIndexes       []saml.SessionIndex
		haveParticipants  []SessionParticipant
		haveValueOnly     bool
		expected          bool
	}{
		{name: "ParticipantWithTheSessionNameID", haveNameID: email(), haveParticipants: []SessionParticipant{participant(sp.EntityID)}, expected: true},
		{name: "ParticipantAmongOthers", haveNameID: email(), haveParticipants: []SessionParticipant{participant(other), participant(sp.EntityID)}, expected: true},
		{name: "ParticipantWithSessionIndex", haveNameID: email(), haveIndexes: []saml.SessionIndex{{Value: "i1"}}, haveParticipants: []SessionParticipant{participant(sp.EntityID)}, expected: true},
		{name: "ParticipantValueOnly", haveNameID: &saml.NameID{Value: "alice@example.com"}, haveParticipants: []SessionParticipant{participant(sp.EntityID)}, haveValueOnly: true, expected: true},
		{name: "NotAParticipant", haveNameID: email(), haveParticipants: []SessionParticipant{participant(other)}},
		{name: "NoParticipants", haveNameID: email()},
		{name: "NotAParticipantWithSessionIndex", haveNameID: email(), haveIndexes: []saml.SessionIndex{{Value: "i1"}}, haveParticipants: []SessionParticipant{participant(other)}},
		{name: "NotAParticipantValueOnly", haveNameID: &saml.NameID{Value: "alice@example.com"}, haveParticipants: []SessionParticipant{participant(other)}, haveValueOnly: true},
		{name: "NotAParticipantEntityFormat", haveNameID: entity, haveSessionFormat: string(saml.EntityNameIDFormat), haveParticipants: []SessionParticipant{participant(other)}},
		{name: "ParticipantEntityFormat", haveNameID: entity, haveSessionFormat: string(saml.EntityNameIDFormat), haveParticipants: []SessionParticipant{participant(sp.EntityID)}, expected: true},
		{name: "NameIDOfAnotherParticipant", haveNameID: otherNameID, haveParticipants: []SessionParticipant{participant(other)}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idp := *cloneIDP(&test.IDP)
			useSessionProvider(&idp, &fixedParticipantProvider{participants: tc.haveParticipants})
			idpConfig(&idp).LogoutNameIDValueOnly = tc.haveValueOnly

			format := tc.haveSessionFormat
			if format == "" {
				format = string(saml.EmailAddressNameIDFormat)
			}

			req := &LogoutRequest{IDP: &idp, serviceProviderMetadata: sp, Request: saml.LogoutRequest{NameID: tc.haveNameID, SessionIndexes: tc.haveIndexes}}
			err := req.MatchesSession(httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/slo", nil),
				&saml.Session{NameID: "alice@example.com", NameIDFormat: format, Index: "i1"})

			if tc.expected {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, saml.ErrNotSessionParticipant)
			}
		})
	}

	t.Run("WithoutServiceProviderMetadata", func(t *testing.T) {
		idp := *cloneIDP(&test.IDP)
		useSessionProvider(&idp, &fixedParticipantProvider{participants: []SessionParticipant{participant(sp.EntityID)}})
		idpConfig(&idp).LogoutNameIDValueOnly = true

		req := &LogoutRequest{IDP: &idp, Request: saml.LogoutRequest{NameID: &saml.NameID{Value: "alice@example.com"}}}
		require.NotNil(t, req.MatchesSession(nil, &saml.Session{NameID: "alice@example.com", NameIDFormat: string(saml.EmailAddressNameIDFormat)}))
	})

	t.Run("ParticipantsNotTracked", func(t *testing.T) {
		idp := *cloneIDP(&test.IDP)

		req := &LogoutRequest{IDP: &idp, serviceProviderMetadata: sp, Request: saml.LogoutRequest{NameID: email()}}
		require.NoError(t, req.MatchesSession(nil, &saml.Session{NameID: "alice@example.com", NameIDFormat: string(saml.EmailAddressNameIDFormat)}))
	})
}

func TestServeSLONonParticipantDoesNotEndSession(t *testing.T) {
	f := newPropagationFixture(t)
	c := newParticipantCheckFixture(t, f)

	r, id := redirectLogoutRequest(t, c, f.sessionEmailNameID(c))
	location, response := redirectedLogoutResponse(t, serveSLO(f.test, r))

	assert.Equal(t, location.Host, "sp-c.example.com")
	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	assert.Nil(t, response.Status.StatusCode.StatusCode)
	assert.NoError(t, c.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}))

	assert.Len(t, f.provider.terminated, 0)
	assert.NotContains(t, f.provider.calls, "participants session-one")
	assert.False(t, f.provider.closed[f.session.ID])
	assert.Len(t, f.provider.states, 0)
}

func TestServeSLOParticipantWithSessionNameIDEndsSession(t *testing.T) {
	f := newPropagationFixture(t)
	newParticipantCheckFixture(t, f)

	r, _ := redirectLogoutRequest(t, f.a, f.sessionEmailNameID(f.a))
	w := serveSLO(f.test, r)

	assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})

	sent := sentLogoutRequest(t, w)
	assert.Equal(t, sent.Host, "sp-b.example.com")
}

func TestServeSOAPLogoutNonParticipantDoesNotEndSession(t *testing.T) {
	f, recorder := newSOAPPropagationFixture(t, nil)
	c := newParticipantCheckFixture(t, f)

	r, id := soapLogoutRequest(t, c, f.sessionEmailNameID(c))
	response := soapLogoutResponse(t, serveSOAPLogout(f.test, r))
	assert.Equal(t, response.InResponseTo, id)
	assertLogoutStatus(t, response, saml.StatusSuccess, "")

	assert.Len(t, f.provider.terminated, 0)
	assert.Len(t, recorder.Received(), 0)
	assert.NotContains(t, f.provider.calls, "participants session-one")
	assert.False(t, f.provider.closed[f.session.ID])
}

func TestServeSOAPLogoutParticipantWithSessionNameIDEndsSession(t *testing.T) {
	f, recorder := newSOAPPropagationFixture(t, nil)
	newParticipantCheckFixture(t, f)

	r, id := soapLogoutRequest(t, f.a, f.sessionEmailNameID(f.a))
	response := soapLogoutResponse(t, serveSOAPLogout(f.test, r))
	assert.Equal(t, response.InResponseTo, id)
	assertLogoutStatus(t, response, saml.StatusSuccess, "")

	assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})
	assert.Len(t, recorder.Received(), 1)
}

func newParticipantCheckFixture(t *testing.T, f *propagationFixture) *samlsp.Provider {
	t.Helper()

	f.session.NameID, f.session.NameIDFormat = "alice@example.com", string(saml.EmailAddressNameIDFormat)
	useSessionProvider(&f.test.IDP, matchingLogoutSessionProvider{f.provider})

	c := *cloneSP(f.b)
	spConfig(&c).MetadataURL = mustParseURL("https://sp-c.example.com/saml2/metadata")
	spConfig(&c).AcsURL = mustParseURL("https://sp-c.example.com/saml2/acs")
	spConfig(&c).SloURL = mustParseURL("https://sp-c.example.com/saml2/slo")
	spConfig(&c).LogoutBindings = []string{saml.HTTPRedirectBinding}
	spConfig(&c).Key, spConfig(&c).Certificate = propagationServiceProviderKey(t)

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

	return &c
}

func (f *propagationFixture) sessionEmailNameID(sp *samlsp.Provider) func(*saml.LogoutRequest) {
	return func(req *saml.LogoutRequest) {
		req.NameID = &saml.NameID{
			Format:          string(saml.EmailAddressNameIDFormat),
			NameQualifier:   f.test.IDP.Metadata(context.Background()).EntityID,
			SPNameQualifier: spConfig(sp).MetadataURL.String(),
			Value:           f.session.NameID,
		}
		req.SessionIndexes = []saml.SessionIndex{{Value: f.session.Index}}
	}
}
