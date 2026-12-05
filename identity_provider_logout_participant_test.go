package saml

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A LogoutRequest is only processed for a session that the requesting service provider took part in (SAMLProf
// §4.4.4.1, SAMLCore §3.7.3.2). When the participants are tracked, a service provider which knows the NameID of a
// session, such as an email address, but never received an assertion in it, matches no session.
func TestIdpLogoutRequestMatchesSessionRequiresParticipant(t *testing.T) {
	test := NewIdentityProviderTest(t)
	sp := test.SP.Metadata()
	idpEntityID := test.IDP.Metadata().EntityID

	const other = "https://other-sp.example.com"

	email := func() *NameID {
		return &NameID{Format: string(EmailAddressNameIDFormat), NameQualifier: idpEntityID, SPNameQualifier: sp.EntityID, Value: "alice@example.com"}
	}
	entity := &NameID{Format: string(EntityNameIDFormat), Value: "alice@example.com"}
	otherNameID := &NameID{Format: string(PersistentNameIDFormat), NameQualifier: idpEntityID, SPNameQualifier: other, Value: "p-" + other}

	participant := func(entityID string) SessionParticipant {
		return SessionParticipant{
			ServiceProviderEntityID: entityID,
			NameID:                  NameID{Format: string(PersistentNameIDFormat), NameQualifier: idpEntityID, SPNameQualifier: entityID, Value: "p-" + entityID},
			SessionIndex:            "i1",
		}
	}

	testCases := []struct {
		name          string
		nameID        *NameID
		sessionFormat string
		indexes       []SessionIndex
		participants  []SessionParticipant
		valueOnly     bool
		match         bool
	}{
		{name: "participant with the session NameID", nameID: email(), participants: []SessionParticipant{participant(sp.EntityID)}, match: true},
		{name: "participant among others", nameID: email(), participants: []SessionParticipant{participant(other), participant(sp.EntityID)}, match: true},
		{name: "participant with session index", nameID: email(), indexes: []SessionIndex{{Value: "i1"}}, participants: []SessionParticipant{participant(sp.EntityID)}, match: true},
		{name: "participant value only", nameID: &NameID{Value: "alice@example.com"}, participants: []SessionParticipant{participant(sp.EntityID)}, valueOnly: true, match: true},
		{name: "not a participant", nameID: email(), participants: []SessionParticipant{participant(other)}},
		{name: "no participants", nameID: email()},
		{name: "not a participant with session index", nameID: email(), indexes: []SessionIndex{{Value: "i1"}}, participants: []SessionParticipant{participant(other)}},
		{name: "not a participant value only", nameID: &NameID{Value: "alice@example.com"}, participants: []SessionParticipant{participant(other)}, valueOnly: true},
		{name: "not a participant entity format", nameID: entity, sessionFormat: string(EntityNameIDFormat), participants: []SessionParticipant{participant(other)}},
		{name: "participant entity format", nameID: entity, sessionFormat: string(EntityNameIDFormat), participants: []SessionParticipant{participant(sp.EntityID)}, match: true},
		// The NameID asserted to another service provider doesn't end the session for this one.
		{name: "NameID of another participant", nameID: otherNameID, participants: []SessionParticipant{participant(other)}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idp := test.IDP
			idp.SessionProvider = &fixedParticipantProvider{participants: tc.participants}
			idp.LogoutNameIDValueOnly = tc.valueOnly

			format := tc.sessionFormat
			if format == "" {
				format = string(EmailAddressNameIDFormat)
			}

			req := &IdpLogoutRequest{IDP: &idp, ServiceProviderMetadata: sp, Request: LogoutRequest{NameID: tc.nameID, SessionIndexes: tc.indexes}}
			err := req.MatchesSession(httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/slo", nil),
				&Session{NameID: "alice@example.com", NameIDFormat: format, Index: "i1"})

			if tc.match {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, "not a participant")
			}
		})
	}

	t.Run("without service provider metadata", func(t *testing.T) {
		idp := test.IDP
		idp.SessionProvider = &fixedParticipantProvider{participants: []SessionParticipant{participant(sp.EntityID)}}
		idp.LogoutNameIDValueOnly = true

		req := &IdpLogoutRequest{IDP: &idp, Request: LogoutRequest{NameID: &NameID{Value: "alice@example.com"}}}
		require.NotNil(t, req.MatchesSession(nil, &Session{NameID: "alice@example.com", NameIDFormat: string(EmailAddressNameIDFormat)}))
	})

	// Without a SessionParticipantProvider the identity provider can't tell, so the NameID alone decides.
	t.Run("participants not tracked", func(t *testing.T) {
		idp := test.IDP

		req := &IdpLogoutRequest{IDP: &idp, ServiceProviderMetadata: sp, Request: LogoutRequest{NameID: email()}}
		require.NoError(t, req.MatchesSession(nil, &Session{NameID: "alice@example.com", NameIDFormat: string(EmailAddressNameIDFormat)}))
	})
}

// newParticipantCheckFixture is a propagationFixture whose session has an emailAddress NameID, whose
// GetLogoutSessions matches through MatchesSession, and which also trusts C, a service provider that never took part
// in the session.
func newParticipantCheckFixture(t *testing.T, f *propagationFixture) *ServiceProvider {
	t.Helper()

	f.session.NameID, f.session.NameIDFormat = "alice@example.com", string(EmailAddressNameIDFormat)
	f.test.IDP.SessionProvider = matchingLogoutSessionProvider{f.provider}

	c := *f.b
	c.MetadataURL = mustParseURL("https://sp-c.example.com/saml2/metadata")
	c.AcsURL = mustParseURL("https://sp-c.example.com/saml2/acs")
	c.SloURL = mustParseURL("https://sp-c.example.com/saml2/slo")
	c.LogoutBindings = []string{HTTPRedirectBinding}
	c.Key, c.Certificate = propagationServiceProviderKey(t)

	f.test.IDP.ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ *http.Request, serviceProviderID string) (*EntityDescriptor, error) {
			for _, sp := range []*ServiceProvider{f.a, f.b, &c} {
				if serviceProviderID == sp.MetadataURL.String() {
					return sp.Metadata(), nil
				}
			}

			return nil, os.ErrNotExist
		},
	}

	return &c
}

// sessionEmailNameID returns a mutation of a LogoutRequest of sp which names the session by its email address, with
// the qualifiers that DefaultAssertionMaker would have asserted to sp, and its session index.
func (f *propagationFixture) sessionEmailNameID(sp *ServiceProvider) func(*LogoutRequest) {
	return func(req *LogoutRequest) {
		req.NameID = &NameID{
			Format:          string(EmailAddressNameIDFormat),
			NameQualifier:   f.test.IDP.Metadata().EntityID,
			SPNameQualifier: sp.MetadataURL.String(),
			Value:           f.session.NameID,
		}
		req.SessionIndexes = []SessionIndex{{Value: f.session.Index}}
	}
}

func TestServeSLONonParticipantDoesNotEndSession(t *testing.T) {
	f := newPropagationFixture(t)
	c := newParticipantCheckFixture(t, f)

	r, id := redirectLogoutRequest(t, c, f.sessionEmailNameID(c))
	location, response := redirectedLogoutResponse(t, serveSLO(f.test, r))

	// The requester is answered as it is for a principal with no session, at once and at its own endpoint.
	assert.Equal(t, location.Host, "sp-c.example.com")
	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
	assert.Nil(t, response.Status.StatusCode.StatusCode)
	assert.NoError(t, c.ValidateLogoutResponseRedirect(location, []string{id}))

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

	assert.Equal(t, f.provider.terminated, []*Session{f.session})

	// The logout is propagated to B before A is answered.
	sent := sentLogoutRequest(t, w)
	assert.Equal(t, sent.Host, "sp-b.example.com")
}

func TestServeSOAPLogoutNonParticipantDoesNotEndSession(t *testing.T) {
	f, recorder := newSOAPPropagationFixture(t, nil)
	c := newParticipantCheckFixture(t, f)

	r, id := soapLogoutRequest(t, c, f.sessionEmailNameID(c))
	response := soapLogoutResponse(t, serveSOAPLogout(f.test, r))
	assert.Equal(t, response.InResponseTo, id)
	assertLogoutStatus(t, response, StatusSuccess, "")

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
	assertLogoutStatus(t, response, StatusSuccess, "")

	assert.Equal(t, f.provider.terminated, []*Session{f.session})
	assert.Len(t, recorder.Received(), 1)
}
