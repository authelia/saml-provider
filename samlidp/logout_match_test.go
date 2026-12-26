// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestIdpLogoutRequestMatchesSession(t *testing.T) {
	const (
		transient  = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
		persistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
		email      = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	)

	test := NewIdentityProviderTest(t)
	sp := test.SP.Metadata(context.Background())
	idpEntityID := test.IDP.Metadata(context.Background()).EntityID

	full := func(format string) *saml.NameID {
		return &saml.NameID{Format: format, NameQualifier: idpEntityID, SPNameQualifier: sp.EntityID, Value: "alice@example.com"}
	}
	with := func(nameID *saml.NameID, change func(*saml.NameID)) *saml.NameID {
		change(nameID)
		return nameID
	}

	indexes := func(values ...string) []saml.SessionIndex {
		out := make([]saml.SessionIndex, 0, len(values))
		for _, v := range values {
			out = append(out, saml.SessionIndex{Value: v})
		}

		return out
	}

	const noFormat = "none"

	testCases := []struct {
		name           string
		nameID         *saml.NameID
		indexes        []saml.SessionIndex
		sessionFormat  string
		match          bool
		valueOnlyMatch bool
	}{
		{name: "complete identifier", nameID: full(transient), match: true, valueOnlyMatch: true},
		{name: "complete persistent identifier with persistent session", nameID: full(persistent), sessionFormat: persistent, match: true, valueOnlyMatch: true},
		{name: "persistent format with empty session format", nameID: full(persistent), sessionFormat: noFormat},
		{name: "transient format with empty session format", nameID: full(transient), sessionFormat: noFormat},
		{name: "value only with empty session format", nameID: &saml.NameID{Value: "alice@example.com"}, sessionFormat: noFormat},
		{name: "transient format with persistent session", nameID: full(transient), sessionFormat: persistent, valueOnlyMatch: true},
		{name: "value only", nameID: &saml.NameID{Value: "alice@example.com"}, valueOnlyMatch: true},
		{name: "other value", nameID: with(full(transient), func(n *saml.NameID) { n.Value = "bob@example.com" })},
		{name: "omitted format", nameID: with(full(transient), func(n *saml.NameID) { n.Format = "" }), valueOnlyMatch: true},
		{name: "unspecified 1.1 format", nameID: full(string(saml.UnspecifiedNameIDFormat)), valueOnlyMatch: true},
		{name: "unspecified 2.0 format", nameID: full(samlcore.UnspecifiedNameIDFormat), valueOnlyMatch: true},
		{name: "unspecified 1.1 format with 2.0 session", nameID: full(string(saml.UnspecifiedNameIDFormat)), sessionFormat: samlcore.UnspecifiedNameIDFormat, match: true, valueOnlyMatch: true},
		{name: "unspecified 2.0 format with 1.1 session", nameID: full(samlcore.UnspecifiedNameIDFormat), sessionFormat: string(saml.UnspecifiedNameIDFormat), match: true, valueOnlyMatch: true},
		// SAMLCore §2.2.2.
		{name: "ShouldMatchEmailWithoutQualifiers", nameID: &saml.NameID{Format: email, Value: "alice@example.com"}, sessionFormat: email, match: true, valueOnlyMatch: true},
		{name: "ShouldMatchEmailWithImpliedQualifiers", nameID: full(email), sessionFormat: email, match: true, valueOnlyMatch: true},
		{name: "ShouldNotMatchEmailWithOtherNameQualifier", nameID: with(full(email), func(n *saml.NameID) { n.NameQualifier = "https://other.example.com" }), sessionFormat: email, valueOnlyMatch: true},
		{name: "ShouldNotMatchEmailWithOtherSPNameQualifier", nameID: with(full(email), func(n *saml.NameID) { n.SPNameQualifier = "https://other-sp.example.com" }), sessionFormat: email, valueOnlyMatch: true},
		{name: "ShouldNotMatchPersistentWithoutQualifiers", nameID: &saml.NameID{Format: persistent, Value: "alice@example.com"}, sessionFormat: persistent, valueOnlyMatch: true},
		{name: "omitted name qualifier", nameID: with(full(transient), func(n *saml.NameID) { n.NameQualifier = "" }), valueOnlyMatch: true},
		{name: "other name qualifier", nameID: with(full(transient), func(n *saml.NameID) { n.NameQualifier = "https://other.example.com" }), valueOnlyMatch: true},
		{name: "omitted sp name qualifier", nameID: with(full(transient), func(n *saml.NameID) { n.SPNameQualifier = "" }), valueOnlyMatch: true},
		{name: "sp name qualifier of another sp", nameID: with(full(transient), func(n *saml.NameID) { n.SPNameQualifier = "https://other-sp.example.com" }), valueOnlyMatch: true},
		{name: "sp provided id", nameID: with(full(transient), func(n *saml.NameID) { n.SPProvidedID = "x" }), valueOnlyMatch: true},
		{name: "session index listed", nameID: full(transient), indexes: indexes("i0", "i1"), match: true, valueOnlyMatch: true},
		{name: "only other session indexes", nameID: full(transient), indexes: indexes("i0", "i2")},
		{name: "nil name id"},
		{name: "entity identifier without qualifiers", nameID: &saml.NameID{Format: string(saml.EntityNameIDFormat), Value: "alice@example.com"}, sessionFormat: string(saml.EntityNameIDFormat), match: true, valueOnlyMatch: true},
		{name: "entity identifier with qualifiers", nameID: full(string(saml.EntityNameIDFormat)), sessionFormat: string(saml.EntityNameIDFormat), valueOnlyMatch: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, valueOnly := range []bool{false, true} {
				idp := *cloneIDP(&test.IDP)
				idpConfig(&idp).LogoutNameIDValueOnly = valueOnly

				req := &LogoutRequest{
					IDP:                     &idp,
					serviceProviderMetadata: sp,
					Request:                 saml.LogoutRequest{NameID: tc.nameID, SessionIndexes: tc.indexes},
				}

				format := tc.sessionFormat
				switch format {
				case "":
					format = transient
				case noFormat:
					format = ""
				}

				session := &saml.Session{NameID: "alice@example.com", NameIDFormat: format, Index: "i1"}

				want := tc.match
				if valueOnly {
					want = tc.valueOnlyMatch
				}

				err := req.MatchesSession(nil, session)
				if want {
					require.NoError(t, err, "valueOnly=%t", valueOnly)
				} else {
					require.True(t, err != nil, "valueOnly=%t", valueOnly)
				}
			}
		})
	}
}

func TestIdpLogoutRequestMatchesSessionNilPreconditions(t *testing.T) {
	test := NewIdentityProviderTest(t)
	idp := *cloneIDP(&test.IDP)
	session := &saml.Session{NameID: "alice@example.com", NameIDFormat: string(saml.TransientNameIDFormat)}

	req := &LogoutRequest{IDP: &idp, serviceProviderMetadata: test.SP.Metadata(context.Background()), Request: saml.LogoutRequest{NameID: &saml.NameID{Value: "alice@example.com"}}}
	require.True(t, req.MatchesSession(nil, nil) != nil)

	req = &LogoutRequest{IDP: &idp, Request: saml.LogoutRequest{NameID: &saml.NameID{SPNameQualifier: "https://sp.example.com", Value: "alice@example.com"}}}
	require.True(t, req.MatchesSession(nil, session) != nil)

	req.Request.NameID.SPNameQualifier = ""
	require.True(t, req.MatchesSession(nil, session) != nil)

	idpConfig(&idp).LogoutNameIDValueOnly = true

	require.NoError(t, req.MatchesSession(nil, session))

	require.True(t, req.MatchesSession(nil, &saml.Session{NameID: "alice@example.com"}) != nil)
}

func TestIdpLogoutRequestMatchesParticipantNameID(t *testing.T) {
	test := NewIdentityProviderTest(t)
	sp := test.SP.Metadata(context.Background())
	idpEntityID := test.IDP.Metadata(context.Background()).EntityID

	asserted := saml.NameID{Format: string(saml.TransientNameIDFormat), NameQualifier: idpEntityID, SPNameQualifier: sp.EntityID, Value: "abc"}
	with := func(change func(*saml.NameID)) *saml.NameID {
		n := asserted
		change(&n)

		return &n
	}

	testCases := []struct {
		name         string
		nameID       *saml.NameID
		participant  string
		indexes      []saml.SessionIndex
		valueOnly    bool
		participants func(p *fixedParticipantProvider)
		match        bool
	}{
		{name: "all four fields equal", nameID: with(func(*saml.NameID) {}), match: true},
		{name: "value differs", nameID: with(func(n *saml.NameID) { n.Value = "abd" })},
		{name: "format differs", nameID: with(func(n *saml.NameID) { n.Format = string(saml.PersistentNameIDFormat) })},
		{name: "name qualifier differs", nameID: with(func(n *saml.NameID) { n.NameQualifier = "https://other.example.com" })},
		{name: "sp name qualifier differs", nameID: with(func(n *saml.NameID) { n.SPNameQualifier = "https://other-sp.example.com" })},
		{name: "participant of another sp", nameID: with(func(*saml.NameID) {}), participant: "https://other-sp.example.com"},
		{name: "sp provided id", nameID: with(func(n *saml.NameID) { n.SPProvidedID = "x" })},
		{name: "recorded sp provided id", nameID: with(func(n *saml.NameID) { n.SPProvidedID = "x" }), participants: spProvidedID("x"), match: true},
		{name: "recorded sp provided id omitted", nameID: with(func(*saml.NameID) {}), participants: spProvidedID("x")},
		{name: "recorded sp provided id differs", nameID: with(func(n *saml.NameID) { n.SPProvidedID = "y" }), participants: spProvidedID("x")},
		{name: "session index not listed", nameID: with(func(*saml.NameID) {}), indexes: []saml.SessionIndex{{Value: "other"}}},
		{name: "session index listed", nameID: with(func(*saml.NameID) {}), indexes: []saml.SessionIndex{{Value: "i1"}}, match: true},
		{name: "value only matches participant value", nameID: &saml.NameID{Value: "abc"}, valueOnly: true, match: true},
		{name: "value only matches complete participant identifier", nameID: with(func(*saml.NameID) {}), valueOnly: true, match: true},
		{name: "value only participant with other value", nameID: &saml.NameID{Value: "abd"}, valueOnly: true},
		{name: "value only participant of another sp", nameID: &saml.NameID{Value: "abc"}, participant: "https://other-sp.example.com", valueOnly: true},
		{name: "value only session index not listed", nameID: &saml.NameID{Value: "abc"}, indexes: []saml.SessionIndex{{Value: "other"}}, valueOnly: true},
		{name: "participants error", nameID: with(func(*saml.NameID) {}), participants: func(p *fixedParticipantProvider) { p.err = errors.New("boom") }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			participantSP := tc.participant
			if participantSP == "" {
				participantSP = sp.EntityID
			}

			provider := &fixedParticipantProvider{participants: []SessionParticipant{{ServiceProviderEntityID: participantSP, NameID: asserted}}}
			if tc.participants != nil {
				tc.participants(provider)
			}

			idp := *cloneIDP(&test.IDP)
			useSessionProvider(&idp, provider)
			idpConfig(&idp).LogoutNameIDValueOnly = tc.valueOnly

			req := &LogoutRequest{IDP: &idp, serviceProviderMetadata: sp, Request: saml.LogoutRequest{NameID: tc.nameID, SessionIndexes: tc.indexes}}
			err := req.MatchesSession(httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/slo", nil), &saml.Session{NameID: "alice@example.com", Index: "i1"})

			if tc.match {
				require.NoError(t, err)
			} else {
				require.NotNil(t, err)
			}
		})
	}

	t.Run("participants error is returned", func(t *testing.T) {
		boom := errors.New("boom")
		idp := *cloneIDP(&test.IDP)
		useSessionProvider(&idp, &fixedParticipantProvider{err: boom})

		req := &LogoutRequest{IDP: &idp, serviceProviderMetadata: sp, Request: saml.LogoutRequest{NameID: &asserted}}
		require.True(t, errors.Is(req.MatchesSession(nil, &saml.Session{NameID: "alice@example.com"}), boom))
	})

	t.Run("affiliation", func(t *testing.T) {
		const affiliation = "https://affiliation.example.com"

		idp := *cloneIDP(&test.IDP)
		useSessionProvider(&idp, &fixedParticipantProvider{participants: []SessionParticipant{{
			ServiceProviderEntityID: sp.EntityID,
			NameID:                  saml.NameID{Format: string(saml.PersistentNameIDFormat), NameQualifier: idpEntityID, SPNameQualifier: affiliation, Value: "abc"},
		}}})

		nameID := saml.NameID{Format: string(saml.PersistentNameIDFormat), NameQualifier: idpEntityID, SPNameQualifier: affiliation, Value: "abc"}
		req := &LogoutRequest{IDP: &idp, serviceProviderMetadata: sp, Request: saml.LogoutRequest{NameID: &nameID}}
		require.NoError(t, req.MatchesSession(nil, &saml.Session{NameID: "alice@example.com"}))
	})
}

type fixedParticipantProvider struct {
	mockSessionProvider

	participants []SessionParticipant
	err          error
}

func (p *fixedParticipantProvider) AddSessionParticipant(context.Context, *saml.Session, SessionParticipant) error {
	return nil
}

func (p *fixedParticipantProvider) SessionParticipants(context.Context, *saml.Session) ([]SessionParticipant, error) {
	return p.participants, p.err
}

func (p *fixedParticipantProvider) CloseSessionParticipants(ctx context.Context, session *saml.Session) ([]SessionParticipant, error) {
	return p.SessionParticipants(ctx, session)
}

func spProvidedID(id string) func(*fixedParticipantProvider) {
	return func(p *fixedParticipantProvider) { p.participants[0].NameID.SPProvidedID = id }
}
