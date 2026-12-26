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
		name                   string
		haveNameID             *saml.NameID
		haveIndexes            []saml.SessionIndex
		haveSessionFormat      string
		expectedMatch          bool
		expectedValueOnlyMatch bool
	}{
		{name: "CompleteIdentifier", haveNameID: full(transient), expectedMatch: true, expectedValueOnlyMatch: true},
		{name: "CompletePersistentIdentifierWithPersistentSession", haveNameID: full(persistent), haveSessionFormat: persistent, expectedMatch: true, expectedValueOnlyMatch: true},
		{name: "PersistentFormatWithEmptySessionFormat", haveNameID: full(persistent), haveSessionFormat: noFormat},
		{name: "TransientFormatWithEmptySessionFormat", haveNameID: full(transient), haveSessionFormat: noFormat},
		{name: "ValueOnlyWithEmptySessionFormat", haveNameID: &saml.NameID{Value: "alice@example.com"}, haveSessionFormat: noFormat},
		{name: "TransientFormatWithPersistentSession", haveNameID: full(transient), haveSessionFormat: persistent, expectedValueOnlyMatch: true},
		{name: "ValueOnly", haveNameID: &saml.NameID{Value: "alice@example.com"}, expectedValueOnlyMatch: true},
		{name: "OtherValue", haveNameID: with(full(transient), func(n *saml.NameID) { n.Value = "bob@example.com" })},
		{name: "OmittedFormat", haveNameID: with(full(transient), func(n *saml.NameID) { n.Format = "" }), expectedValueOnlyMatch: true},
		{name: "Unspecified11Format", haveNameID: full(string(saml.UnspecifiedNameIDFormat)), expectedValueOnlyMatch: true},
		{name: "Unspecified20Format", haveNameID: full(samlcore.UnspecifiedNameIDFormat), expectedValueOnlyMatch: true},
		{name: "Unspecified11FormatWith20Session", haveNameID: full(string(saml.UnspecifiedNameIDFormat)), haveSessionFormat: samlcore.UnspecifiedNameIDFormat, expectedMatch: true, expectedValueOnlyMatch: true},
		{name: "Unspecified20FormatWith11Session", haveNameID: full(samlcore.UnspecifiedNameIDFormat), haveSessionFormat: string(saml.UnspecifiedNameIDFormat), expectedMatch: true, expectedValueOnlyMatch: true},
		// SAMLCore §2.2.2.
		{name: "ShouldMatchEmailWithoutQualifiers", haveNameID: &saml.NameID{Format: email, Value: "alice@example.com"}, haveSessionFormat: email, expectedMatch: true, expectedValueOnlyMatch: true},
		{name: "ShouldMatchEmailWithImpliedQualifiers", haveNameID: full(email), haveSessionFormat: email, expectedMatch: true, expectedValueOnlyMatch: true},
		{name: "ShouldNotMatchEmailWithOtherNameQualifier", haveNameID: with(full(email), func(n *saml.NameID) { n.NameQualifier = "https://other.example.com" }), haveSessionFormat: email, expectedValueOnlyMatch: true},
		{name: "ShouldNotMatchEmailWithOtherSPNameQualifier", haveNameID: with(full(email), func(n *saml.NameID) { n.SPNameQualifier = "https://other-sp.example.com" }), haveSessionFormat: email, expectedValueOnlyMatch: true},
		{name: "ShouldNotMatchPersistentWithoutQualifiers", haveNameID: &saml.NameID{Format: persistent, Value: "alice@example.com"}, haveSessionFormat: persistent, expectedValueOnlyMatch: true},
		{name: "OmittedNameQualifier", haveNameID: with(full(transient), func(n *saml.NameID) { n.NameQualifier = "" }), expectedValueOnlyMatch: true},
		{name: "OtherNameQualifier", haveNameID: with(full(transient), func(n *saml.NameID) { n.NameQualifier = "https://other.example.com" }), expectedValueOnlyMatch: true},
		{name: "OmittedSPNameQualifier", haveNameID: with(full(transient), func(n *saml.NameID) { n.SPNameQualifier = "" }), expectedValueOnlyMatch: true},
		{name: "SPNameQualifierOfAnotherSP", haveNameID: with(full(transient), func(n *saml.NameID) { n.SPNameQualifier = "https://other-sp.example.com" }), expectedValueOnlyMatch: true},
		{name: "SPProvidedID", haveNameID: with(full(transient), func(n *saml.NameID) { n.SPProvidedID = "x" }), expectedValueOnlyMatch: true},
		{name: "SessionIndexListed", haveNameID: full(transient), haveIndexes: indexes("i0", "i1"), expectedMatch: true, expectedValueOnlyMatch: true},
		{name: "OnlyOtherSessionIndexes", haveNameID: full(transient), haveIndexes: indexes("i0", "i2")},
		{name: "NilNameID"},
		{name: "EntityIdentifierWithoutQualifiers", haveNameID: &saml.NameID{Format: string(saml.EntityNameIDFormat), Value: "alice@example.com"}, haveSessionFormat: string(saml.EntityNameIDFormat), expectedMatch: true, expectedValueOnlyMatch: true},
		{name: "EntityIdentifierWithQualifiers", haveNameID: full(string(saml.EntityNameIDFormat)), haveSessionFormat: string(saml.EntityNameIDFormat), expectedValueOnlyMatch: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, valueOnly := range []bool{false, true} {
				idp := *cloneIDP(&test.IDP)
				idpConfig(&idp).LogoutNameIDValueOnly = valueOnly

				req := &LogoutRequest{
					IDP:                     &idp,
					serviceProviderMetadata: sp,
					Request:                 saml.LogoutRequest{NameID: tc.haveNameID, SessionIndexes: tc.haveIndexes},
				}

				format := tc.haveSessionFormat
				switch format {
				case "":
					format = transient
				case noFormat:
					format = ""
				}

				session := &saml.Session{NameID: "alice@example.com", NameIDFormat: format, Index: "i1"}

				want := tc.expectedMatch
				if valueOnly {
					want = tc.expectedValueOnlyMatch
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
		name             string
		haveNameID       *saml.NameID
		haveParticipant  string
		haveIndexes      []saml.SessionIndex
		haveValueOnly    bool
		haveParticipants func(p *fixedParticipantProvider)
		expected         bool
	}{
		{name: "AllFourFieldsEqual", haveNameID: with(func(*saml.NameID) {}), expected: true},
		{name: "ValueDiffers", haveNameID: with(func(n *saml.NameID) { n.Value = "abd" })},
		{name: "FormatDiffers", haveNameID: with(func(n *saml.NameID) { n.Format = string(saml.PersistentNameIDFormat) })},
		{name: "NameQualifierDiffers", haveNameID: with(func(n *saml.NameID) { n.NameQualifier = "https://other.example.com" })},
		{name: "SPNameQualifierDiffers", haveNameID: with(func(n *saml.NameID) { n.SPNameQualifier = "https://other-sp.example.com" })},
		{name: "ParticipantOfAnotherSP", haveNameID: with(func(*saml.NameID) {}), haveParticipant: "https://other-sp.example.com"},
		{name: "SPProvidedID", haveNameID: with(func(n *saml.NameID) { n.SPProvidedID = "x" })},
		{name: "RecordedSPProvidedID", haveNameID: with(func(n *saml.NameID) { n.SPProvidedID = "x" }), haveParticipants: spProvidedID("x"), expected: true},
		{name: "RecordedSPProvidedIDOmitted", haveNameID: with(func(*saml.NameID) {}), haveParticipants: spProvidedID("x")},
		{name: "RecordedSPProvidedIDDiffers", haveNameID: with(func(n *saml.NameID) { n.SPProvidedID = "y" }), haveParticipants: spProvidedID("x")},
		{name: "SessionIndexNotListed", haveNameID: with(func(*saml.NameID) {}), haveIndexes: []saml.SessionIndex{{Value: "other"}}},
		{name: "SessionIndexListed", haveNameID: with(func(*saml.NameID) {}), haveIndexes: []saml.SessionIndex{{Value: "i1"}}, expected: true},
		{name: "ValueOnlyMatchesParticipantValue", haveNameID: &saml.NameID{Value: "abc"}, haveValueOnly: true, expected: true},
		{name: "ValueOnlyMatchesCompleteParticipantIdentifier", haveNameID: with(func(*saml.NameID) {}), haveValueOnly: true, expected: true},
		{name: "ValueOnlyParticipantWithOtherValue", haveNameID: &saml.NameID{Value: "abd"}, haveValueOnly: true},
		{name: "ValueOnlyParticipantOfAnotherSP", haveNameID: &saml.NameID{Value: "abc"}, haveParticipant: "https://other-sp.example.com", haveValueOnly: true},
		{name: "ValueOnlySessionIndexNotListed", haveNameID: &saml.NameID{Value: "abc"}, haveIndexes: []saml.SessionIndex{{Value: "other"}}, haveValueOnly: true},
		{name: "ParticipantsError", haveNameID: with(func(*saml.NameID) {}), haveParticipants: func(p *fixedParticipantProvider) { p.err = errors.New("boom") }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			participantSP := tc.haveParticipant
			if participantSP == "" {
				participantSP = sp.EntityID
			}

			provider := &fixedParticipantProvider{participants: []SessionParticipant{{ServiceProviderEntityID: participantSP, NameID: asserted}}}
			if tc.haveParticipants != nil {
				tc.haveParticipants(provider)
			}

			idp := *cloneIDP(&test.IDP)
			useSessionProvider(&idp, provider)
			idpConfig(&idp).LogoutNameIDValueOnly = tc.haveValueOnly

			req := &LogoutRequest{IDP: &idp, serviceProviderMetadata: sp, Request: saml.LogoutRequest{NameID: tc.haveNameID, SessionIndexes: tc.haveIndexes}}
			err := req.MatchesSession(httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/slo", nil), &saml.Session{NameID: "alice@example.com", Index: "i1"})

			if tc.expected {
				require.NoError(t, err)
			} else {
				require.NotNil(t, err)
			}
		})
	}

	t.Run("ParticipantsErrorIsReturned", func(t *testing.T) {
		boom := errors.New("boom")
		idp := *cloneIDP(&test.IDP)
		useSessionProvider(&idp, &fixedParticipantProvider{err: boom})

		req := &LogoutRequest{IDP: &idp, serviceProviderMetadata: sp, Request: saml.LogoutRequest{NameID: &asserted}}
		require.True(t, errors.Is(req.MatchesSession(nil, &saml.Session{NameID: "alice@example.com"}), boom))
	})

	t.Run("Affiliation", func(t *testing.T) {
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
