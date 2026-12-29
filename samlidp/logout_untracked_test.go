// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

// SAMLCore §3.7.3.2.
func TestLogoutPartialWhenUntracked(t *testing.T) {
	untracked := func(f *unsignedLogoutFixture) {
		idpStore(&f.test.IDP).SessionParticipantProvider = nil
		f.session.NameIDFormat = string(saml.TransientNameIDFormat)
	}
	noState := func(f *unsignedLogoutFixture) { idpStore(&f.test.IDP).LogoutStateProvider = nil }
	alone := func(f *unsignedLogoutFixture) {
		f.provider.participants[f.session.ID] = f.provider.participants[f.session.ID][:1]
	}

	testCases := []struct {
		name         string
		have         []func(*unsignedLogoutFixture)
		haveUnsigned bool
		haveOff      bool
		expected     string
		expectedTop  string
	}{
		{name: "Untracked", have: []func(*unsignedLogoutFixture){untracked}, expected: saml.StatusPartialLogout},
		{name: "UntrackedByDefault", have: []func(*unsignedLogoutFixture){untracked}, haveOff: true},
		{name: "UntrackedUnsigned", have: []func(*unsignedLogoutFixture){untracked}, haveUnsigned: true, expected: saml.StatusPartialLogout},
		{name: "UntrackedUnsignedByDefault", have: []func(*unsignedLogoutFixture){untracked}, haveUnsigned: true, haveOff: true},
		{name: "AnotherParticipantWithoutAStateProvider", have: []func(*unsignedLogoutFixture){noState}, expected: saml.StatusPartialLogout},
		{name: "AnotherParticipantWithoutAStateProviderByDefault", have: []func(*unsignedLogoutFixture){noState}, haveOff: true, expected: saml.StatusPartialLogout},
		{name: "OnlyParticipantWithoutAStateProvider", have: []func(*unsignedLogoutFixture){noState, alone}},
		{name: "OnlyParticipantUnsigned", have: []func(*unsignedLogoutFixture){alone}, haveUnsigned: true},
		{name: "NoSession", have: []func(*unsignedLogoutFixture){untracked, func(f *unsignedLogoutFixture) { f.provider.sessions = nil }}},
		{name: "TheSessionDidNotEnd", have: []func(*unsignedLogoutFixture){untracked, func(f *unsignedLogoutFixture) { f.provider.terminateErr = errors.New("unavailable") }}, expectedTop: saml.StatusResponder},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := newUnsignedLogoutFixture(t)
			idpConfig(&f.test.IDP).PartialLogoutWhenUntracked = !tc.haveOff

			for _, change := range tc.have {
				change(f)
			}

			sp := f.a
			if tc.haveUnsigned {
				sp = unsignedLogoutSP(f.a)
			}

			r, id := redirectLogoutRequest(t, sp, nil)
			response := unsignedLogoutAnswer(t, f.a, serveSLO(f.test, r), id)

			top := tc.expectedTop
			if top == "" {
				top = saml.StatusSuccess
			}

			assertLogoutStatus(t, &response, top, tc.expected)
			assert.Equal(t, f.provider.sessions, f.provider.terminated)
		})
	}
}

func TestSOAPLogoutPartialWhenUntracked(t *testing.T) {
	testCases := []struct {
		name     string
		have     bool
		expected string
	}{
		{name: "ByDefault"},
		{name: "Set", have: true, expected: saml.StatusPartialLogout},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f, recorder := newSOAPPropagationFixture(t, nil)
			idpStore(&f.test.IDP).SessionParticipantProvider = nil
			idpConfig(&f.test.IDP).PartialLogoutWhenUntracked = tc.have

			assertLogoutStatus(t, f.serveSOAPLogoutFromA(t), saml.StatusSuccess, tc.expected)
			assert.Equal(t, []*saml.Session{f.session}, f.provider.terminated)
			assert.Empty(t, recorder.Received())
		})
	}

	require.ErrorIs(t, errParticipantsNotTold, saml.ErrPartialLogout)
}
