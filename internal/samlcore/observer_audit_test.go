// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml"
)

func TestEventsOfOtherKindsAboutARequestForAnAssertionNameNoSubject(t *testing.T) {
	state := RequestState{Subject: auditTestUserName, NameIDFormat: string(saml.EmailAddressNameIDFormat), SessionIndex: auditTestSessionIndex}

	for _, kind := range []saml.EventKind{saml.EventSSO, saml.EventIDPInitiatedSSO, saml.EventECP} {
		event := state.Event(kind, nil)
		assert.Equal(t, []string{event.Subject, event.NameIDFormat, event.SessionIndex}, []string{auditTestUserName, string(saml.EmailAddressNameIDFormat), auditTestSessionIndex}, "%s", kind)

		event = state.Event(kind, errors.New("refused"))
		assert.Equal(t, []string{event.Subject, event.NameIDFormat, event.SessionIndex}, []string{auditTestUserName, "", ""}, "%s", kind)
	}

	for _, kind := range []saml.EventKind{saml.EventStore, saml.EventStatusDetail} {
		for _, event := range []saml.Event{state.Event(kind, nil), state.Warning(kind, errors.New("failed"))} {
			assert.Equal(t, []string{event.Subject, event.NameIDFormat, event.SessionIndex}, []string{"", "", ""}, "%s", event)
		}
	}
}
