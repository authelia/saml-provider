// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestEventFormatsTheSubjectAndWhatTheAssertionSays(t *testing.T) {
	event := Event{
		Kind:         EventSSO,
		Outcome:      OutcomeSuccess,
		Subject:      "alice\nforged line",
		NameIDFormat: string(PersistentNameIDFormat),
		SessionIndex: auditTestSessionIndex,
	}

	assert.Equal(t, event.String(), `sso success subject="alice\nforged line" name_id_format=`+string(PersistentNameIDFormat)+` session_index=`+auditTestSessionIndex)

	group := slogGroup(t, event.LogValue())
	assert.Equal(t, group["subject"].String(), event.Subject)
	assert.Equal(t, group["name_id_format"].String(), event.NameIDFormat)
	assert.Equal(t, group["session_index"].String(), event.SessionIndex)

	assert.Equal(t, event.Fields(), map[string]any{
		"kind":           "sso",
		"outcome":        "success",
		"subject":        event.Subject,
		"name_id_format": event.NameIDFormat,
		"session_index":  event.SessionIndex,
	})
}
