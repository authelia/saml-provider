// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSlogObserverLogger(t *testing.T) {
	var logged bytes.Buffer

	observer := SlogObserver{Logger: slog.New(slog.NewTextHandler(&logged, nil))}
	observer.Observe(t.Context(), Event{Kind: EventSSO, Outcome: OutcomeFailure, Err: ErrServerError})
	observer.Observe(t.Context(), Event{Kind: EventSSO, Outcome: OutcomeFailure, Err: ErrRequestDenied})

	lines := strings.Split(strings.TrimSpace(logged.String()), "\n")
	require.Len(t, lines, 2)
	assert.Contains(t, lines[0], "level=ERROR")
	assert.Contains(t, lines[1], "level=WARN")
}
