// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"bytes"
	"errors"
	"log"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
)

func TestDefaultOnErrorDoesNotAllowForgedLogLines(t *testing.T) {
	const forged = "x\nERROR: forged log line\r\n"

	testCases := []struct {
		name     string
		expected error
	}{
		{name: "Response", expected: &samlsp.InvalidResponseError{Response: forged, Now: time.Unix(0, 0), PrivateErr: errors.New("reason")}},
		{name: "Private", expected: &samlsp.InvalidResponseError{Response: "response", Now: time.Unix(0, 0), PrivateErr: errors.New(forged)}},
		{name: "Other", expected: errors.New(forged)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			output := captureDefaultOnError(t, tc.expected)
			assert.Equal(t, 1, strings.Count(output, "\n"), output)
			assert.False(t, strings.Contains(output, "\r"), output)
			assert.True(t, strings.Contains(output, `x\nERROR: forged log line`), output)
		})
	}
}

func TestDefaultOnErrorLimitsLoggedResponse(t *testing.T) {
	output := captureDefaultOnError(t, &samlsp.InvalidResponseError{
		Response:   strings.Repeat("a", 10*1024*1024),
		Now:        time.Unix(0, 0),
		PrivateErr: errors.New("the reason"),
	})
	assert.True(t, len(output) < 8192, "logged %d bytes", len(output))
	assert.True(t, strings.Contains(output, "truncated"))
	assert.True(t, strings.Contains(output, "the reason"))
}

func TestDefaultOnErrorKeepsShortResponse(t *testing.T) {
	output := captureDefaultOnError(t, &samlsp.InvalidResponseError{
		Response:   "<samlp:Response/>",
		Now:        time.Unix(0, 0),
		PrivateErr: errors.New("the reason"),
	})
	assert.True(t, strings.Contains(output, "<samlp:Response/>"), output)
	assert.False(t, strings.Contains(output, "truncated"), output)
}

func TestDefaultOnErrorLimitsLoggedStatus(t *testing.T) {
	err := saml.ErrRequestDenied.WithStatusMessage("denied").WithDebug(strings.Repeat("d", 10*1024*1024)).
		WithWrap(errors.New(strings.Repeat("c", 10*1024*1024)))

	output := captureDefaultOnError(t, err)
	assert.True(t, len(output) < 4*8192, "logged %d bytes", len(output))
	assert.True(t, strings.Contains(output, "truncated"), output)
	assert.True(t, strings.Contains(output, "request_denied"), output)
	assert.True(t, strings.Contains(output, "denied"), output)
	assert.Len(t, err.Debug(), 10*1024*1024, "the error is unchanged")
}

func captureDefaultOnError(t *testing.T, err error) string {
	t.Helper()

	recorder := httptest.NewRecorder()
	output := captureLog(t, func() {
		DefaultOnError(recorder, httptest.NewRequest("POST", "/saml/acs", nil), err)
	})
	assert.Equal(t, 403, recorder.Code)

	return output
}

func captureLog(t *testing.T, run func()) string {
	t.Helper()

	var output bytes.Buffer

	previousWriter, previousFlags := log.Writer(), log.Flags()

	log.SetOutput(&output)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})

	run()

	return output.String()
}
