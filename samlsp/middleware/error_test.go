// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
)

func TestDefaultOnErrorDoesNotAllowForgedLogLines(t *testing.T) {
	const forged = "x\nERROR: forged log line\r\n"

	testCases := []struct {
		name     string
		expected error
	}{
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

func TestDefaultOnErrorLimitsLoggedReason(t *testing.T) {
	output := captureDefaultOnError(t, &samlsp.InvalidResponseError{
		Now:        time.Unix(0, 0),
		PrivateErr: errors.New("the reason" + strings.Repeat("a", 10*1024*1024)),
	})
	assert.True(t, len(output) < 8192, "logged %d bytes", len(output))
	assert.True(t, strings.Contains(output, "truncated"))
	assert.True(t, strings.Contains(output, "the reason"))
}

func TestDefaultOnErrorDoesNotLogTheResponse(t *testing.T) {
	output := captureDefaultOnError(t, &samlsp.InvalidResponseError{
		Response:   "<samlp:Response/>",
		Now:        time.Unix(0, 0),
		PrivateErr: errors.New("the reason"),
	})
	assert.Contains(t, output, "the reason")
	assert.NotContains(t, output, "samlp:Response")
}

func TestRefusedResponseThatIsStillUnusedIsNotLogged(t *testing.T) {
	test := NewMiddlewareTest(t)
	test.Middleware.ServiceProvider.Config.(*samlsp.Config).AllowIDPInitiated = true
	test.Middleware.ServiceProvider.Store.(*samlsp.Store).ReplayStore = failingReplayStore{errors.New("the store is down")}

	r := httptest.NewRequest(http.MethodPost, "/saml2/acs", strings.NewReader(url.Values{
		"SAMLResponse": {base64.StdEncoding.EncodeToString(test.SamlResponse)},
	}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Cookie", "saml_KCosLjAyNDY4Ojw-QEJERkhKTE5QUlRWWFpcXmBiZGZoamxucHJ0dnh6="+test.makeTrackedRequest("id-9e61753d64e928af5a7a341a97f420c9"))

	recorder := httptest.NewRecorder()
	output := captureLog(t, func() { test.Middleware.ServeHTTP(recorder, r) })

	require.Equal(t, http.StatusForbidden, recorder.Code)
	assert.Contains(t, output, "the store is down")
	assert.NotContains(t, output, "EncryptedAssertion")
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

type failingReplayStore struct {
	err error
}

func (s failingReplayStore) Consume(context.Context, string, time.Time) error {
	return s.err
}

func (s failingReplayStore) ConsumeAll(context.Context, []saml.ReplayEntry) error {
	return s.err
}

var (
	_ saml.ReplayStore = failingReplayStore{}
)
