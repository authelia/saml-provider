// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"encoding/base64"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestServeSLORefusesReplayedRequest(t *testing.T) {
	testCases := []struct {
		name string
		have func(*testing.T, *Provider, func(*saml.LogoutRequest)) (*http.Request, string)
	}{
		{name: "Redirect", have: redirectLogoutRequest},
		{name: "Post", have: postLogoutRequest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, provider := logoutTestIDP(t)

			response := func(w *httptest.ResponseRecorder) saml.LogoutResponse {
				if tc.name == "Redirect" {
					location, response := redirectedLogoutResponse(t, w)
					assert.True(t, strings.HasPrefix(location.String(), "https://sp.example.com/saml2/slo?"))

					return response
				}

				assert.Contains(t, w.Body.String(), `action="https://sp.example.com/saml2/slo"`)

				_, _, response := postedLogoutResponse(t, w)

				return response
			}

			saml.RandReader = &testRandomReader{}
			r, id := tc.have(t, &test.SP, nil)
			first := response(serveSLO(test, r))
			assertLogoutStatus(t, &first, saml.StatusSuccess, "")
			assert.Len(t, provider.terminated, 1)

			saml.RandReader = &testRandomReader{}
			r, replayedID := tc.have(t, &test.SP, nil)
			require.Equal(t, replayedID, id)

			replayed := response(serveSLO(test, r))
			assert.Equal(t, replayed.InResponseTo, id)
			assertLogoutStatus(t, &replayed, saml.StatusRequester, saml.StatusRequestDenied)

			assert.Len(t, provider.lookups, 1)
			assert.Len(t, provider.terminated, 1)
		})
	}
}

func TestLogoutDoesNotRecordRefusedRequests(t *testing.T) {
	testCases := []struct {
		name         string
		haveUnsigned bool
		haveMutate   func(*saml.LogoutRequest)
	}{
		{name: "Unsigned", haveUnsigned: true},
		{name: "Expired", haveMutate: func(request *saml.LogoutRequest) {
			request.IssueInstant = saml.RelaxedTime{Time: request.IssueInstant.Add(-time.Hour)}
		}},
		{name: "WrongDestination", haveMutate: func(request *saml.LogoutRequest) { request.Destination = "https://other.example.com/slo" }},
		{name: "UnknownIssuer", haveMutate: func(request *saml.LogoutRequest) { request.Issuer.Value = "https://unknown.example.com/metadata" }},
		{name: "NoNameID", haveMutate: func(request *saml.LogoutRequest) { request.NameID = nil }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, provider := soapLogoutTestIDP(t)
			store := newRecordingReplayStore()
			test.Store().ReplayStore = store

			sp := *cloneSP(&test.SP)
			if tc.haveUnsigned {
				spConfig(&sp).SignatureMethod, spConfig(&sp).Key = "", nil
			}

			for range 2 {
				r, _ := postLogoutRequest(t, &sp, tc.haveMutate)
				serveSLO(test, r)

				r, _ = redirectLogoutRequest(t, &sp, tc.haveMutate)
				serveSLO(test, r)

				r, _ = soapLogoutRequest(t, &sp, tc.haveMutate)
				serveSOAPLogout(test, r)
			}

			assert.Equal(t, store.calls(), 0)
			assert.Len(t, provider.terminated, 0)
		})
	}
}

func TestLogoutFailsClosedWhenStoreFails(t *testing.T) {
	test, provider := soapLogoutTestIDP(t)
	store := newRecordingReplayStore()
	store.err = errors.New("connection refused")
	test.Store().ReplayStore = store

	r, id := postLogoutRequest(t, &test.SP, nil)
	_, _, posted := postedLogoutResponse(t, serveSLO(test, r))
	assert.Equal(t, posted.InResponseTo, id)
	assertLogoutStatus(t, &posted, saml.StatusResponder, "")

	r, _ = redirectLogoutRequest(t, &test.SP, nil)
	_, redirected := redirectedLogoutResponse(t, serveSLO(test, r))
	assertLogoutStatus(t, &redirected, saml.StatusResponder, "")

	r, _ = soapLogoutRequest(t, &test.SP, nil)
	assertLogoutStatus(t, soapLogoutResponse(t, serveSOAPLogout(test, r)), saml.StatusResponder, "")

	assert.Equal(t, store.calls(), 3)
	assert.Len(t, provider.lookups, 0)
	assert.Len(t, provider.terminated, 0)
}

func replayTestClock(t *testing.T) func(time.Duration) {
	t.Helper()

	var offset atomic.Int64

	start := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)

	setTestClock(t, func() time.Time { return start.Add(time.Duration(offset.Load())) })

	return func(d time.Duration) { offset.Add(int64(d)) }
}

type recordingReplayStore struct {
	mu       sync.Mutex
	store    *saml.MemoryReplayStore
	keys     []string
	expiries []time.Time
	contexts []context.Context
	err      error
}

func newRecordingReplayStore() *recordingReplayStore {
	return &recordingReplayStore{store: newTestReplayStore(0)}
}

func (s *recordingReplayStore) Consume(ctx context.Context, key string, expires time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.keys = append(s.keys, key)
	s.expiries = append(s.expiries, expires)
	s.contexts = append(s.contexts, ctx)

	if s.err != nil {
		return s.err
	}

	return s.store.Consume(ctx, key, expires)
}

func (s *recordingReplayStore) ConsumeAll(ctx context.Context, entries []saml.ReplayEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, entry := range entries {
		s.keys = append(s.keys, entry.Key)
		s.expiries = append(s.expiries, entry.Expires)
		s.contexts = append(s.contexts, ctx)
	}

	if s.err != nil {
		return s.err
	}

	return s.store.ConsumeAll(ctx, entries)
}

func (s *recordingReplayStore) calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.keys)
}

func replayPostRequest(body []byte, extra url.Values) *http.Request {
	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
	maps.Copy(form, extra)

	r := httptest.NewRequest(http.MethodPost, signatureTestSSOURL, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return r
}

func serveSSO(test *IdentityProviderTest, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	test.IDP.ServeSSO(w, r)

	return w
}

func authnRequestID(t *testing.T, body []byte) string {
	t.Helper()

	start := strings.Index(string(body), ` ID="`)
	require.True(t, start >= 0)

	id, _, _ := strings.Cut(string(body[start+len(` ID="`):]), `"`)

	return id
}
