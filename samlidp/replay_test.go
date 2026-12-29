// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/xmlenc"
)

func TestIDPLimitsTheReplayStoreOfOneServiceProvider(t *testing.T) {
	for binding, send := range manageNameIDBindings {
		testCases := []struct {
			name string
			have bool
		}{{name: "DefaultStore", have: false}, {name: "CustomStore", have: true}}

		for _, tc := range testCases {
			t.Run(binding+"/"+tc.name, func(t *testing.T) {
				test, _ := manageNameIDTestIDP(t)
				store := newTestReplayStore(20)
				store.ServiceProviderLimit = 3

				if tc.have {
					test.Store().ReplayStore = store
				} else {
					test.Store().defaultReplayStore = unsafe.Pointer(store)
				}

				manage := func(id string) saml.Status {
					result := send(t, test, manageNameIDOptions{mutate: func(request *saml.ManageNameIDRequest) { request.ID = id }})
					require.NotNil(t, result.Response)

					return result.Response.Status
				}

				for i := range 3 {
					assert.Equal(t, manage(fmt.Sprintf("id-%d", i)).StatusCode.Value, saml.StatusSuccess)
				}

				for i := 3; i < 30; i++ {
					assert.Equal(t, manage(fmt.Sprintf("id-%d", i)).StatusCode.Value, saml.StatusResponder)
				}

				checkStatus(t, manage("id-0"), saml.StatusRequester, saml.StatusRequestDenied)
				assert.Equal(t, store.Len(), 3)

				test.Config().NameIDProvider = nil
				spConfig(&test.SP).SignatureMethod = ""
				spConfig(&test.SP).SendUnsignedAuthnRequests = true
				useSession(test)

				w, id := serveSSOModified(t, test, func(request *saml.AuthnRequest) { request.ID = "id-login" })
				assertAssertionResponse(t, w, id)

				require.NoError(t, test.IDP.checkReplay(context.Background(), samlcore.ReplayKindLogoutRequest, "https://other.example.com", "id-0", testNow().Add(time.Minute)))
			})
		}
	}
}

func TestArtifactResolutionCountsForTheServiceProvider(t *testing.T) {
	test, _ := artifactTestIDP(t)
	store := saml.NewMemoryReplayStore(0)
	store.Clock, store.ServiceProviderLimit = testClock{}, 1
	test.Store().ReplayStore = store

	first, _ := issueTestArtifact(t, test, &test.SP)
	second, _ := issueTestArtifact(t, test, &test.SP)

	resolve := func(artifact string) *saml.ArtifactResponse {
		r, _ := artifactResolvePost(t, &test.SP, artifact, nil)
		response, _ := artifactResponse(t, serveArtifactResolution(test, r))

		return response
	}

	assert.Equal(t, resolve(first).Status.StatusCode.Value, saml.StatusSuccess)
	assert.Equal(t, resolve(second).Status.StatusCode.Value, saml.StatusResponder)
}

func TestServeSSOLimitsTheReplayStoreOfOnePrincipal(t *testing.T) {
	testCases := []struct {
		name string
		have bool
	}{{name: "DefaultStore", have: false}, {name: "CustomStore", have: true}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			store := newTestReplayStore(8)
			store.PrincipalLimit = 3

			if tc.have {
				test.Store().ReplayStore = store
			} else {
				test.Store().defaultReplayStore = unsafe.Pointer(store)
			}

			var logins int

			serve := func(user, id string) (*httptest.ResponseRecorder, string) {
				useSessionProvider(&test.IDP, &mockSessionProvider{GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session {
					logins++

					return &saml.Session{ID: fmt.Sprintf("session-%d", logins), UserName: user, NameID: user}
				}})

				return serveSSOModified(t, test, func(request *saml.AuthnRequest) { request.ID = id })
			}

			for i := range 3 {
				w, id := serve("mallory", fmt.Sprintf("id-mallory-%d", i))
				assertAssertionResponse(t, w, id)
			}

			for i := 3; i < 20; i++ {
				w, id := serve("mallory", fmt.Sprintf("id-mallory-%d", i))
				assertRequestStatus(t, w, id, saml.StatusResponder, "")
			}

			assert.Equal(t, store.Len(), 3)

			w, id := serve("alice", "id-alice")
			assertAssertionResponse(t, w, id)

			w, id = serve("alice", "id-mallory-0")
			assertRequestStatus(t, w, id, saml.StatusRequester, saml.StatusRequestDenied)
		})
	}
}

func TestReplayPrincipal(t *testing.T) {
	idp := &NewIdentityProviderTest(t, applyKey).IDP
	ctx := context.Background()

	assert.Empty(t, idp.replayPrincipal(ctx, nil))
	assert.Empty(t, idp.replayPrincipal(ctx, &saml.Session{}))

	seen := map[string]bool{}
	session := &saml.Session{}

	for _, set := range []func(){
		func() { session.ID = "x" },
		func() { session.NameID = "x" },
		func() { session.UserName = "x" },
		func() { session.SubjectID = "x" },
		func() { session.PrincipalKey = "x" },
	} {
		set()

		seen[idp.replayPrincipal(ctx, session)] = true
	}

	assert.Len(t, seen, 5)
	assert.Equal(t, idp.replayPrincipal(ctx, session), idp.replayPrincipal(ctx, &saml.Session{ID: "other", PrincipalKey: "x"}))
}

func TestReplayKey(t *testing.T) {
	key := samlcore.ReplayKey(replayKindAuthnRequest, "https://idp.example.com/metadata", "https://sp.example.com/metadata", "id-1")

	assert.True(t, strings.HasPrefix(key, "authnrequest:"))
	assert.True(t, len(key) <= 96)
	assert.Equal(t, key, samlcore.ReplayKey(replayKindAuthnRequest, "https://idp.example.com/metadata", "https://sp.example.com/metadata", "id-1"))

	assert.True(t, samlcore.ReplayKey("kind", "ab", "c") != samlcore.ReplayKey("kind", "a", "bc"))
	assert.True(t, samlcore.ReplayKey("kind", "a", "") != samlcore.ReplayKey("kind", "", "a"))
	assert.True(t, samlcore.ReplayKey("kind", "a") != samlcore.ReplayKey("other", "a"))

	assert.Equal(t, len(samlcore.ReplayKey("kind", strings.Repeat("x", 64*1024))), len(samlcore.ReplayKey("kind", "x")))

	for _, c := range key {
		assert.True(t, c > ' ' && c < 0x7f)
	}
}

func TestMemoryReplayStoreWithClock(t *testing.T) {
	now := testNow()

	testCases := []struct {
		name     string
		have     saml.Clock
		expected int
	}{
		{
			name:     "ShouldRecordForClockBeforeExpiry",
			have:     saml.FixedClock(now),
			expected: 1,
		},
		{
			name: "ShouldNotRecordForClockAfterExpiry",
			have: saml.FixedClock(now.Add(time.Hour)),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := saml.NewMemoryReplayStore(4)
			store.Clock = saml.FixedClock(now.Add(-time.Hour))

			view := store.WithClock(tc.have)

			require.NoError(t, view.Consume(context.Background(), "key", now.Add(time.Minute)))

			assert.Equal(t, tc.expected, store.Len())

			_, principal := view.(PrincipalReplayStore)
			_, serviceProvider := view.(ServiceProviderReplayStore)

			assert.True(t, principal)
			assert.True(t, serviceProvider)

			if tc.expected != 0 {
				assert.ErrorIs(t, store.Consume(context.Background(), "key", now.Add(time.Minute)), saml.ErrReplayed)
				assert.ErrorIs(t, view.Consume(context.Background(), "key", now.Add(time.Minute)), saml.ErrReplayed)
			}
		})
	}
}

func TestIdentityProviderDefaultReplayStore(t *testing.T) {
	idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}

	store := idp.replayStore(context.Background())
	require.NotNil(t, store)
	assert.True(t, store == idp.replayStore(context.Background()))
	assert.Equal(t, saml.DefaultMemoryReplayStoreCapacity, (*saml.MemoryReplayStore)(idp.Store.(*Store).defaultReplayStore).Capacity())

	duplicate := *cloneIDP(idp)
	assert.True(t, duplicate.replayStore(context.Background()) == store)
	assert.True(t, (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}).replayStore(context.Background()) != store)

	custom := newRecordingReplayStore()
	idpStore(idp).ReplayStore = custom
	assert.True(t, idp.replayStore(context.Background()) == saml.ReplayStore(custom))
}

func TestIdentityProviderDefaultReplayStoreConcurrentFirstUse(t *testing.T) {
	idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}
	stores := make([]saml.ReplayStore, 16)

	var wg sync.WaitGroup

	for i := range stores {
		wg.Go(func() {
			stores[i] = idp.replayStore(context.Background())
		})
	}

	wg.Wait()

	for _, store := range stores {
		assert.True(t, store == stores[0])
	}
}

func TestCheckReplayKeysByIssuerKindAndIdentityProvider(t *testing.T) {
	replayTestClock(t)

	idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, MetadataURL: mustParseURL("https://idp.example.com/metadata")}}
	expires := testNow().Add(time.Minute)
	ctx := context.Background()

	require.NoError(t, idp.checkReplay(ctx, replayKindAuthnRequest, "https://sp-a.example.com", "id-1", expires))

	err := idp.checkReplay(ctx, replayKindAuthnRequest, "https://sp-a.example.com", "id-1", expires)
	assert.True(t, errors.Is(err, saml.ErrReplayed))

	status := idp.ErrorStatus(nil, err)
	assert.Equal(t, status.StatusCode.Value, saml.StatusRequester)
	assert.Equal(t, status.StatusCode.StatusCode.Value, saml.StatusRequestDenied)

	require.NoError(t, idp.checkReplay(ctx, replayKindAuthnRequest, "https://sp-b.example.com", "id-1", expires))
	require.NoError(t, idp.checkReplay(ctx, samlcore.ReplayKindLogoutRequest, "https://sp-a.example.com", "id-1", expires))

	other := &Provider{Store: &Store{ReplayStore: idp.replayStore(ctx)}, Config: &Config{Clock: testClock{}, MetadataURL: mustParseURL("https://other.example.com/metadata")}}
	require.NoError(t, other.checkReplay(ctx, replayKindAuthnRequest, "https://sp-a.example.com", "id-1", expires))
}

func TestCheckReplayStoreFailureIsResponder(t *testing.T) {
	replayTestClock(t)

	testCases := []struct {
		name string
		have error
	}{
		{name: "Backend", have: errors.New("connection refused")},
		{name: "Full", have: saml.ErrReplayStoreFull},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := newRecordingReplayStore()
			store.err = tc.have
			idp := &Provider{Store: &Store{ReplayStore: store}, Config: &Config{Clock: testClock{}}}

			err := idp.checkReplay(context.Background(), replayKindAuthnRequest, "https://sp.example.com", "id-1", testNow())
			assert.True(t, errors.Is(err, tc.have))
			assert.False(t, errors.Is(err, saml.ErrReplayed))

			assert.True(t, errors.Is(err, saml.ErrServerError))

			status := idp.ErrorStatus(nil, err)
			assert.Equal(t, status.StatusCode.Value, saml.StatusResponder)
			assert.Nil(t, status.StatusCode.StatusCode)
		})
	}
}

func TestServeSSORefusesReplayedPost(t *testing.T) {
	test := signatureTestIDP(t)
	useSession(test)

	body := signedPostBody(t, &test.SP, nil)
	id := authnRequestID(t, body)

	assertAssertionResponse(t, serveSSO(test, replayPostRequest(body, nil)), id)

	for range 2 {
		w := serveSSO(test, replayPostRequest(body, nil))
		assertRequestStatus(t, w, id, saml.StatusRequester, saml.StatusRequestDenied)
		assert.Contains(t, w.Body.String(), `action="https://sp.example.com/saml2/acs"`)
	}

	other := signedPostBody(t, &test.SP, nil)
	require.True(t, authnRequestID(t, other) != id)
	assertAssertionResponse(t, serveSSO(test, replayPostRequest(other, nil)), authnRequestID(t, other))
}

func TestServeSSORefusesReplayedUnsignedPost(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	useSession(test)

	w, id := serveSSOModified(t, test, func(*saml.AuthnRequest) {})
	assertAssertionResponse(t, w, id)

	saml.RandReader = &testRandomReader{}

	w, replayedID := serveSSOModified(t, test, func(request *saml.AuthnRequest) { request.ID = id })
	assert.Equal(t, replayedID, id)
	assertRequestStatus(t, w, id, saml.StatusRequester, saml.StatusRequestDenied)
}

func TestServeSSORefusesReplayedRedirect(t *testing.T) {
	test := signatureTestIDP(t)
	useSession(test)

	u := signedRedirectURL(t, test)

	first := serveSSO(test, httptest.NewRequest(http.MethodGet, u.String(), nil))
	require.Equal(t, first.Code, http.StatusOK, "body: %s", first.Body.String())

	_, response := postedResponse(t, first.Body.String())
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)

	id := response.InResponseTo

	assertRequestStatus(t, serveSSO(test, httptest.NewRequest(http.MethodGet, u.String(), nil)), id, saml.StatusRequester, saml.StatusRequestDenied)

	replay := replayPostRequest([]byte("<ignored/>"), url.Values{saml.RedirectQueryFormField: {u.RawQuery}})
	assertRequestStatus(t, serveSSO(test, replay), id, saml.StatusRequester, saml.StatusRequestDenied)
}

func TestServeSSOAllowsRequestRepresentedAfterLogin(t *testing.T) {
	testCases := []struct {
		name string
		have bool
	}{{name: "Session", have: false}, {name: "Forced", have: true}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := signatureTestIDP(t)
			store := newRecordingReplayStore()
			test.Store().ReplayStore = store

			provider := &loginFormSessionProvider{}
			useSessionProvider(&test.IDP, provider)

			body := signedPostBody(t, &test.SP, func(request *saml.AuthnRequest) {
				if tc.have {
					forceAuthn := true
					request.ForceAuthn = &forceAuthn
				}
			})
			id := authnRequestID(t, body)

			for range 3 {
				w := serveSSO(test, replayPostRequest(body, nil))
				assert.Equal(t, w.Code, http.StatusOK)
				assert.Equal(t, w.Body.String(), "login form")
			}

			assert.Equal(t, store.calls(), 0)

			if tc.have {
				provider.session = &saml.Session{ID: "e01d", UserName: "alice", NameID: "alice", CreateTime: testNow().Add(-time.Hour)}

				assertRequestStatus(t, serveSSO(test, replayPostRequest(body, nil)), id, saml.StatusResponder, saml.StatusAuthnFailed)
				assert.Equal(t, store.calls(), 0)
			}

			provider.session = &saml.Session{ID: "f00f00", UserName: "alice", NameID: "alice", CreateTime: testNow()}

			assertAssertionResponse(t, serveSSO(test, replayPostRequest(body, url.Values{"password": {"correct"}})), id)
			assert.Equal(t, store.calls(), 1)

			assertRequestStatus(t, serveSSO(test, replayPostRequest(body, url.Values{"password": {"correct"}})), id, saml.StatusRequester, saml.StatusRequestDenied)
		})
	}
}

func TestServeSSODoesNotRecordUnansweredRequests(t *testing.T) {
	testCases := []struct {
		name       string
		haveMutate func(*saml.AuthnRequest)
		haveBody   func([]byte) []byte
		expected   int
	}{
		{name: "NoSession", expected: http.StatusOK},
		{name: "PassiveWithoutSession", expected: http.StatusOK, haveMutate: func(request *saml.AuthnRequest) {
			isPassive := true
			request.IsPassive = &isPassive
		}},
		{name: "Expired", expected: http.StatusOK, haveMutate: func(request *saml.AuthnRequest) {
			request.IssueInstant = saml.RelaxedTime{Time: request.IssueInstant.Add(-time.Hour)}
		}},
		{name: "WrongDestination", expected: http.StatusOK, haveMutate: func(request *saml.AuthnRequest) {
			request.Destination = "https://other.example.com/saml/sso"
		}},
		{name: "UnknownIssuer", expected: http.StatusBadRequest, haveMutate: func(request *saml.AuthnRequest) {
			request.Issuer.Value = "https://unknown.example.com/metadata"
		}},
		{name: "InvalidSignature", expected: http.StatusBadRequest, haveBody: func(body []byte) []byte {
			return []byte(strings.Replace(string(body), `ForceAuthn="false"`, `ForceAuthn="true"`, 1))
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := signatureTestIDP(t)
			store := newRecordingReplayStore()
			test.Store().ReplayStore = store
			useSessionProvider(&test.IDP, &loginFormSessionProvider{})

			body := signedPostBody(t, &test.SP, func(request *saml.AuthnRequest) {
				forceAuthn := false
				request.ForceAuthn = &forceAuthn

				if tc.haveMutate != nil {
					tc.haveMutate(request)
				}
			})
			if tc.haveBody != nil {
				body = tc.haveBody(body)
			}

			for range 2 {
				w := serveSSO(test, replayPostRequest(body, nil))
				assert.Equal(t, w.Code, tc.expected, "body: %s", w.Body.String())
			}

			assert.Equal(t, store.calls(), 0)
		})
	}
}

func TestServeSSORecordsRequestUntilItExpires(t *testing.T) {
	testCases := []struct {
		name string
		have time.Duration
	}{{name: "Default", have: 0}, {name: "Configured", have: 10 * time.Minute}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := signatureTestIDP(t)
			useSession(test)

			store := newRecordingReplayStore()
			test.Store().ReplayStore = store
			test.Config().MaxAuthnRequestAge = tc.have

			issued := testNow().Add(-30 * time.Second)
			body := signedPostBody(t, &test.SP, func(request *saml.AuthnRequest) { request.IssueInstant = saml.RelaxedTime{Time: issued} })

			r := replayPostRequest(body, nil)
			ctx := context.WithValue(r.Context(), replayTestContextKey{}, "value")
			assertAssertionResponse(t, serveSSO(test, r.WithContext(ctx)), authnRequestID(t, body))

			if tc.have == 0 {
				tc.have = saml.DefaultMaxIssueDelay
			}

			require.Equal(t, store.calls(), 1)
			assert.True(t, store.expiries[0].Equal(issued.Add(tc.have).Add(2*timeutil.DefaultMaxClockSkew)), "expires %s", store.expiries[0])
			assert.Equal(t, store.contexts[0].Value(replayTestContextKey{}), "value")
			assert.Equal(t, store.keys[0], samlcore.ReplayKey(replayKindAuthnRequest,
				test.Config().MetadataURL.String(), spConfig(&test.SP).MetadataURL.String(), authnRequestID(t, body)))
		})
	}
}

func TestServeSSOFailsClosedWhenStoreFails(t *testing.T) {
	testCases := []struct {
		name string
		have error
	}{
		{name: "Backend", have: errors.New("connection refused")},
		{name: "Full", have: saml.ErrReplayStoreFull},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := signatureTestIDP(t)
			useSession(test)

			store := newRecordingReplayStore()
			store.err = tc.have
			test.Store().ReplayStore = store

			body := signedPostBody(t, &test.SP, nil)
			id := authnRequestID(t, body)

			assertRequestStatus(t, serveSSO(test, replayPostRequest(body, nil)), id, saml.StatusResponder, "")

			store.err = nil

			assertAssertionResponse(t, serveSSO(test, replayPostRequest(body, nil)), id)
		})
	}
}

func TestServeSSOWrappedReplayError(t *testing.T) {
	test := signatureTestIDP(t)
	useSession(test)

	store := newRecordingReplayStore()
	store.err = fmt.Errorf("key exists: %w", saml.ErrReplayed)
	test.Store().ReplayStore = store

	body := signedPostBody(t, &test.SP, nil)

	assertRequestStatus(t, serveSSO(test, replayPostRequest(body, nil)), authnRequestID(t, body), saml.StatusRequester, saml.StatusRequestDenied)
}

func TestServeSSOConcurrentReplayIsAnsweredOnce(t *testing.T) {
	test := signatureTestIDP(t)
	useSession(test)

	body := signedPostBody(t, &test.SP, nil)

	previousRand, previousEncryptionRand := saml.RandReader, xmlenc.RandReader

	t.Cleanup(func() { saml.RandReader, xmlenc.RandReader = previousRand, previousEncryptionRand })

	saml.RandReader, xmlenc.RandReader = rand.Reader, rand.Reader

	const workers = 16

	recorders := make([]*httptest.ResponseRecorder, workers)

	var wg sync.WaitGroup

	for i := range recorders {
		wg.Go(func() {
			recorders[i] = serveSSO(test, replayPostRequest(body, nil))
		})
	}

	wg.Wait()

	var answered, refused int

	for _, w := range recorders {
		_, response := postedResponse(t, w.Body.String())

		switch response.Status.StatusCode.Value {
		case saml.StatusSuccess:
			answered++
		case saml.StatusRequester:
			refused++
		}
	}

	assert.Equal(t, answered, 1)
	assert.Equal(t, refused, workers-1)
}

func TestIdpAuthnRequestCheckReplay(t *testing.T) {
	test := signatureTestIDP(t)
	body := signedPostBody(t, &test.SP, nil)

	validated := func() *AuthnRequest {
		req, err := NewAuthnRequest(&test.IDP, replayPostRequest(body, nil))
		require.NoError(t, err)
		require.NoError(t, req.Validate())

		return req
	}

	require.NoError(t, validated().CheckReplay())

	err := validated().CheckReplay()
	assert.True(t, errors.Is(err, saml.ErrReplayed))

	top, second := errorCodes(err)
	assert.Equal(t, top, saml.StatusRequester)
	assert.Equal(t, second, saml.StatusRequestDenied)

	req := validated()
	req.HTTPRequest = nil
	assert.True(t, errors.Is(req.CheckReplay(), saml.ErrReplayed))
}

func TestServeSOAPLogoutRefusesReplayedRequest(t *testing.T) {
	test, provider := soapLogoutTestIDP(t)

	el, id := soapLogoutRequestElement(t, &test.SP, nil)
	body := soapLogoutEnvelope(t, el)

	first := soapLogoutResponse(t, serveSOAPLogout(test, soapLogoutPost(body)))
	assertLogoutStatus(t, first, saml.StatusSuccess, "")
	assert.Len(t, provider.terminated, 1)

	replayed := soapLogoutResponse(t, serveSOAPLogout(test, soapLogoutPost(body)))
	assert.Equal(t, replayed.InResponseTo, id)
	assertLogoutStatus(t, replayed, saml.StatusRequester, saml.StatusRequestDenied)
	assert.Len(t, provider.lookups, 1)
	assert.Len(t, provider.terminated, 1)

	assert.True(t, errors.Is(test.IDP.checkReplay(context.Background(), samlcore.ReplayKindLogoutRequest,
		spConfig(&test.SP).MetadataURL.String(), id, testNow()), saml.ErrReplayed))
}

func TestLogoutRecordsRequestUntilItExpires(t *testing.T) {
	testCases := []struct {
		name             string
		haveNotOnOrAfter time.Duration
		haveExpires      time.Duration
	}{
		{name: "IssueInstant", haveExpires: saml.DefaultMaxIssueDelay},
		{name: "EarlierNotOnOrAfter", haveNotOnOrAfter: 20 * time.Second, haveExpires: 20 * time.Second},
		{name: "LaterNotOnOrAfter", haveNotOnOrAfter: time.Hour, haveExpires: saml.DefaultMaxIssueDelay},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, _ := soapLogoutTestIDP(t)
			store := newRecordingReplayStore()
			test.Store().ReplayStore = store

			var issued time.Time

			r, id := soapLogoutRequest(t, &test.SP, func(request *saml.LogoutRequest) {
				issued = request.IssueInstant.Time

				if tc.haveNotOnOrAfter != 0 {
					notOnOrAfter := issued.Add(tc.haveNotOnOrAfter)
					request.NotOnOrAfter = &saml.RelaxedTime{Time: notOnOrAfter}
				}
			})

			assertLogoutStatus(t, soapLogoutResponse(t, serveSOAPLogout(test, r)), saml.StatusSuccess, "")

			require.Equal(t, store.calls(), 1)
			assert.True(t, store.expiries[0].Equal(issued.Add(tc.haveExpires).Add(2*timeutil.DefaultMaxClockSkew)), "expires %s", store.expiries[0])
			assert.Equal(t, store.keys[0], samlcore.ReplayKey(samlcore.ReplayKindLogoutRequest,
				test.Config().MetadataURL.String(), spConfig(&test.SP).MetadataURL.String(), id))
		})
	}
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

func assertAssertionResponse(t *testing.T, w *httptest.ResponseRecorder, id string) {
	t.Helper()

	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	_, response := postedResponse(t, w.Body.String())

	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	assert.True(t, response.Assertion != nil || response.EncryptedAssertion != nil)
}

func authnRequestID(t *testing.T, body []byte) string {
	t.Helper()

	start := strings.Index(string(body), ` ID="`)
	require.True(t, start >= 0)

	id, _, _ := strings.Cut(string(body[start+len(` ID="`):]), `"`)

	return id
}

type loginFormSessionProvider struct {
	session *saml.Session
}

func (p *loginFormSessionProvider) GetSession(_ context.Context, w http.ResponseWriter, _ *http.Request, _ *AuthnRequest) (*saml.Session, error) {
	if p.session == nil {
		_, _ = w.Write([]byte("login form"))
	}

	return p.session, nil
}

func (p *loginFormSessionProvider) GetForcedSession(ctx context.Context, w http.ResponseWriter, r *http.Request, req *AuthnRequest) (*saml.Session, error) {
	return p.GetSession(ctx, w, r, req)
}

func (p *loginFormSessionProvider) GetPassiveSession(context.Context, *http.Request, *AuthnRequest) (*saml.Session, error) {
	return p.session, nil
}

type replayTestContextKey struct{}
