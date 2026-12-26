// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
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

	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/xmlenc"
)

func TestMemoryReplayStoreRefusesSecondUse(t *testing.T) {
	replayTestClock(t)

	store := newTestReplayStore(8)
	expires := testNow().Add(time.Minute)

	require.NoError(t, store.Consume(context.Background(), "kind:a", expires))
	assert.True(t, errors.Is(store.Consume(context.Background(), "kind:a", expires), ErrReplayed))
	assert.True(t, errors.Is(store.Consume(context.Background(), "kind:a", expires.Add(time.Hour)), ErrReplayed))
	require.NoError(t, store.Consume(context.Background(), "kind:b", expires))
	require.NoError(t, store.Consume(context.Background(), "other:a", expires))
	assert.Equal(t, store.Len(), 3)
}

func TestMemoryReplayStoreForgetsExpiredKeys(t *testing.T) {
	advance := replayTestClock(t)

	store := newTestReplayStore(8)

	require.NoError(t, store.Consume(context.Background(), "kind:short", testNow().Add(time.Minute)))
	require.NoError(t, store.Consume(context.Background(), "kind:long", testNow().Add(time.Hour)))

	advance(time.Minute - time.Nanosecond)
	assert.True(t, errors.Is(store.Consume(context.Background(), "kind:short", testNow().Add(time.Minute)), ErrReplayed))

	advance(time.Nanosecond)
	require.NoError(t, store.Consume(context.Background(), "kind:short", testNow().Add(time.Minute)))
	assert.True(t, errors.Is(store.Consume(context.Background(), "kind:long", testNow().Add(time.Hour)), ErrReplayed))
	assert.Equal(t, store.Len(), 2)

	advance(2 * time.Hour)
	require.NoError(t, store.Consume(context.Background(), "kind:other", testNow().Add(time.Minute)))
	assert.Equal(t, store.Len(), 1)
}

func TestMemoryReplayStoreDoesNotRecordExpiredKey(t *testing.T) {
	replayTestClock(t)

	store := newTestReplayStore(8)

	require.NoError(t, store.Consume(context.Background(), "kind:a", testNow()))
	require.NoError(t, store.Consume(context.Background(), "kind:a", testNow().Add(-time.Minute)))
	assert.Equal(t, store.Len(), 0)
}

func TestMemoryReplayStoreIsBounded(t *testing.T) {
	advance := replayTestClock(t)

	store := newTestReplayStore(100)
	expires := testNow().Add(time.Minute)

	long := strings.Repeat("x", 64*1024)

	var full int

	for i := range 10000 {
		switch err := store.Consume(context.Background(), fmt.Sprintf("kind:%s%d", long, i), expires); {
		case errors.Is(err, ErrReplayStoreFull):
			full++
		default:
			require.NoError(t, err)
		}
	}

	assert.Equal(t, full, 9900)
	assert.Equal(t, store.Len(), 100)
	assert.True(t, len(store.queue) == 100 && cap(store.queue) < 1000)

	assert.True(t, errors.Is(store.Consume(context.Background(), "kind:"+long+"0", expires), ErrReplayed))
	assert.False(t, errors.Is(ErrReplayStoreFull, ErrReplayed))

	advance(time.Minute)
	require.NoError(t, store.Consume(context.Background(), "kind:new", testNow().Add(time.Minute)))
	assert.Equal(t, store.Len(), 1)
}

func TestMemoryReplayStorePrincipalLimit(t *testing.T) {
	advance := replayTestClock(t)
	ctx := context.Background()

	store := newTestReplayStore(8)
	store.PrincipalLimit = 2

	short, long := testNow().Add(time.Minute), testNow().Add(time.Hour)

	require.NoError(t, store.ConsumeForPrincipal(ctx, "a", "kind:1", short))
	require.NoError(t, store.ConsumeForPrincipal(ctx, "a", "kind:2", long))
	assert.ErrorIs(t, store.ConsumeForPrincipal(ctx, "a", "kind:3", long), ErrReplayPrincipalLimit)
	assert.ErrorIs(t, store.ConsumeForPrincipal(ctx, "a", "kind:1", long), ErrReplayed)
	assert.ErrorIs(t, store.ConsumeForPrincipal(ctx, "b", "kind:1", long), ErrReplayed)
	assert.ErrorIs(t, store.Consume(ctx, "kind:1", long), ErrReplayed)
	assert.Equal(t, store.Len(), 2)

	require.NoError(t, store.ConsumeForPrincipal(ctx, "b", "kind:3", short))
	require.NoError(t, store.Consume(ctx, "kind:4", short))

	advance(time.Minute)
	require.NoError(t, store.ConsumeForPrincipal(ctx, "a", "kind:5", long))
	assert.ErrorIs(t, store.ConsumeForPrincipal(ctx, "a", "kind:6", long), ErrReplayPrincipalLimit)
	assert.Len(t, store.shares, 1)

	advance(time.Hour)
	require.NoError(t, store.Consume(ctx, "kind:7", testNow().Add(time.Minute)))
	assert.Empty(t, store.shares)
}

func TestMemoryReplayStorePrincipalLimitDefaultAndOff(t *testing.T) {
	replayTestClock(t)

	for limit, accepted := range map[int]int{0: DefaultMemoryReplayStorePrincipalLimit, -1: 1000} {
		store := newTestReplayStore(1000)
		store.PrincipalLimit = limit

		for i := range 1000 {
			err := store.ConsumeForPrincipal(context.Background(), "a", fmt.Sprintf("kind:%d", i), testNow().Add(time.Minute))
			if i < accepted {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrReplayPrincipalLimit)
			}
		}
	}
}

func TestMemoryReplayStoreServiceProviderLimit(t *testing.T) {
	advance := replayTestClock(t)
	ctx := context.Background()

	store := newTestReplayStore(8)
	store.PrincipalLimit = 1

	short, long := testNow().Add(time.Minute), testNow().Add(time.Hour)

	require.NoError(t, store.ConsumeForServiceProvider(ctx, "a", "kind:1", short))
	require.NoError(t, store.ConsumeForServiceProvider(ctx, "a", "kind:2", long))
	assert.ErrorIs(t, store.ConsumeForServiceProvider(ctx, "a", "kind:3", long), ErrReplayServiceProviderLimit)
	assert.ErrorIs(t, store.ConsumeForServiceProvider(ctx, "a", "kind:1", long), ErrReplayed)
	assert.ErrorIs(t, store.ConsumeForServiceProvider(ctx, "b", "kind:1", long), ErrReplayed)

	require.NoError(t, store.ConsumeForServiceProvider(ctx, "b", "kind:3", short))
	require.NoError(t, store.ConsumeForPrincipal(ctx, "a", "kind:4", short), "a principal has a share of its own")
	assert.ErrorIs(t, store.ConsumeForPrincipal(ctx, "a", "kind:5", short), ErrReplayPrincipalLimit)

	advance(time.Minute)
	require.NoError(t, store.ConsumeForServiceProvider(ctx, "a", "kind:6", long))
	assert.ErrorIs(t, store.ConsumeForServiceProvider(ctx, "a", "kind:7", long), ErrReplayServiceProviderLimit)
	assert.Len(t, store.shares, 1)

	advance(time.Hour)
	require.NoError(t, store.Consume(ctx, "kind:8", testNow().Add(time.Minute)))
	assert.Empty(t, store.shares)
}

func TestMemoryReplayStoreServiceProviderLimitDefaultAndOff(t *testing.T) {
	replayTestClock(t)

	for name, tc := range map[string]struct{ capacity, limit, accepted int }{
		"default":            {100, 0, 25},
		"default of a small": {2, 0, 1},
		"set":                {100, 40, 40},
		"off":                {100, -1, 100},
	} {
		t.Run(name, func(t *testing.T) {
			store := newTestReplayStore(tc.capacity)
			store.ServiceProviderLimit = tc.limit

			accepted := 0

			for i := range 200 {
				if store.ConsumeForServiceProvider(context.Background(), "a", fmt.Sprintf("kind:%d", i), testNow().Add(time.Minute)) == nil {
					accepted++
				}
			}

			assert.Equal(t, accepted, tc.accepted)
		})
	}
}

func TestIDPLimitsTheReplayStoreOfOneServiceProvider(t *testing.T) {
	for binding, send := range manageNameIDBindings {
		for name, custom := range map[string]bool{"default store": false, "custom store": true} {
			t.Run(binding+"/"+name, func(t *testing.T) {
				test, _ := manageNameIDTestIDP(t)
				store := newTestReplayStore(20)
				store.ServiceProviderLimit = 3

				if custom {
					test.Store().ReplayStore = store
				} else {
					test.Store().defaultReplayStore = unsafe.Pointer(store)
				}

				manage := func(id string) Status {
					result := send(t, test, manageNameIDOptions{mutate: func(request *ManageNameIDRequest) { request.ID = id }})
					require.NotNil(t, result.Response)

					return result.Response.Status
				}

				for i := range 3 {
					assert.Equal(t, manage(fmt.Sprintf("id-%d", i)).StatusCode.Value, StatusSuccess)
				}

				for i := 3; i < 30; i++ {
					assert.Equal(t, manage(fmt.Sprintf("id-%d", i)).StatusCode.Value, StatusResponder)
				}

				checkStatus(t, manage("id-0"), StatusRequester, StatusRequestDenied)
				assert.Equal(t, store.Len(), 3)

				test.Config().NameIDProvider = nil
				spConfig(&test.SP).SignatureMethod = ""
				spConfig(&test.SP).SendUnsignedAuthnRequests = true
				useSession(test)

				w, id := serveSSOModified(t, test, func(request *AuthnRequest) { request.ID = "id-login" })
				assertAssertionResponse(t, w, id)

				require.NoError(t, test.IDP.checkReplay(context.Background(), replayKindLogoutRequest, "https://other.example.com", "id-0", testNow().Add(time.Minute)))
			})
		}
	}
}

func TestArtifactResolutionCountsForTheServiceProvider(t *testing.T) {
	test, _ := artifactTestIDP(t)
	store := NewMemoryReplayStore(0)
	store.Clock, store.ServiceProviderLimit = testClock{}, 1
	test.Store().ReplayStore = store

	first, _ := issueTestArtifact(t, test, &test.SP)
	second, _ := issueTestArtifact(t, test, &test.SP)

	resolve := func(artifact string) *ArtifactResponse {
		r, _ := artifactResolvePost(t, &test.SP, artifact, nil)
		response, _ := artifactResponse(t, serveArtifactResolution(test, r))

		return response
	}

	assert.Equal(t, resolve(first).Status.StatusCode.Value, StatusSuccess)
	assert.Equal(t, resolve(second).Status.StatusCode.Value, StatusResponder)
}

func TestServeSSOLimitsTheReplayStoreOfOnePrincipal(t *testing.T) {
	for name, custom := range map[string]bool{"default store": false, "custom store": true} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			store := newTestReplayStore(8)
			store.PrincipalLimit = 3

			if custom {
				test.Store().ReplayStore = store
			} else {
				test.Store().defaultReplayStore = unsafe.Pointer(store)
			}

			var logins int

			serve := func(user, id string) (*httptest.ResponseRecorder, string) {
				useSessionProvider(&test.IDP, &mockSessionProvider{GetSessionFunc: func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session {
					logins++

					return &Session{ID: fmt.Sprintf("session-%d", logins), UserName: user, NameID: user}
				}})

				return serveSSOModified(t, test, func(request *AuthnRequest) { request.ID = id })
			}

			for i := range 3 {
				w, id := serve("mallory", fmt.Sprintf("id-mallory-%d", i))
				assertAssertionResponse(t, w, id)
			}

			for i := 3; i < 20; i++ {
				w, id := serve("mallory", fmt.Sprintf("id-mallory-%d", i))
				assertRequestStatus(t, w, id, StatusResponder, "")
			}

			assert.Equal(t, store.Len(), 3)

			w, id := serve("alice", "id-alice")
			assertAssertionResponse(t, w, id)

			w, id = serve("alice", "id-mallory-0")
			assertRequestStatus(t, w, id, StatusRequester, StatusRequestDenied)
		})
	}
}

func TestReplayPrincipal(t *testing.T) {
	idp := &NewIdentityProviderTest(t, applyKey).IDP
	ctx := context.Background()

	assert.Empty(t, idp.replayPrincipal(ctx, nil))
	assert.Empty(t, idp.replayPrincipal(ctx, &Session{}))

	seen := map[string]bool{}
	session := &Session{}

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
	assert.Equal(t, idp.replayPrincipal(ctx, session), idp.replayPrincipal(ctx, &Session{ID: "other", PrincipalKey: "x"}))
}

func TestNewMemoryReplayStoreDefaultCapacity(t *testing.T) {
	assert.Equal(t, newTestReplayStore(0).capacity, DefaultMemoryReplayStoreCapacity)
	assert.Equal(t, newTestReplayStore(-1).capacity, DefaultMemoryReplayStoreCapacity)
	assert.Equal(t, newTestReplayStore(7).capacity, 7)
}

func TestMemoryReplayStoreConcurrentUse(t *testing.T) {
	replayTestClock(t)

	store := newTestReplayStore(0)
	expires := testNow().Add(time.Minute)

	const workers = 32

	var (
		wg       sync.WaitGroup
		accepted atomic.Int64
		replayed atomic.Int64
	)

	for worker := range workers {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for i := range 100 {
				for _, key := range []string{fmt.Sprintf("kind:shared-%d", i), fmt.Sprintf("kind:own-%d-%d", worker, i)} {
					switch err := store.Consume(context.Background(), key, expires); {
					case err == nil:
						accepted.Add(1)
					case errors.Is(err, ErrReplayed):
						replayed.Add(1)
					default:
						t.Errorf("unexpected error: %s", err)
					}
				}
			}
		}()
	}

	wg.Wait()

	assert.Equal(t, accepted.Load(), int64(100+workers*100))
	assert.Equal(t, replayed.Load(), int64((workers-1)*100))
	assert.Equal(t, store.Len(), 100+workers*100)
}

func TestReplayKey(t *testing.T) {
	key := replayKey(replayKindAuthnRequest, "https://idp.example.com/metadata", "https://sp.example.com/metadata", "id-1")

	assert.True(t, strings.HasPrefix(key, "authnrequest:"))
	assert.True(t, len(key) <= 96)
	assert.Equal(t, key, replayKey(replayKindAuthnRequest, "https://idp.example.com/metadata", "https://sp.example.com/metadata", "id-1"))

	assert.True(t, replayKey("kind", "ab", "c") != replayKey("kind", "a", "bc"))
	assert.True(t, replayKey("kind", "a", "") != replayKey("kind", "", "a"))
	assert.True(t, replayKey("kind", "a") != replayKey("other", "a"))

	assert.Equal(t, len(replayKey("kind", strings.Repeat("x", 64*1024))), len(replayKey("kind", "x")))

	for _, c := range key {
		assert.True(t, c > ' ' && c < 0x7f)
	}
}

func TestMemoryReplayStoreWithClock(t *testing.T) {
	now := testNow()

	testCases := []struct {
		name     string
		have     Clock
		expected int
	}{
		{
			name:     "ShouldRecordForClockBeforeExpiry",
			have:     FixedClock(now),
			expected: 1,
		},
		{
			name: "ShouldNotRecordForClockAfterExpiry",
			have: FixedClock(now.Add(time.Hour)),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := NewMemoryReplayStore(4)
			store.Clock = FixedClock(now.Add(-time.Hour))

			view := store.WithClock(tc.have)

			require.NoError(t, view.Consume(context.Background(), "key", now.Add(time.Minute)))

			assert.Equal(t, tc.expected, store.Len())

			_, principal := view.(PrincipalReplayStore)
			_, serviceProvider := view.(ServiceProviderReplayStore)

			assert.True(t, principal)
			assert.True(t, serviceProvider)

			if tc.expected != 0 {
				assert.ErrorIs(t, store.Consume(context.Background(), "key", now.Add(time.Minute)), ErrReplayed)
				assert.ErrorIs(t, view.Consume(context.Background(), "key", now.Add(time.Minute)), ErrReplayed)
			}
		})
	}
}

func TestIdentityProviderDefaultReplayStore(t *testing.T) {
	idp := &IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}}}

	store := idp.replayStore(context.Background())
	require.NotNil(t, store)
	assert.True(t, store == idp.replayStore(context.Background()))
	assert.Equal(t, DefaultMemoryReplayStoreCapacity, (*MemoryReplayStore)(idp.Store.(*IdentityProviderStore).defaultReplayStore).Capacity())

	duplicate := *cloneIDP(idp)
	assert.True(t, duplicate.replayStore(context.Background()) == store)
	assert.True(t, (&IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}}}).replayStore(context.Background()) != store)

	custom := newRecordingReplayStore()
	idpStore(idp).ReplayStore = custom
	assert.True(t, idp.replayStore(context.Background()) == ReplayStore(custom))
}

func TestIdentityProviderDefaultReplayStoreConcurrentFirstUse(t *testing.T) {
	idp := &IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}}}
	stores := make([]ReplayStore, 16)

	var wg sync.WaitGroup

	for i := range stores {
		wg.Add(1)

		go func() {
			defer wg.Done()

			stores[i] = idp.replayStore(context.Background())
		}()
	}

	wg.Wait()

	for _, store := range stores {
		assert.True(t, store == stores[0])
	}
}

func TestCheckReplayKeysByIssuerKindAndIdentityProvider(t *testing.T) {
	replayTestClock(t)

	idp := &IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}, MetadataURL: mustParseURL("https://idp.example.com/metadata")}}
	expires := testNow().Add(time.Minute)
	ctx := context.Background()

	require.NoError(t, idp.checkReplay(ctx, replayKindAuthnRequest, "https://sp-a.example.com", "id-1", expires))

	err := idp.checkReplay(ctx, replayKindAuthnRequest, "https://sp-a.example.com", "id-1", expires)
	assert.True(t, errors.Is(err, ErrReplayed))

	status := idp.ErrorStatus(nil, err)
	assert.Equal(t, status.StatusCode.Value, StatusRequester)
	assert.Equal(t, status.StatusCode.StatusCode.Value, StatusRequestDenied)

	require.NoError(t, idp.checkReplay(ctx, replayKindAuthnRequest, "https://sp-b.example.com", "id-1", expires))
	require.NoError(t, idp.checkReplay(ctx, replayKindLogoutRequest, "https://sp-a.example.com", "id-1", expires))

	other := &IdentityProvider{Store: &IdentityProviderStore{ReplayStore: idp.replayStore(ctx)}, Config: &IdentityProviderConfig{Clock: testClock{}, MetadataURL: mustParseURL("https://other.example.com/metadata")}}
	require.NoError(t, other.checkReplay(ctx, replayKindAuthnRequest, "https://sp-a.example.com", "id-1", expires))
}

func TestCheckReplayStoreFailureIsResponder(t *testing.T) {
	replayTestClock(t)

	for name, storeErr := range map[string]error{
		"backend": errors.New("connection refused"),
		"full":    ErrReplayStoreFull,
	} {
		t.Run(name, func(t *testing.T) {
			store := newRecordingReplayStore()
			store.err = storeErr
			idp := &IdentityProvider{Store: &IdentityProviderStore{ReplayStore: store}, Config: &IdentityProviderConfig{Clock: testClock{}}}

			err := idp.checkReplay(context.Background(), replayKindAuthnRequest, "https://sp.example.com", "id-1", testNow())
			assert.True(t, errors.Is(err, storeErr))
			assert.False(t, errors.Is(err, ErrReplayed))

			assert.True(t, errors.Is(err, ErrServerError))

			status := idp.ErrorStatus(nil, err)
			assert.Equal(t, status.StatusCode.Value, StatusResponder)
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
		assertRequestStatus(t, w, id, StatusRequester, StatusRequestDenied)
		assert.Contains(t, w.Body.String(), `action="https://sp.example.com/saml2/acs"`)
	}

	other := signedPostBody(t, &test.SP, nil)
	require.True(t, authnRequestID(t, other) != id)
	assertAssertionResponse(t, serveSSO(test, replayPostRequest(other, nil)), authnRequestID(t, other))
}

func TestServeSSORefusesReplayedUnsignedPost(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	useSession(test)

	w, id := serveSSOModified(t, test, func(*AuthnRequest) {})
	assertAssertionResponse(t, w, id)

	RandReader = &testRandomReader{}

	w, replayedID := serveSSOModified(t, test, func(request *AuthnRequest) { request.ID = id })
	assert.Equal(t, replayedID, id)
	assertRequestStatus(t, w, id, StatusRequester, StatusRequestDenied)
}

func TestServeSSORefusesReplayedRedirect(t *testing.T) {
	test := signatureTestIDP(t)
	useSession(test)

	u := signedRedirectURL(t, test)

	first := serveSSO(test, httptest.NewRequest(http.MethodGet, u.String(), nil))
	require.Equal(t, first.Code, http.StatusOK, "body: %s", first.Body.String())

	_, response := postedResponse(t, first.Body.String())
	assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)

	id := response.InResponseTo

	assertRequestStatus(t, serveSSO(test, httptest.NewRequest(http.MethodGet, u.String(), nil)), id, StatusRequester, StatusRequestDenied)

	replay := replayPostRequest([]byte("<ignored/>"), url.Values{RedirectQueryFormField: {u.RawQuery}})
	assertRequestStatus(t, serveSSO(test, replay), id, StatusRequester, StatusRequestDenied)
}

func TestServeSSOAllowsRequestRepresentedAfterLogin(t *testing.T) {
	for name, forced := range map[string]bool{"session": false, "forced": true} {
		t.Run(name, func(t *testing.T) {
			test := signatureTestIDP(t)
			store := newRecordingReplayStore()
			test.Store().ReplayStore = store

			provider := &loginFormSessionProvider{}
			useSessionProvider(&test.IDP, provider)

			body := signedPostBody(t, &test.SP, func(request *AuthnRequest) {
				if forced {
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

			provider.session = &Session{ID: "f00f00", UserName: "alice", NameID: "alice"}

			assertAssertionResponse(t, serveSSO(test, replayPostRequest(body, url.Values{"password": {"correct"}})), id)
			assert.Equal(t, store.calls(), 1)

			assertRequestStatus(t, serveSSO(test, replayPostRequest(body, url.Values{"password": {"correct"}})), id, StatusRequester, StatusRequestDenied)
		})
	}
}

func TestServeSSODoesNotRecordUnansweredRequests(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*AuthnRequest)
		body   func([]byte) []byte
		code   int
	}{
		"no session": {code: http.StatusOK},
		"passive without session": {code: http.StatusOK, mutate: func(request *AuthnRequest) {
			isPassive := true
			request.IsPassive = &isPassive
		}},
		"expired": {code: http.StatusOK, mutate: func(request *AuthnRequest) {
			request.IssueInstant = RelaxedTime{Time: request.IssueInstant.Add(-time.Hour)}
		}},
		"wrong destination": {code: http.StatusOK, mutate: func(request *AuthnRequest) {
			request.Destination = "https://other.example.com/saml/sso"
		}},
		"unknown issuer": {code: http.StatusBadRequest, mutate: func(request *AuthnRequest) {
			request.Issuer.Value = "https://unknown.example.com/metadata"
		}},
		"invalid signature": {code: http.StatusBadRequest, body: func(body []byte) []byte {
			return []byte(strings.Replace(string(body), `ForceAuthn="false"`, `ForceAuthn="true"`, 1))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			test := signatureTestIDP(t)
			store := newRecordingReplayStore()
			test.Store().ReplayStore = store
			useSessionProvider(&test.IDP, &loginFormSessionProvider{})

			body := signedPostBody(t, &test.SP, func(request *AuthnRequest) {
				forceAuthn := false
				request.ForceAuthn = &forceAuthn

				if tc.mutate != nil {
					tc.mutate(request)
				}
			})
			if tc.body != nil {
				body = tc.body(body)
			}

			for range 2 {
				w := serveSSO(test, replayPostRequest(body, nil))
				assert.Equal(t, w.Code, tc.code, "body: %s", w.Body.String())
			}

			assert.Equal(t, store.calls(), 0)
		})
	}
}

func TestServeSSORecordsRequestUntilItExpires(t *testing.T) {
	for name, maxAge := range map[string]time.Duration{"default": 0, "configured": 10 * time.Minute} {
		t.Run(name, func(t *testing.T) {
			test := signatureTestIDP(t)
			useSession(test)

			store := newRecordingReplayStore()
			test.Store().ReplayStore = store
			test.Config().MaxAuthnRequestAge = maxAge

			issued := testNow().Add(-30 * time.Second)
			body := signedPostBody(t, &test.SP, func(request *AuthnRequest) { request.IssueInstant = RelaxedTime{Time: issued} })

			r := replayPostRequest(body, nil)
			ctx := context.WithValue(r.Context(), replayTestContextKey{}, "value")
			assertAssertionResponse(t, serveSSO(test, r.WithContext(ctx)), authnRequestID(t, body))

			if maxAge == 0 {
				maxAge = DefaultMaxIssueDelay
			}

			require.Equal(t, store.calls(), 1)
			assert.True(t, store.expiries[0].Equal(issued.Add(maxAge).Add(2*timeutil.DefaultMaxClockSkew)), "expires %s", store.expiries[0])
			assert.Equal(t, store.contexts[0].Value(replayTestContextKey{}), "value")
			assert.Equal(t, store.keys[0], replayKey(replayKindAuthnRequest,
				test.Config().MetadataURL.String(), spConfig(&test.SP).MetadataURL.String(), authnRequestID(t, body)))
		})
	}
}

func TestServeSSOFailsClosedWhenStoreFails(t *testing.T) {
	for name, storeErr := range map[string]error{
		"backend": errors.New("connection refused"),
		"full":    ErrReplayStoreFull,
	} {
		t.Run(name, func(t *testing.T) {
			test := signatureTestIDP(t)
			useSession(test)

			store := newRecordingReplayStore()
			store.err = storeErr
			test.Store().ReplayStore = store

			body := signedPostBody(t, &test.SP, nil)
			id := authnRequestID(t, body)

			assertRequestStatus(t, serveSSO(test, replayPostRequest(body, nil)), id, StatusResponder, "")

			store.err = nil

			assertAssertionResponse(t, serveSSO(test, replayPostRequest(body, nil)), id)
		})
	}
}

func TestServeSSOWrappedReplayError(t *testing.T) {
	test := signatureTestIDP(t)
	useSession(test)

	store := newRecordingReplayStore()
	store.err = fmt.Errorf("key exists: %w", ErrReplayed)
	test.Store().ReplayStore = store

	body := signedPostBody(t, &test.SP, nil)

	assertRequestStatus(t, serveSSO(test, replayPostRequest(body, nil)), authnRequestID(t, body), StatusRequester, StatusRequestDenied)
}

func TestServeSSOConcurrentReplayIsAnsweredOnce(t *testing.T) {
	test := signatureTestIDP(t)
	useSession(test)

	body := signedPostBody(t, &test.SP, nil)

	previousRand, previousEncryptionRand := RandReader, xmlenc.RandReader

	t.Cleanup(func() { RandReader, xmlenc.RandReader = previousRand, previousEncryptionRand })

	RandReader, xmlenc.RandReader = rand.Reader, rand.Reader

	const workers = 16

	recorders := make([]*httptest.ResponseRecorder, workers)

	var wg sync.WaitGroup

	for i := range recorders {
		wg.Add(1)

		go func() {
			defer wg.Done()

			recorders[i] = serveSSO(test, replayPostRequest(body, nil))
		}()
	}

	wg.Wait()

	var answered, refused int

	for _, w := range recorders {
		_, response := postedResponse(t, w.Body.String())

		switch response.Status.StatusCode.Value {
		case StatusSuccess:
			answered++
		case StatusRequester:
			refused++
		}
	}

	assert.Equal(t, answered, 1)
	assert.Equal(t, refused, workers-1)
}

func TestIdpAuthnRequestCheckReplay(t *testing.T) {
	test := signatureTestIDP(t)
	body := signedPostBody(t, &test.SP, nil)

	validated := func() *IdpAuthnRequest {
		req, err := NewIdpAuthnRequest(&test.IDP, replayPostRequest(body, nil))
		require.NoError(t, err)
		require.NoError(t, req.Validate())

		return req
	}

	require.NoError(t, validated().CheckReplay())

	err := validated().CheckReplay()
	assert.True(t, errors.Is(err, ErrReplayed))

	top, second := errorCodes(err)
	assert.Equal(t, top, StatusRequester)
	assert.Equal(t, second, StatusRequestDenied)

	req := validated()
	req.HTTPRequest = nil
	assert.True(t, errors.Is(req.CheckReplay(), ErrReplayed))
}

func TestServeSLORefusesReplayedRequest(t *testing.T) {
	for binding, request := range map[string]func(*testing.T, *ServiceProvider, func(*LogoutRequest)) (*http.Request, string){
		"redirect": redirectLogoutRequest,
		"post":     postLogoutRequest,
	} {
		t.Run(binding, func(t *testing.T) {
			test, provider := logoutTestIDP(t)

			response := func(w *httptest.ResponseRecorder) LogoutResponse {
				if binding == "redirect" {
					location, response := redirectedLogoutResponse(t, w)
					assert.True(t, strings.HasPrefix(location.String(), "https://sp.example.com/saml2/slo?"))

					return response
				}

				assert.Contains(t, w.Body.String(), `action="https://sp.example.com/saml2/slo"`)

				_, _, response := postedLogoutResponse(t, w)

				return response
			}

			RandReader = &testRandomReader{}
			r, id := request(t, &test.SP, nil)
			first := response(serveSLO(test, r))
			assertLogoutStatus(t, &first, StatusSuccess, "")
			assert.Len(t, provider.terminated, 1)

			RandReader = &testRandomReader{}
			r, replayedID := request(t, &test.SP, nil)
			require.Equal(t, replayedID, id)

			replayed := response(serveSLO(test, r))
			assert.Equal(t, replayed.InResponseTo, id)
			assertLogoutStatus(t, &replayed, StatusRequester, StatusRequestDenied)

			assert.Len(t, provider.lookups, 1)
			assert.Len(t, provider.terminated, 1)
		})
	}
}

func TestServeSOAPLogoutRefusesReplayedRequest(t *testing.T) {
	test, provider := soapLogoutTestIDP(t)

	el, id := soapLogoutRequestElement(t, &test.SP, nil)
	body := soapLogoutEnvelope(t, el)

	first := soapLogoutResponse(t, serveSOAPLogout(test, soapLogoutPost(body)))
	assertLogoutStatus(t, first, StatusSuccess, "")
	assert.Len(t, provider.terminated, 1)

	replayed := soapLogoutResponse(t, serveSOAPLogout(test, soapLogoutPost(body)))
	assert.Equal(t, replayed.InResponseTo, id)
	assertLogoutStatus(t, replayed, StatusRequester, StatusRequestDenied)
	assert.Len(t, provider.lookups, 1)
	assert.Len(t, provider.terminated, 1)

	assert.True(t, errors.Is(test.IDP.checkReplay(context.Background(), replayKindLogoutRequest,
		spConfig(&test.SP).MetadataURL.String(), id, testNow()), ErrReplayed))
}

func TestLogoutDoesNotRecordRefusedRequests(t *testing.T) {
	for name, tc := range map[string]struct {
		unsigned bool
		mutate   func(*LogoutRequest)
	}{
		"unsigned": {unsigned: true},
		"expired": {mutate: func(request *LogoutRequest) {
			request.IssueInstant = RelaxedTime{Time: request.IssueInstant.Add(-time.Hour)}
		}},
		"wrong destination": {mutate: func(request *LogoutRequest) { request.Destination = "https://other.example.com/slo" }},
		"unknown issuer":    {mutate: func(request *LogoutRequest) { request.Issuer.Value = "https://unknown.example.com/metadata" }},
		"no name id":        {mutate: func(request *LogoutRequest) { request.NameID = nil }},
	} {
		t.Run(name, func(t *testing.T) {
			test, provider := soapLogoutTestIDP(t)
			store := newRecordingReplayStore()
			test.Store().ReplayStore = store

			sp := *cloneSP(&test.SP)
			if tc.unsigned {
				spConfig(&sp).SignatureMethod, spConfig(&sp).Key = "", nil
			}

			for range 2 {
				r, _ := postLogoutRequest(t, &sp, tc.mutate)
				serveSLO(test, r)

				r, _ = redirectLogoutRequest(t, &sp, tc.mutate)
				serveSLO(test, r)

				r, _ = soapLogoutRequest(t, &sp, tc.mutate)
				serveSOAPLogout(test, r)
			}

			assert.Equal(t, store.calls(), 0)
			assert.Len(t, provider.terminated, 0)
		})
	}
}

func TestLogoutRecordsRequestUntilItExpires(t *testing.T) {
	for name, tc := range map[string]struct {
		notOnOrAfter time.Duration
		expires      time.Duration
	}{
		"issue instant":        {expires: DefaultMaxIssueDelay},
		"earlier NotOnOrAfter": {notOnOrAfter: 20 * time.Second, expires: 20 * time.Second},
		"later NotOnOrAfter":   {notOnOrAfter: time.Hour, expires: DefaultMaxIssueDelay},
	} {
		t.Run(name, func(t *testing.T) {
			test, _ := soapLogoutTestIDP(t)
			store := newRecordingReplayStore()
			test.Store().ReplayStore = store

			var issued time.Time

			r, id := soapLogoutRequest(t, &test.SP, func(request *LogoutRequest) {
				issued = request.IssueInstant.Time

				if tc.notOnOrAfter != 0 {
					notOnOrAfter := issued.Add(tc.notOnOrAfter)
					request.NotOnOrAfter = &RelaxedTime{Time: notOnOrAfter}
				}
			})

			assertLogoutStatus(t, soapLogoutResponse(t, serveSOAPLogout(test, r)), StatusSuccess, "")

			require.Equal(t, store.calls(), 1)
			assert.True(t, store.expiries[0].Equal(issued.Add(tc.expires).Add(2*timeutil.DefaultMaxClockSkew)), "expires %s", store.expiries[0])
			assert.Equal(t, store.keys[0], replayKey(replayKindLogoutRequest,
				test.Config().MetadataURL.String(), spConfig(&test.SP).MetadataURL.String(), id))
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
	assertLogoutStatus(t, &posted, StatusResponder, "")

	r, _ = redirectLogoutRequest(t, &test.SP, nil)
	_, redirected := redirectedLogoutResponse(t, serveSLO(test, r))
	assertLogoutStatus(t, &redirected, StatusResponder, "")

	r, _ = soapLogoutRequest(t, &test.SP, nil)
	assertLogoutStatus(t, soapLogoutResponse(t, serveSOAPLogout(test, r)), StatusResponder, "")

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
	store    *MemoryReplayStore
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

func (s *recordingReplayStore) calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.keys)
}

func replayPostRequest(body []byte, extra url.Values) *http.Request {
	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
	for name, values := range extra {
		form[name] = values
	}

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
	assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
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
	session *Session
}

func (p *loginFormSessionProvider) GetSession(_ context.Context, w http.ResponseWriter, _ *http.Request, _ *IdpAuthnRequest) (*Session, error) {
	if p.session == nil {
		_, _ = w.Write([]byte("login form"))
	}

	return p.session, nil
}

func (p *loginFormSessionProvider) GetForcedSession(ctx context.Context, w http.ResponseWriter, r *http.Request, req *IdpAuthnRequest) (*Session, error) {
	return p.GetSession(ctx, w, r, req)
}

func (p *loginFormSessionProvider) GetPassiveSession(context.Context, *http.Request, *IdpAuthnRequest) (*Session, error) {
	return p.session, nil
}

type replayTestContextKey struct{}
