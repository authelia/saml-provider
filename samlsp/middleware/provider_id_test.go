// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
)

func TestCookiesAreOnlyAcceptedByTheProviderThatTheyAreOf(t *testing.T) {
	testCases := []struct {
		name            string
		have            func(config *samlsp.Config, store *samlsp.Store)
		expectedSession bool
		expectedLogin   bool
		expectedLogout  bool
	}{
		{name: "Same", have: func(*samlsp.Config, *samlsp.Store) {}, expectedSession: true, expectedLogin: true, expectedLogout: true},
		{
			name: "SameWithExpiredMetadata",
			have: func(_ *samlsp.Config, store *samlsp.Store) {
				store.IDPMetadata.ValidUntil = saml.RelaxedTime{Time: testNow().AddDate(-1, 0, 0)}
			},
			expectedSession: true, expectedLogin: true, expectedLogout: true,
		},
		{name: "AnotherServiceProvider", have: func(config *samlsp.Config, _ *samlsp.Store) { config.EntityID = "https://other.example.com/" }},
		{name: "AnotherMetadataURL", have: func(config *samlsp.Config, _ *samlsp.Store) { config.MetadataURL.Path = "/other/metadata" }},
		{name: "AnotherIdentityProvider", have: func(_ *samlsp.Config, store *samlsp.Store) { store.IDPMetadata.EntityID = idp2 }},
		{name: "NoIdentityProvider", have: func(_ *samlsp.Config, store *samlsp.Store) { store.IDPMetadata = nil }},
		{name: "AnotherAcsURL", have: func(config *samlsp.Config, _ *samlsp.Store) { config.AcsURL.Path = "/other/acs" }, expectedSession: true, expectedLogout: true},
		{name: "AnotherSloURL", have: func(config *samlsp.Config, _ *samlsp.Store) { config.SloURL.Path = "/other/slo" }, expectedSession: true, expectedLogin: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogoutFixture(t)
			session := f.login(t, "alice", "one")

			start := httptest.NewRequest(http.MethodGet, "/frob", nil)

			w := httptest.NewRecorder()
			loginIndex, err := f.Middleware.RequestTracker.TrackRequest(w, start, "id-login")
			require.NoError(t, err)
			logoutIndex, err := f.Middleware.LogoutRequestTracker.TrackRequest(w, start, "id-logout")
			require.NoError(t, err)

			r := httptest.NewRequest(http.MethodPost, "/", nil)
			for _, cookie := range w.Result().Cookies() {
				r.AddCookie(cookie)
			}

			tc.have(f.Middleware.ServiceProvider.Config.(*samlsp.Config), f.Middleware.ServiceProvider.Store.(*samlsp.Store))

			assert.Equal(t, tc.expectedSession, f.loggedIn(t, session))

			for _, tracked := range []struct {
				tracker  RequestTracker
				index    string
				expected bool
			}{{f.Middleware.RequestTracker, loginIndex, tc.expectedLogin}, {f.Middleware.LogoutRequestTracker, logoutIndex, tc.expectedLogout}} {
				_, err = tracked.tracker.GetTrackedRequest(r, tracked.index)
				assert.Equal(t, tracked.expected, err == nil)
				assert.Equal(t, tracked.expected, len(tracked.tracker.GetTrackedRequests(r)) == 1)
			}
		})
	}
}

func TestCookiesAreOnlyAcceptedForTheContextThatTheyAreOf(t *testing.T) {
	f := newLogoutFixture(t)
	f.Middleware.ServiceProvider.Config = &tenantEntityConfig{Configurator: f.Middleware.ServiceProvider.Config}

	request := func(tenant string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/frob", nil)

		return r.WithContext(context.WithValue(r.Context(), tenantPathKey{}, tenant))
	}

	w := httptest.NewRecorder()
	index, err := f.Middleware.RequestTracker.TrackRequest(w, request("one"), "id-1")
	require.NoError(t, err)

	session, err := f.provider.Codec.New(request("one").Context(), f.assertion("alice", "one", testNow()))
	require.NoError(t, err)
	value, err := f.provider.Codec.Encode(session)
	require.NoError(t, err)

	for tenant, expected := range map[string]error{"one": nil, "two": errSessionOfAnotherProvider} {
		_, err = f.provider.Codec.Decode(request(tenant).Context(), value)
		assert.ErrorIs(t, err, expected)
	}

	for tenant, expected := range map[string]error{"one": nil, "two": errRequestOfAnotherProvider} {
		r := request(tenant)
		r.AddCookie(w.Result().Cookies()[0])

		_, err = f.Middleware.RequestTracker.GetTrackedRequest(r, index)
		assert.ErrorIs(t, err, expected)
	}
}

func TestSessionThatDoesNotSayItsProvidersIsRefused(t *testing.T) {
	f := newLogoutFixture(t)

	codec, ok := f.provider.Codec.(JWTSessionCodec)
	require.True(t, ok)

	codec.ServiceProvider = nil

	session, err := codec.New(t.Context(), f.assertion("alice", "one", testNow()))
	require.NoError(t, err)
	value, err := codec.Encode(session)
	require.NoError(t, err)

	_, err = codec.Decode(t.Context(), value)
	require.NoError(t, err)

	_, err = f.provider.Codec.Decode(t.Context(), value)
	assert.ErrorIs(t, err, errSessionOfAnotherProvider)
}

type tenantEntityConfig struct {
	samlsp.Configurator
}

func (c *tenantEntityConfig) GetEntityID(ctx context.Context) string {
	tenant, _ := ctx.Value(tenantPathKey{}).(string)

	return "https://sp.example.com/" + tenant
}
