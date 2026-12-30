// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/samlsp"
)

func TestServeSLOUnsignedRefusedByDefault(t *testing.T) {
	f, browser := newUnsignedLogoutFixture(t)
	idpConfig(&f.test.IDP).UnsignedLogoutPolicy = nil

	r, _ := redirectLogoutRequest(t, unsignedLogoutSP(f.a), nil)
	w := serveSLO(f.test, r)

	assert.Equal(t, w.Code, http.StatusBadRequest)
	assert.Len(t, f.provider.terminated, 0)
	assert.Equal(t, browser.calls, 0)
	assert.Equal(t, w.Header().Get("Set-Cookie"), "")
}

func TestServeSLOUnsignedRefusedForAnotherServiceProvider(t *testing.T) {
	f, browser := newUnsignedLogoutFixture(t)
	idpConfig(&f.test.IDP).UnsignedLogoutPolicy = UnsignedLogoutServiceProviders{spConfig(f.b).MetadataURL.String()}

	r, _ := redirectLogoutRequest(t, unsignedLogoutSP(f.a), nil)

	assert.Equal(t, serveSLO(f.test, r).Code, http.StatusBadRequest)
	assert.Len(t, f.provider.terminated, 0)
	assert.Equal(t, browser.calls, 0)
}

func TestServeSLOUnsignedRefusedWithoutBrowserSessionProvider(t *testing.T) {
	f, _ := newUnsignedLogoutFixture(t)
	idpStore(&f.test.IDP).LogoutSessionProvider = f.provider

	r, _ := redirectLogoutRequest(t, unsignedLogoutSP(f.a), nil)

	assert.Equal(t, serveSLO(f.test, r).Code, http.StatusBadRequest)
	assert.Len(t, f.provider.terminated, 0)
}

func TestServeSLOUnsignedEndsOnlyTheBrowserSession(t *testing.T) {
	testCases := []struct {
		name string
		have func(*testing.T, *samlsp.Provider) (*http.Request, string)
	}{
		{name: "Redirect", have: func(t *testing.T, sp *samlsp.Provider) (*http.Request, string) {
			return redirectLogoutRequest(t, sp, nil)
		}},
		{name: "Post", have: func(t *testing.T, sp *samlsp.Provider) (*http.Request, string) {
			return postLogoutRequest(t, sp, nil)
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f, browser := newUnsignedLogoutFixture(t)

			r, id := tc.have(t, unsignedLogoutSP(f.a))
			w := serveSLO(f.test, r)

			assert.Equal(t, browser.calls, 1)
			assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})
			assert.Len(t, f.provider.closed, 0)
			assert.Equal(t, f.provider.saves, 0)
			assert.Len(t, f.provider.states, 0)

			response := unsignedLogoutAnswer(t, f.a, w, id)
			assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
			require.NotNil(t, response.Status.StatusCode.StatusCode)
			assert.Equal(t, response.Status.StatusCode.StatusCode.Value, saml.StatusPartialLogout)
		})
	}
}

func TestServeSLOUnsignedOnlyParticipantIsFullSuccess(t *testing.T) {
	f, _ := newUnsignedLogoutFixture(t)
	f.provider.participants[f.session.ID] = f.provider.participants[f.session.ID][:1]

	r, id := redirectLogoutRequest(t, unsignedLogoutSP(f.a), nil)
	response := unsignedLogoutAnswer(t, f.a, serveSLO(f.test, r), id)

	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	assert.Nil(t, response.Status.StatusCode.StatusCode)
	assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})
}

func TestServeSLOUnsignedEndsNothingUnlessTheRequestNamesTheSession(t *testing.T) {
	testCases := []struct {
		name string
		have func(*unsignedLogoutFixture, *browserLogoutSessionProvider) func(*saml.LogoutRequest)
	}{
		{name: "NoBrowserSession", have: func(_ *unsignedLogoutFixture, browser *browserLogoutSessionProvider) func(*saml.LogoutRequest) {
			browser.session = nil

			return nil
		}},
		{name: "AnotherPrincipal", have: func(_ *unsignedLogoutFixture, _ *browserLogoutSessionProvider) func(*saml.LogoutRequest) {
			return func(request *saml.LogoutRequest) { request.NameID.Value = "bob" }
		}},
		{name: "AnotherSessionIndex", have: func(_ *unsignedLogoutFixture, _ *browserLogoutSessionProvider) func(*saml.LogoutRequest) {
			return func(request *saml.LogoutRequest) { request.SessionIndexes = []saml.SessionIndex{{Value: "index-two"}} }
		}},
		{name: "NotAParticipant", have: func(f *unsignedLogoutFixture, _ *browserLogoutSessionProvider) func(*saml.LogoutRequest) {
			f.provider.participants[f.session.ID] = f.provider.participants[f.session.ID][1:]

			return nil
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f, browser := newUnsignedLogoutFixture(t)
			mutate := tc.have(f, browser)

			r, id := redirectLogoutRequest(t, unsignedLogoutSP(f.a), mutate)
			response := unsignedLogoutAnswer(t, f.a, serveSLO(f.test, r), id)

			assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
			assert.Nil(t, response.Status.StatusCode.StatusCode)
			assert.Len(t, f.provider.terminated, 0)
		})
	}
}

func TestServeSLOUnsignedBrowserSessionLookupFailure(t *testing.T) {
	f, browser := newUnsignedLogoutFixture(t)
	browser.err = errors.New("storage unavailable")

	r, id := redirectLogoutRequest(t, unsignedLogoutSP(f.a), nil)
	response := unsignedLogoutAnswer(t, f.a, serveSLO(f.test, r), id)

	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusResponder)
	assert.True(t, statusSaysNothingOfTheRequest(response.Status))
	assert.Len(t, f.provider.terminated, 0)
}

func TestServeSLOUnsignedParticipantLookupFailure(t *testing.T) {
	f, _ := newUnsignedLogoutFixture(t)
	f.provider.sessionParticipantsErr = errors.New("storage unavailable")

	r, id := redirectLogoutRequest(t, unsignedLogoutSP(f.a), nil)
	response := unsignedLogoutAnswer(t, f.a, serveSLO(f.test, r), id)

	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusResponder)
	assert.True(t, statusSaysNothingOfTheRequest(response.Status))
	assert.Len(t, f.provider.terminated, 0)
}

func TestSessionMatchErrorWrapsItsCauseAndErrCannotMatchSession(t *testing.T) {
	cause := errors.New("storage unavailable")
	err := error(&sessionMatchError{message: "cannot load the participants of the session", err: cause})

	assert.True(t, errors.Is(err, saml.ErrCannotMatchSession))
	assert.True(t, errors.Is(err, cause))
	assert.Equal(t, errors.Unwrap(err), cause)
	assert.Equal(t, err.Error(), "cannot load the participants of the session: storage unavailable")
	assert.False(t, errors.Is(fmt.Errorf("%w: %q", saml.ErrNotSessionParticipant, "sp"), saml.ErrCannotMatchSession))
}

func TestServeSLOUnsignedDestination(t *testing.T) {
	t.Run("Omitted", func(t *testing.T) {
		f, _ := newUnsignedLogoutFixture(t)

		r, id := redirectLogoutRequest(t, unsignedLogoutSP(f.a), func(request *saml.LogoutRequest) { request.Destination = "" })
		response := unsignedLogoutAnswer(t, f.a, serveSLO(f.test, r), id)

		assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
		assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})
	})

	t.Run("Another", func(t *testing.T) {
		f, _ := newUnsignedLogoutFixture(t)

		r, id := redirectLogoutRequest(t, unsignedLogoutSP(f.a), func(request *saml.LogoutRequest) {
			request.Destination = "https://other.example.com/saml/slo"
		})
		response := unsignedLogoutAnswer(t, f.a, serveSLO(f.test, r), id)

		assert.Equal(t, response.Status.StatusCode.Value, saml.StatusRequester)
		assert.Len(t, f.provider.terminated, 0)
	})
}

func TestServeSLOUnsignedDoesNotUseTheReplayStore(t *testing.T) {
	f, _ := newUnsignedLogoutFixture(t)
	store := &countingReplayStore{}
	idpStore(&f.test.IDP).ReplayStore = store

	r, id := redirectLogoutRequest(t, unsignedLogoutSP(f.a), nil)
	unsignedLogoutAnswer(t, f.a, serveSLO(f.test, r), id)

	assert.Equal(t, store.calls, 0)
}

func TestServeSLOSignedRequestStillPropagatesWithUnsignedPolicy(t *testing.T) {
	f, browser := newUnsignedLogoutFixture(t)

	w, _ := f.serveSLOFromA(t)

	assert.Equal(t, browser.calls, 0)
	assert.Equal(t, f.provider.terminated, []*saml.Session{f.session})
	assert.Equal(t, sentLogoutRequest(t, w).Host, spConfig(f.b).SloURL.Host)
}

func TestUnsignedLogoutServiceProviders(t *testing.T) {
	policy := UnsignedLogoutServiceProviders{"https://sp.example.com/saml2/metadata"}

	assert.True(t, policy.AcceptUnsignedLogoutRequest(context.Background(), &saml.EntityDescriptor{EntityID: "https://sp.example.com/saml2/metadata"}))
	assert.False(t, policy.AcceptUnsignedLogoutRequest(context.Background(), &saml.EntityDescriptor{EntityID: "https://other.example.com/saml2/metadata"}))
	assert.False(t, policy.AcceptUnsignedLogoutRequest(context.Background(), nil))
	assert.False(t, UnsignedLogoutServiceProviders(nil).AcceptUnsignedLogoutRequest(context.Background(), &saml.EntityDescriptor{EntityID: "https://sp.example.com/saml2/metadata"}))
}

type browserLogoutSessionProvider struct {
	*propagationSessionProvider

	session *saml.Session
	err     error
	calls   int
}

func (p *browserLogoutSessionProvider) GetBrowserLogoutSession(_ context.Context, _ *http.Request, _ *LogoutRequest) (*saml.Session, error) {
	p.calls++

	return p.session, p.err
}

type countingReplayStore struct {
	saml.ReplayStore

	calls int
}

func (s *countingReplayStore) Consume(_ context.Context, _ string, _ time.Time) error {
	s.calls++

	return nil
}

type unsignedLogoutFixture struct {
	*propagationFixture
}

func newUnsignedLogoutFixture(t *testing.T) (*unsignedLogoutFixture, *browserLogoutSessionProvider) {
	t.Helper()

	f := &unsignedLogoutFixture{propagationFixture: newPropagationFixture(t)}
	browser := &browserLogoutSessionProvider{propagationSessionProvider: f.provider, session: f.session}

	for i := range f.provider.participants[f.session.ID] {
		f.provider.participants[f.session.ID][i].NameID.Format = string(saml.TransientNameIDFormat)
	}

	idpStore(&f.test.IDP).LogoutSessionProvider = browser
	idpConfig(&f.test.IDP).UnsignedLogoutPolicy = UnsignedLogoutServiceProviders{spConfig(f.a).MetadataURL.String()}

	return f, browser
}

func unsignedLogoutSP(sp *samlsp.Provider) *samlsp.Provider {
	unsigned := *cloneSP(sp)
	spConfig(&unsigned).AuthnNameIDFormat = saml.TransientNameIDFormat
	spConfig(&unsigned).SignatureMethod, spConfig(&unsigned).Key = "", nil

	return &unsigned
}

func unsignedLogoutAnswer(t *testing.T, sp *samlsp.Provider, w *httptest.ResponseRecorder, id string) saml.LogoutResponse {
	t.Helper()

	location, response := redirectedLogoutResponse(t, w)
	assert.Equal(t, location.Scheme+"://"+location.Host+location.Path, spConfig(sp).SloURL.String())
	assert.Equal(t, response.InResponseTo, id)

	if response.Status.StatusCode.Value == saml.StatusSuccess {
		assert.Equal(t, samlcore.PartialLogout(&response), sp.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}))
	}

	return response
}
