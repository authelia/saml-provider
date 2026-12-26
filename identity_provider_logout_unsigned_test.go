// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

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
	for name, request := range map[string]func(*testing.T, *ServiceProvider) (*http.Request, string){
		"redirect": func(t *testing.T, sp *ServiceProvider) (*http.Request, string) {
			return redirectLogoutRequest(t, sp, nil)
		},
		"post": func(t *testing.T, sp *ServiceProvider) (*http.Request, string) {
			return postLogoutRequest(t, sp, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, browser := newUnsignedLogoutFixture(t)

			r, id := request(t, unsignedLogoutSP(f.a))
			w := serveSLO(f.test, r)

			assert.Equal(t, browser.calls, 1)
			assert.Equal(t, f.provider.terminated, []*Session{f.session})
			assert.Len(t, f.provider.closed, 0)
			assert.Equal(t, f.provider.saves, 0)
			assert.Len(t, f.provider.states, 0)

			response := unsignedLogoutAnswer(t, f.a, w, id)
			assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
			require.NotNil(t, response.Status.StatusCode.StatusCode)
			assert.Equal(t, response.Status.StatusCode.StatusCode.Value, StatusPartialLogout)
		})
	}
}

func TestServeSLOUnsignedOnlyParticipantIsFullSuccess(t *testing.T) {
	f, _ := newUnsignedLogoutFixture(t)
	f.provider.participants[f.session.ID] = f.provider.participants[f.session.ID][:1]

	r, id := redirectLogoutRequest(t, unsignedLogoutSP(f.a), nil)
	response := unsignedLogoutAnswer(t, f.a, serveSLO(f.test, r), id)

	assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
	assert.Nil(t, response.Status.StatusCode.StatusCode)
	assert.Equal(t, f.provider.terminated, []*Session{f.session})
}

func TestServeSLOUnsignedEndsNothingUnlessTheRequestNamesTheSession(t *testing.T) {
	for name, setup := range map[string]func(*unsignedLogoutFixture, *browserLogoutSessionProvider) func(*LogoutRequest){
		"no browser session": func(_ *unsignedLogoutFixture, browser *browserLogoutSessionProvider) func(*LogoutRequest) {
			browser.session = nil

			return nil
		},
		"another principal": func(_ *unsignedLogoutFixture, _ *browserLogoutSessionProvider) func(*LogoutRequest) {
			return func(request *LogoutRequest) { request.NameID.Value = "bob" }
		},
		"another session index": func(_ *unsignedLogoutFixture, _ *browserLogoutSessionProvider) func(*LogoutRequest) {
			return func(request *LogoutRequest) { request.SessionIndexes = []SessionIndex{{Value: "index-two"}} }
		},
		"not a participant": func(f *unsignedLogoutFixture, _ *browserLogoutSessionProvider) func(*LogoutRequest) {
			f.provider.participants[f.session.ID] = f.provider.participants[f.session.ID][1:]

			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, browser := newUnsignedLogoutFixture(t)
			mutate := setup(f, browser)

			r, id := redirectLogoutRequest(t, unsignedLogoutSP(f.a), mutate)
			response := unsignedLogoutAnswer(t, f.a, serveSLO(f.test, r), id)

			assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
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

	assert.Equal(t, response.Status.StatusCode.Value, StatusResponder)
	assert.True(t, statusSaysNothingOfTheRequest(response.Status))
	assert.Len(t, f.provider.terminated, 0)
}

func TestServeSLOUnsignedParticipantLookupFailure(t *testing.T) {
	f, _ := newUnsignedLogoutFixture(t)
	f.provider.sessionParticipantsErr = errors.New("storage unavailable")

	r, id := redirectLogoutRequest(t, unsignedLogoutSP(f.a), nil)
	response := unsignedLogoutAnswer(t, f.a, serveSLO(f.test, r), id)

	assert.Equal(t, response.Status.StatusCode.Value, StatusResponder)
	assert.True(t, statusSaysNothingOfTheRequest(response.Status))
	assert.Len(t, f.provider.terminated, 0)
}

func TestSessionMatchErrorWrapsItsCauseAndErrCannotMatchSession(t *testing.T) {
	cause := errors.New("storage unavailable")
	err := error(&sessionMatchError{message: "cannot load the participants of the session", err: cause})

	assert.True(t, errors.Is(err, ErrCannotMatchSession))
	assert.True(t, errors.Is(err, cause))
	assert.Equal(t, errors.Unwrap(err), cause)
	assert.Equal(t, err.Error(), "cannot load the participants of the session: storage unavailable")
	assert.False(t, errors.Is(fmt.Errorf("%w: %q", ErrNotSessionParticipant, "sp"), ErrCannotMatchSession))
}

func TestServeSLOUnsignedDestination(t *testing.T) {
	t.Run("omitted", func(t *testing.T) {
		f, _ := newUnsignedLogoutFixture(t)

		r, id := redirectLogoutRequest(t, unsignedLogoutSP(f.a), func(request *LogoutRequest) { request.Destination = "" })
		response := unsignedLogoutAnswer(t, f.a, serveSLO(f.test, r), id)

		assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
		assert.Equal(t, f.provider.terminated, []*Session{f.session})
	})

	t.Run("another", func(t *testing.T) {
		f, _ := newUnsignedLogoutFixture(t)

		r, id := redirectLogoutRequest(t, unsignedLogoutSP(f.a), func(request *LogoutRequest) {
			request.Destination = "https://other.example.com/saml/slo"
		})
		response := unsignedLogoutAnswer(t, f.a, serveSLO(f.test, r), id)

		assert.Equal(t, response.Status.StatusCode.Value, StatusRequester)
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
	assert.Equal(t, f.provider.terminated, []*Session{f.session})
	assert.Equal(t, sentLogoutRequest(t, w).Host, spConfig(f.b).SloURL.Host)
}

func TestUnsignedLogoutServiceProviders(t *testing.T) {
	policy := UnsignedLogoutServiceProviders{"https://sp.example.com/saml2/metadata"}

	assert.True(t, policy.AcceptUnsignedLogoutRequest(context.Background(), &EntityDescriptor{EntityID: "https://sp.example.com/saml2/metadata"}))
	assert.False(t, policy.AcceptUnsignedLogoutRequest(context.Background(), &EntityDescriptor{EntityID: "https://other.example.com/saml2/metadata"}))
	assert.False(t, policy.AcceptUnsignedLogoutRequest(context.Background(), nil))
	assert.False(t, UnsignedLogoutServiceProviders(nil).AcceptUnsignedLogoutRequest(context.Background(), &EntityDescriptor{EntityID: "https://sp.example.com/saml2/metadata"}))
}

type browserLogoutSessionProvider struct {
	*propagationSessionProvider

	session *Session
	err     error
	calls   int
}

func (p *browserLogoutSessionProvider) GetBrowserLogoutSession(_ context.Context, _ *http.Request, _ *IdpLogoutRequest) (*Session, error) {
	p.calls++

	return p.session, p.err
}

type countingReplayStore struct {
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
		f.provider.participants[f.session.ID][i].NameID.Format = string(TransientNameIDFormat)
	}

	idpStore(&f.test.IDP).LogoutSessionProvider = browser
	idpConfig(&f.test.IDP).UnsignedLogoutPolicy = UnsignedLogoutServiceProviders{spConfig(f.a).MetadataURL.String()}

	return f, browser
}

func unsignedLogoutSP(sp *ServiceProvider) *ServiceProvider {
	unsigned := *cloneSP(sp)
	spConfig(&unsigned).AuthnNameIDFormat = TransientNameIDFormat
	spConfig(&unsigned).SignatureMethod, spConfig(&unsigned).Key = "", nil

	return &unsigned
}

func unsignedLogoutAnswer(t *testing.T, sp *ServiceProvider, w *httptest.ResponseRecorder, id string) LogoutResponse {
	t.Helper()

	location, response := redirectedLogoutResponse(t, w)
	assert.Equal(t, location.Scheme+"://"+location.Host+location.Path, spConfig(sp).SloURL.String())
	assert.Equal(t, response.InResponseTo, id)

	if response.Status.StatusCode.Value == StatusSuccess {
		assert.Equal(t, partialLogout(&response), sp.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}))
	}

	return response
}
