// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/testcert"
	"authelia.com/provider/saml/internal/xhtml"
	"authelia.com/provider/saml/samlsp"
	"authelia.com/provider/saml/testsaml/verified"
)

func TestServeSLOEndsTheSessionInEveryBrowser(t *testing.T) {
	for _, binding := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding, saml.SOAPBinding} {
		t.Run(binding, func(t *testing.T) {
			f := newLogoutFixture(t)
			cookie := f.login(t, "alice", "one")
			other := f.login(t, "alice", "two")
			bob := f.login(t, "bob", "one")

			request := f.logoutRequest(t, "alice", "one")

			r := f.send(t, binding, request)
			if binding != saml.SOAPBinding {
				r.AddCookie(cookie)
			}

			w := f.serve(r)
			assert.Equal(t, saml.StatusSuccess, f.response(t, w).Status.StatusCode.Value)
			assert.Equal(t, request.ID, f.response(t, w).InResponseTo)
			assert.Empty(t, f.errs)

			removed := w.Result().Cookies()
			if binding == saml.SOAPBinding {
				assert.Empty(t, removed)
			} else {
				require.Len(t, removed, 1)
				assert.Equal(t, cookie.Name, removed[0].Name)
				assert.Empty(t, removed[0].Value)
				assert.True(t, removed[0].Expires.Before(testNow()))
			}

			assert.False(t, f.loggedIn(t, cookie))
			assert.True(t, f.loggedIn(t, other))
			assert.True(t, f.loggedIn(t, bob))
		})
	}
}

func TestServeSLOLeavesTheCookieOfAnotherSession(t *testing.T) {
	f := newLogoutFixture(t)
	bob := f.login(t, "bob", "two")

	r := f.send(t, saml.HTTPRedirectBinding, f.logoutRequest(t, "alice", "one"))
	r.AddCookie(bob)

	w := f.serve(r)
	assert.Equal(t, saml.StatusSuccess, f.response(t, w).Status.StatusCode.Value)
	assert.Empty(t, w.Result().Cookies())
	assert.True(t, f.loggedIn(t, bob))
}

func TestServeSLOWithoutSessionIndexEndsEverySessionOfThePrincipal(t *testing.T) {
	f := newLogoutFixture(t)
	one, two, none := f.login(t, "alice", "one"), f.login(t, "alice", "two"), f.login(t, "alice", "")
	bob := f.login(t, "bob", "one")

	f.serve(f.send(t, saml.SOAPBinding, f.logoutRequest(t, "alice")))

	for _, cookie := range []*http.Cookie{one, two, none} {
		assert.False(t, f.loggedIn(t, cookie))
	}

	assert.True(t, f.loggedIn(t, bob))
}

func TestLateAssertionOfAnEndedSessionIsRefused(t *testing.T) {
	f := newLogoutFixture(t)
	f.serve(f.send(t, saml.SOAPBinding, f.logoutRequest(t, "alice", "one")))

	create := func(issued time.Time, index string) error {
		w := httptest.NewRecorder()
		err := f.Middleware.Session.CreateSession(w, httptest.NewRequest(http.MethodPost, "/saml2/acs", nil), verified.NewAssertion(f.assertion("alice", index, issued)))
		assert.Equal(t, err != nil, len(w.Result().Cookies()) == 0)

		return err
	}

	logout := testNow().Truncate(time.Millisecond)

	advanceTestNow(t, time.Minute)

	assert.ErrorIs(t, create(logout, "one"), ErrSessionEnded)
	assert.ErrorIs(t, create(logout.Add(-time.Minute), "one"), ErrSessionEnded)
	assert.NoError(t, create(logout, "two"))
	assert.NoError(t, create(logout.Add(time.Millisecond), "one"))
}

func TestLogoutEndsASessionWhoseAssertionHasALaterClock(t *testing.T) {
	f := newLogoutFixture(t)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "https://15661444.ngrok.io/saml2/acs", nil)
	require.NoError(t, f.Middleware.Session.CreateSession(w, r, verified.NewAssertion(f.assertion("alice", "one", testNow().Add(time.Minute)))))
	advanceTestNow(t, time.Second)
	f.serve(f.send(t, saml.SOAPBinding, f.logoutRequest(t, "alice", "one")))

	assert.False(t, f.loggedIn(t, w.Result().Cookies()[0]))
}

func TestLogoutIsRecordedUntilNoSessionCanBeLeft(t *testing.T) {
	testCases := []struct {
		name     string
		opts     Options
		expected time.Duration
	}{
		{name: "Defaults", expected: saml.DefaultMaxIssueDelay + 6*time.Minute},
		{name: "Configured", opts: Options{MaxIssueDelay: time.Minute, MaxClockSkew: time.Second}, expected: time.Minute + 2*time.Second},
		{name: "NoClockSkew", opts: Options{MaxIssueDelay: time.Minute, MaxClockSkew: -1}, expected: time.Minute},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogoutFixture(t)
			f.provider.MaxAssertionAge = maxAssertionAge(tc.opts)
			f.Middleware.Session = f.provider

			f.serve(f.send(t, saml.SOAPBinding, f.logoutRequest(t, "alice", "one")))
			require.Len(t, f.store.expires, 1)
			assert.Equal(t, testNow().Add(2*time.Hour+tc.expected), f.store.expires[0])
		})
	}
}

func TestServeSLOAnswersResponderIfASessionMayRemain(t *testing.T) {
	testCases := []struct {
		name string
		have func(*logoutFixture)
	}{
		{name: "StoreFails", have: func(f *logoutFixture) { f.store.revokeErr = errors.New("unavailable") }},
		{name: "NoStore", have: func(f *logoutFixture) { f.provider.Revocations = nil; f.Middleware.Session = f.provider }},
		{name: "CodecWithoutDetails", have: func(f *logoutFixture) {
			f.provider.Codec = plainCodec{f.provider.Codec}
			f.Middleware.Session = f.provider
		}},
		{name: "ProviderThatCanOnlyDelete", have: func(f *logoutFixture) { f.Middleware.Session = plainProvider{f.provider} }},
	}

	for _, tc := range testCases {
		for _, binding := range []string{saml.HTTPRedirectBinding, saml.SOAPBinding} {
			t.Run(tc.name+"/"+binding, func(t *testing.T) {
				f := newLogoutFixture(t)
				cookie := f.login(t, "alice", "one")
				tc.have(f)

				r := f.send(t, binding, f.logoutRequest(t, "alice", "one"))
				if binding != saml.SOAPBinding {
					r.AddCookie(cookie)
				}

				w := f.serve(r)
				assert.Equal(t, saml.StatusResponder, f.response(t, w).Status.StatusCode.Value)
				assert.Equal(t, binding != saml.SOAPBinding, len(w.Result().Cookies()) == 1)
				assert.Empty(t, f.errs)
			})
		}
	}
}

func TestRevocationStoreFailureRefusesTheSession(t *testing.T) {
	f := newLogoutFixture(t)
	cookie := f.login(t, "alice", "one")
	f.store.lookupErr = errors.New("unavailable")

	r := httptest.NewRequest(http.MethodGet, "/frob", nil)
	r.AddCookie(cookie)

	w := httptest.NewRecorder()
	f.Middleware.RequireAccount(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		assert.Fail(t, "the session was accepted")
	})).ServeHTTP(w, r)

	require.Len(t, f.errs, 1)
	assert.ErrorIs(t, f.errs[0], f.store.lookupErr)

	err := f.Middleware.Session.CreateSession(httptest.NewRecorder(), r, verified.NewAssertion(f.assertion("alice", "one", testNow())))
	assert.ErrorIs(t, err, f.store.lookupErr)
}

func TestServeSLORefusesWhatTheIdentityProviderDidNotSign(t *testing.T) {
	f := newLogoutFixture(t)
	cookie := f.login(t, "alice", "one")
	f.idp.Config.(*samlsp.Config).Key, f.idp.Config.(*samlsp.Config).Certificate = newLogoutTestKey(t)

	for _, binding := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding, saml.HTTPPostSimpleSignBinding} {
		f.errs = nil
		r := f.send(t, binding, f.logoutRequest(t, "alice", "one"))
		r.AddCookie(cookie)

		w := f.serve(r)
		require.Len(t, f.errs, 1)
		assert.ErrorIs(t, f.errs[0], saml.ErrInvalidSignature)
		assert.Empty(t, w.Result().Cookies())
	}

	f.errs = nil
	w := f.serve(f.send(t, saml.SOAPBinding, f.logoutRequest(t, "alice", "one")))
	assert.NotEqual(t, saml.StatusSuccess, f.response(t, w).Status.StatusCode.Value)
	assert.Empty(t, f.errs)

	f.serve(httptest.NewRequest(http.MethodGet, "/saml2/slo", nil))
	assert.Len(t, f.errs, 1)

	assert.True(t, f.loggedIn(t, cookie))
}

func TestServeSLOLimitsTheBody(t *testing.T) {
	f := newLogoutFixture(t)

	r := httptest.NewRequest(http.MethodPost, "/saml2/slo", strings.NewReader("SAMLRequest="+strings.Repeat("A", maxLogoutBodySize)))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	f.serve(r)

	var tooLarge *http.MaxBytesError

	require.Len(t, f.errs, 1)
	assert.ErrorAs(t, f.errs[0], &tooLarge)
}

func TestSLOIsOnlyServedIfItIsListed(t *testing.T) {
	f := newLogoutFixture(t)
	f.Middleware.ServiceProvider.Config.(*samlsp.Config).LogoutBindings = nil

	w := httptest.NewRecorder()
	f.Middleware.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/saml2/slo", nil))
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestDefaultLogoutBindings(t *testing.T) {
	assert.Equal(t, []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding, saml.HTTPPostSimpleSignBinding, saml.SOAPBinding}, DefaultServiceProvider(Options{}).Config.(*samlsp.Config).LogoutBindings)
	assert.Empty(t, DefaultServiceProvider(Options{LogoutBindings: []string{}}).Config.(*samlsp.Config).LogoutBindings)
	assert.Equal(t, []string{saml.HTTPPostBinding}, DefaultServiceProvider(Options{LogoutBindings: []string{saml.HTTPPostBinding}}).Config.(*samlsp.Config).LogoutBindings)
}

// SAMLCore §3.7.3.1.
func TestServeSLOComparesTheNameQualifiers(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(nameID *saml.NameID)
		expected bool
	}{
		{name: "Omitted", have: func(*saml.NameID) {}, expected: true},
		{name: "OfAnotherServiceProvider", have: func(nameID *saml.NameID) { nameID.SPNameQualifier = "https://other.example.com" }},
		{name: "OfAnotherIdentityProvider", have: func(nameID *saml.NameID) { nameID.NameQualifier = "https://other.example.com" }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogoutFixture(t)
			cookie := f.login(t, "alice", "one")

			nameID := saml.NameID{Format: string(saml.PersistentNameIDFormat), Value: "alice"}
			tc.have(&nameID)

			request, err := f.idp.MakeSessionLogoutRequest(t.Context(), f.Middleware.ServiceProvider.Config.(*samlsp.Config).SloURL.String(), nameID, "one")
			require.NoError(t, err)

			f.serve(f.send(t, saml.SOAPBinding, request))
			assert.Equal(t, tc.expected, !f.loggedIn(t, cookie))
			assert.Empty(t, f.errs)
		})
	}
}

func TestHandleStartLogout(t *testing.T) {
	for _, binding := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding, saml.HTTPPostSimpleSignBinding} {
		t.Run(binding, func(t *testing.T) {
			f := newLogoutFixture(t)
			f.Middleware.LogoutRedirectURI = "/bye"
			f.setIDPLogoutServices(saml.SOAPBinding, binding)
			cookie := f.login(t, "alice", "one")

			w := f.startLogout(cookie)
			assert.Empty(t, f.errs)
			assert.Equal(t, "no-cache, no-store", w.Header().Get("Cache-Control"))
			assert.False(t, f.loggedIn(t, cookie))

			cookies := w.Result().Cookies()
			require.Len(t, cookies, 2)
			assert.Equal(t, cookie.Name, cookies[0].Name)
			assert.Empty(t, cookies[0].Value)
			assert.True(t, strings.HasPrefix(cookies[1].Name, "samlslo_"))
			assert.Equal(t, "/saml2/slo", cookies[1].Path)

			request, relayState := sentLogoutRequest(t, w)
			assert.Equal(t, f.assertion("alice", "one", testNow()).Subject.NameID, request.NameID)
			assert.Equal(t, []saml.SessionIndex{{Value: "one"}}, request.SessionIndexes)
			assert.Equal(t, testLogoutURL, request.Destination)
			assert.Equal(t, f.Middleware.ServiceProvider.Config.(*samlsp.Config).MetadataURL.String(), request.Issuer.Value)

			assert.Equal(t, binding == saml.HTTPPostSimpleSignBinding, hiddenFields(w.Body.String())["Signature"] != "")

			if binding != saml.HTTPRedirectBinding {
				assert.True(t, strings.HasPrefix(w.Body.String(), xhtml.Head))
				assert.True(t, strings.HasSuffix(w.Body.String(), xhtml.Foot))

				_, rest, _ := strings.Cut(w.Body.String(), `<script type="text/javascript">`)
				script, _, _ := strings.Cut(rest, "</script>")
				digest := sha256.Sum256([]byte(script))
				assert.Contains(t, w.Header().Get("Content-Security-Policy"), "'sha256-"+base64.StdEncoding.EncodeToString(digest[:])+"'")
			}

			refused := f.sendResponse(t, "id-other", relayState, saml.StatusSuccess)
			refused.AddCookie(cookies[1])
			assert.Empty(t, f.serve(refused).Result().Cookies())
			require.Len(t, f.errs, 1)
			f.errs = nil

			withoutTracked := f.serve(f.sendResponse(t, request.ID, relayState, saml.StatusSuccess))
			assert.Empty(t, withoutTracked.Header().Get("Location"))
			require.Len(t, f.errs, 1)
			f.errs = nil

			r := f.sendResponse(t, request.ID, relayState, saml.StatusSuccess)
			r.AddCookie(cookies[1])
			done := f.serve(r)
			assert.Empty(t, f.errs)
			assert.Equal(t, http.StatusFound, done.Code)
			assert.Equal(t, "/bye", done.Header().Get("Location"))
			require.Len(t, done.Result().Cookies(), 1)
			assert.Equal(t, cookies[1].Name, done.Result().Cookies()[0].Name)
			assert.Empty(t, done.Result().Cookies()[0].Value)

			r = f.sendResponse(t, request.ID, relayState, saml.StatusResponder)
			r.AddCookie(cookies[1])
			assert.Empty(t, f.serve(r).Header().Get("Location"))
			assert.Len(t, f.errs, 1)
		})
	}
}

func TestServeSLOReportsPartialLogout(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(w http.ResponseWriter, r *http.Request, err error)
		code     int
		location string
	}{
		// SAMLCore §3.7.3.2.
		{name: "ShouldRedirectByDefault", code: http.StatusFound, location: "/bye"},
		{name: "ShouldLetTheApplicationAnswer", have: func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusAccepted) }, code: http.StatusAccepted},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogoutFixture(t)
			f.Middleware.LogoutRedirectURI = "/bye"
			f.Middleware.OnPartialLogout = tc.have

			started := f.startLogout(f.login(t, "alice", "one"))
			request, relayState := sentLogoutRequest(t, started)

			response, err := f.idp.MakeLogoutResponse(context.Background(), f.Middleware.ServiceProvider.Config.(*samlsp.Config).SloURL.String(), request.ID)
			require.NoError(t, err)

			response.Status.StatusCode.StatusCode = &saml.StatusCode{Value: saml.StatusPartialLogout}

			u, err := f.idp.RedirectURL(context.Background(), response, relayState)
			require.NoError(t, err)

			r := httptest.NewRequest(http.MethodGet, u.String(), nil)
			r.AddCookie(started.Result().Cookies()[1])

			w := f.serve(r)
			assert.Empty(t, f.errs)
			assert.Equal(t, tc.code, w.Code)
			assert.Equal(t, tc.location, w.Header().Get("Location"))
			require.Len(t, w.Result().Cookies(), 1)
			assert.Empty(t, w.Result().Cookies()[0].Value)
		})
	}
}

func TestSessionThatALogoutCannotNameIsRefused(t *testing.T) {
	f := newLogoutFixture(t)
	codec, ok := f.provider.Codec.(JWTSessionCodec)
	require.True(t, ok)

	testCases := []struct {
		name     string
		have     func(*saml.Assertion, *JWTSessionClaims)
		expected bool
	}{
		{name: "Details", have: func(*saml.Assertion, *JWTSessionClaims) {}},
		{name: "AssertionHasNoName", have: func(a *saml.Assertion, _ *JWTSessionClaims) { a.Subject.NameID = nil }},
		{name: "CookieHasNoDetails", have: func(_ *saml.Assertion, c *JWTSessionClaims) { c.SAML = nil }, expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assertion := f.assertion("alice", "one", testNow())
			tc.have(assertion, &JWTSessionClaims{})

			session, err := codec.New(t.Context(), assertion)
			require.NoError(t, err)

			claims, ok := session.(JWTSessionClaims)
			require.True(t, ok)
			tc.have(assertion, &claims)

			value, err := codec.Encode(claims)
			require.NoError(t, err)

			_, err = codec.Decode(t.Context(), value)
			assert.Equal(t, tc.expected, err != nil)
		})
	}
}

func TestHandleStartLogoutPostOnly(t *testing.T) {
	testCases := []struct {
		name         string
		have         string
		havePostOnly bool
		haveSite     string
		expected     int
	}{
		{name: "GetByDefault", have: http.MethodGet, expected: http.StatusFound},
		{name: "Post", have: http.MethodPost, havePostOnly: true, haveSite: "same-origin", expected: http.StatusFound},
		{name: "Get", have: http.MethodGet, havePostOnly: true, expected: http.StatusMethodNotAllowed},
		{name: "Head", have: http.MethodHead, havePostOnly: true, expected: http.StatusMethodNotAllowed},
		{name: "PostOfAnotherSite", have: http.MethodPost, havePostOnly: true, haveSite: "cross-site", expected: http.StatusForbidden},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogoutFixture(t)
			f.Middleware.LogoutPostOnly = tc.havePostOnly
			cookie := f.login(t, "alice", "one")

			r := httptest.NewRequest(tc.have, "https://15661444.ngrok.io/logout", nil)
			r.AddCookie(cookie)

			if tc.haveSite != "" {
				r.Header.Set("Sec-Fetch-Site", tc.haveSite)
			}

			w := httptest.NewRecorder()
			http.NewCrossOriginProtection().Handler(http.HandlerFunc(f.Middleware.HandleStartLogout)).ServeHTTP(w, r)
			assert.Equal(t, tc.expected, w.Code)

			ended := tc.expected == http.StatusFound
			assert.Equal(t, !ended, f.loggedIn(t, cookie))
			assert.Equal(t, ended, len(w.Result().Cookies()) != 0)

			if tc.expected == http.StatusMethodNotAllowed {
				assert.Equal(t, http.MethodPost, w.Header().Get("Allow"))
			}
		})
	}
}

func TestOptionsLogoutPostOnly(t *testing.T) {
	for _, expected := range []bool{false, true} {
		test := NewMiddlewareTest(t)
		m, err := New(Options{
			URL: mustParseURL("https://sp.example.com/"), Key: test.Key, Certificate: test.Certificate, Clock: testClock{},
			IDPMetadata: test.Middleware.ServiceProvider.Store.(*samlsp.Store).IDPMetadata, LogoutPostOnly: expected,
		})
		require.NoError(t, err)
		assert.Equal(t, expected, m.LogoutPostOnly)
	}
}

func TestHandleStartLogoutPrefersTheOtherBindings(t *testing.T) {
	f := newLogoutFixture(t)
	f.setIDPLogoutServices(saml.HTTPPostSimpleSignBinding, saml.HTTPPostBinding)
	assert.Empty(t, hiddenFields(f.startLogout(f.login(t, "alice", "one")).Body.String())["Signature"])

	f.setIDPLogoutServices(saml.HTTPPostSimpleSignBinding)
	f.Middleware.ServiceProvider.Config.(*samlsp.Config).LogoutBindings = []string{saml.HTTPPostSimpleSignBinding}
	assert.NotEmpty(t, hiddenFields(f.startLogout(f.login(t, "bob", "two")).Body.String())["Signature"])
}

func TestServeSLOReceivesSimpleSign(t *testing.T) {
	f := newLogoutFixture(t)
	cookie := f.login(t, "alice", "one")

	f.response(t, f.serve(f.send(t, saml.HTTPPostSimpleSignBinding, f.logoutRequest(t, "alice", "one"))))
	assert.Empty(t, f.errs)
	assert.False(t, f.loggedIn(t, cookie))

	f.setIDPLogoutServices(saml.HTTPPostSimpleSignBinding)
	w := f.startLogout(f.login(t, "bob", "two"))
	request, relayState := sentLogoutRequest(t, w)

	response, err := f.idp.MakeLogoutResponse(context.Background(), f.Middleware.ServiceProvider.Config.(*samlsp.Config).SloURL.String(), request.ID)
	require.NoError(t, err)
	form, err := f.idp.PostSimpleSignForm(context.Background(), response, relayState, "")
	require.NoError(t, err)

	fields := hiddenFields(string(form))
	r := postFields(f.Middleware.ServiceProvider.Config.(*samlsp.Config).SloURL.String(), fields)
	r.AddCookie(w.Result().Cookies()[1])
	assert.Equal(t, http.StatusFound, f.serve(r).Code)
	assert.Empty(t, f.errs)

	fields["RelayState"] = "other"
	r = postFields(f.Middleware.ServiceProvider.Config.(*samlsp.Config).SloURL.String(), fields)
	r.AddCookie(w.Result().Cookies()[1])
	f.serve(r)
	require.Len(t, f.errs, 1)
	assert.ErrorIs(t, f.errs[0], saml.ErrInvalidSignature)
}

func TestServeSLORefusesAChangedSimpleSignRequest(t *testing.T) {
	testCases := []struct {
		name string
		have func(t *testing.T, fields map[string]string)
	}{
		{name: "NoSignature", have: func(_ *testing.T, fields map[string]string) { delete(fields, "Signature") }},
		{name: "NoSigAlg", have: func(_ *testing.T, fields map[string]string) { delete(fields, "SigAlg") }},
		{name: "AnotherMessage", have: func(t *testing.T, fields map[string]string) {
			message, err := base64.StdEncoding.DecodeString(fields["SAMLRequest"])
			require.NoError(t, err)

			fields["SAMLRequest"] = base64.StdEncoding.EncodeToString(append(message, '\n'))
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogoutFixture(t)
			cookie := f.login(t, "alice", "one")

			request := f.logoutRequest(t, "alice", "one")
			form, err := f.idp.PostSimpleSignForm(context.Background(), request, "relay", "")
			require.NoError(t, err)

			fields := hiddenFields(string(form))
			tc.have(t, fields)
			f.serve(postFields(request.Destination, fields))

			require.Len(t, f.errs, 1)
			assert.ErrorIs(t, f.errs[0], saml.ErrInvalidSignature)
			assert.True(t, f.loggedIn(t, cookie))
		})
	}
}

func TestHandleStartLogoutRefusesALongRelayState(t *testing.T) {
	for _, binding := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding} {
		t.Run(binding, func(t *testing.T) {
			f := newLogoutFixture(t)
			f.setIDPLogoutServices(binding)
			f.Middleware.LogoutRequestTracker = fixedRequestTracker{RequestTracker: f.Middleware.LogoutRequestTracker, index: strings.Repeat("a", saml.MaxRelayStateLength+1)}

			cookie := f.login(t, "alice", "one")
			w := f.startLogout(cookie)
			require.Len(t, f.errs, 1)
			assert.ErrorIs(t, f.errs[0], saml.ErrRelayStateTooLong)
			assert.Empty(t, w.Header().Get("Location"))
			assert.NotContains(t, w.Body.String(), "SAMLRequest")
			assert.False(t, f.loggedIn(t, cookie))
		})
	}
}

func TestHandleStartLogoutAllowsAnotherLogin(t *testing.T) {
	f := newLogoutFixture(t)
	f.startLogout(f.login(t, "alice", "one"))

	advanceTestNow(t, time.Second)

	later := testNow()
	w := httptest.NewRecorder()
	require.NoError(t, f.Middleware.Session.CreateSession(w, httptest.NewRequest(http.MethodPost, "/saml2/acs", nil), verified.NewAssertion(f.assertion("alice", "one", later))))
	assert.True(t, f.loggedIn(t, w.Result().Cookies()[0]))
}

func TestHandleStartLogoutLeavesTheOtherSessionsOfTheUser(t *testing.T) {
	testCases := []struct {
		name          string
		haveIndex     string
		haveOther     string
		expectedOther bool
	}{
		{name: "NoSessionIndex", expectedOther: true},
		{name: "NoSessionIndexInTheCurrentSession", haveOther: "two", expectedOther: true},
		{name: "NoSessionIndexInTheOtherSession", haveIndex: "one", expectedOther: true},
		{name: "AnotherSessionIndex", haveIndex: "one", haveOther: "two", expectedOther: true},
		{name: "SameSessionIndex", haveIndex: "one", haveOther: "one"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogoutFixture(t)
			current, other := f.login(t, "alice", tc.haveIndex), f.login(t, "alice", tc.haveOther)

			f.startLogout(current)
			assert.False(t, f.loggedIn(t, current))
			assert.Equal(t, tc.expectedOther, f.loggedIn(t, other))
			assert.Empty(t, f.errs)
		})
	}
}

func TestEndCurrentSessionReportsASessionThatItCannotTellFromOthers(t *testing.T) {
	f := newLogoutFixture(t)
	assertion := f.assertion("alice", "", testNow())
	assertion.ID = ""

	w := httptest.NewRecorder()
	require.NoError(t, f.provider.CreateSession(w, httptest.NewRequest(http.MethodPost, "/saml2/acs", nil), verified.NewAssertion(assertion)))

	r := httptest.NewRequest(http.MethodGet, "/logout", nil)
	r.AddCookie(w.Result().Cookies()[0])

	session, err := f.provider.EndCurrentSession(httptest.NewRecorder(), r)
	require.ErrorIs(t, err, ErrSessionsNotRevocable)
	assert.Equal(t, "alice", session.NameID.Value)
	assert.Empty(t, f.store.expires)
}

func TestHandleStartLogoutWithoutARequest(t *testing.T) {
	f := newLogoutFixture(t)

	w := f.startLogout(nil)
	assert.Equal(t, http.StatusFound, w.Code)
	assert.Equal(t, "/", w.Header().Get("Location"))
	assert.Empty(t, w.Result().Cookies())

	f.setIDPLogoutServices(saml.SOAPBinding)

	cookie := f.login(t, "alice", "one")
	w = f.startLogout(cookie)
	assert.Equal(t, "/", w.Header().Get("Location"))
	assert.False(t, f.loggedIn(t, cookie))

	f.setIDPLogoutServices(saml.HTTPRedirectBinding)

	cookie = f.login(t, "", "three")
	w = f.startLogout(cookie)
	assert.Equal(t, "/", w.Header().Get("Location"))
	assert.Len(t, w.Result().Cookies(), 1)
	assert.False(t, f.loggedIn(t, cookie))

	for _, bindings := range [][]string{nil, {saml.SOAPBinding}} {
		f.Middleware.ServiceProvider.Config.(*samlsp.Config).LogoutBindings = bindings
		cookie = f.login(t, "carol", "index"+strings.Join(bindings, ""))
		w = f.startLogout(cookie)
		assert.Equal(t, "/", w.Header().Get("Location"))
		assert.Len(t, w.Result().Cookies(), 1)
		assert.False(t, f.loggedIn(t, cookie))
	}

	f.Middleware.ServiceProvider.Config.(*samlsp.Config).LogoutBindings = []string{saml.HTTPRedirectBinding, saml.SOAPBinding}
	cookie = f.login(t, "bob", "two")
	f.serve(f.send(t, saml.SOAPBinding, f.logoutRequest(t, "bob")))
	w = f.startLogout(cookie)
	assert.Equal(t, "/", w.Header().Get("Location"))
	assert.Len(t, w.Result().Cookies(), 1)
	assert.Empty(t, f.errs)
}

func TestHandleStartLogoutRemovesTheCookieWhateverFails(t *testing.T) {
	t.Run("Store", func(t *testing.T) {
		f := newLogoutFixture(t)
		cookie := f.login(t, "alice", "one")
		f.store.lookupErr, f.store.revokeErr = errors.New("unavailable"), errors.New("unavailable")

		w := f.startLogout(cookie)
		require.Len(t, w.Result().Cookies(), 2)
		assert.Empty(t, w.Result().Cookies()[0].Value)

		request, _ := sentLogoutRequest(t, w)
		assert.Equal(t, "alice", request.NameID.Value)
	})

	t.Run("ProviderThatCanOnlyDelete", func(t *testing.T) {
		f := newLogoutFixture(t)
		cookie := f.login(t, "alice", "one")
		f.Middleware.Session = plainProvider{f.provider}

		w := f.startLogout(cookie)
		require.Len(t, w.Result().Cookies(), 1)
		assert.Empty(t, w.Result().Cookies()[0].Value)
		assert.Len(t, f.errs, 1)
	})
}

func TestDeleteSessionRemovesTheCookieThatCreateSessionSets(t *testing.T) {
	f := newLogoutFixture(t)
	f.provider.Path, f.provider.SameSite = "/app", http.SameSiteNoneMode
	f.Middleware.Session = f.provider

	set := f.login(t, "alice", "one")
	r := httptest.NewRequest(http.MethodGet, "/app", nil)
	r.AddCookie(set)

	w := httptest.NewRecorder()
	require.NoError(t, f.Middleware.Session.DeleteSession(w, r))
	require.Len(t, w.Result().Cookies(), 1)

	removed := w.Result().Cookies()[0]
	assert.Equal(t, []any{set.Name, set.Domain, set.Path, set.Secure, set.HttpOnly, set.SameSite},
		[]any{removed.Name, removed.Domain, removed.Path, removed.Secure, removed.HttpOnly, removed.SameSite})
	assert.Equal(t, "/app", removed.Path)
	assert.True(t, removed.Secure)
}

type logoutFixture struct {
	*MiddlewareTest
	idp      *samlsp.Provider
	provider CookieSessionProvider
	store    *recordingRevocationStore
	errs     []error
	issued   int
}

func newLogoutFixture(t *testing.T) *logoutFixture {
	t.Helper()

	f := &logoutFixture{MiddlewareTest: NewMiddlewareTest(t)}
	key, cert := newLogoutTestKey(t)

	metadata := f.Middleware.ServiceProvider.Store.(*samlsp.Store).IDPMetadata
	metadata.IDPSSODescriptors[0].KeyDescriptors = []saml.KeyDescriptor{{
		Use:     "signing",
		KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(cert.Raw)}}}},
	}}

	f.setIDPLogoutServices(saml.HTTPRedirectBinding, saml.HTTPPostBinding)

	f.idp = &samlsp.Provider{Store: &samlsp.Store{
		IDPMetadata: metadata,
	}, Config: &samlsp.Config{
		Clock:           testClock{},
		EntityID:        metadata.EntityID,
		Key:             key,
		Certificate:     cert,
		SignatureMethod: dsig.ECDSASHA256SignatureMethod,
	}}

	f.provider = f.Middleware.Session.(CookieSessionProvider)
	f.store = &recordingRevocationStore{SessionRevocationStore: f.provider.Revocations}
	f.provider.Revocations = f.store
	f.Middleware.Session = f.provider
	f.Middleware.LogoutRequestTracker = DefaultLogoutRequestTracker(Options{
		URL: mustParseURL("https://15661444.ngrok.io/"), Key: f.JWTKey, Clock: testClock{},
	}, &f.Middleware.ServiceProvider)
	f.Middleware.OnError = func(w http.ResponseWriter, _ *http.Request, err error) {
		f.errs = append(f.errs, err)

		w.WriteHeader(http.StatusForbidden)
	}

	return f
}

func (f *logoutFixture) setIDPLogoutServices(bindings ...string) {
	services := make([]saml.Endpoint, 0, len(bindings))
	for _, binding := range bindings {
		services = append(services, saml.Endpoint{Binding: binding, Location: testLogoutURL})
	}

	f.Middleware.ServiceProvider.Store.(*samlsp.Store).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = services
}

func (f *logoutFixture) assertion(name, index string, issued time.Time) *saml.Assertion {
	f.issued++

	identityProvider := f.Middleware.ServiceProvider.Store.(*samlsp.Store).IDPMetadata.EntityID
	serviceProvider := serviceProviderID(context.Background(), &f.Middleware.ServiceProvider)

	return &saml.Assertion{
		ID:              fmt.Sprintf("id-assertion-%d", f.issued),
		IssueInstant:    saml.RelaxedTime{Time: issued},
		Issuer:          saml.Issuer{Value: identityProvider},
		Subject:         &saml.Subject{NameID: &saml.NameID{Format: string(saml.PersistentNameIDFormat), Value: name, NameQualifier: identityProvider, SPNameQualifier: serviceProvider, SPProvidedID: "alias"}},
		AuthnStatements: []saml.AuthnStatement{{SessionIndex: index}},
	}
}

func (f *logoutFixture) login(t *testing.T, name, index string) *http.Cookie {
	t.Helper()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "https://15661444.ngrok.io/saml2/acs", nil)
	require.NoError(t, f.Middleware.Session.CreateSession(w, r, verified.NewAssertion(f.assertion(name, index, testNow()))))
	require.Len(t, w.Result().Cookies(), 1)

	cookie := w.Result().Cookies()[0]
	require.True(t, f.loggedIn(t, cookie))

	return cookie
}

func (f *logoutFixture) loggedIn(t *testing.T, cookie *http.Cookie) bool {
	t.Helper()

	r := httptest.NewRequest(http.MethodGet, "/frob", nil)
	r.AddCookie(cookie)

	session, err := f.Middleware.Session.GetSession(r)
	if err != nil {
		require.ErrorIs(t, err, ErrNoSession)
	}

	return session != nil
}

func (f *logoutFixture) logoutRequest(t *testing.T, name string, indexes ...string) *saml.LogoutRequest {
	t.Helper()

	location := f.Middleware.ServiceProvider.Config.(*samlsp.Config).SloURL.String()
	request, err := f.idp.MakeSessionLogoutRequest(context.Background(), location, saml.NameID{Format: string(saml.PersistentNameIDFormat), Value: name}, indexes...)
	require.NoError(t, err)

	return request
}

func (f *logoutFixture) send(t *testing.T, binding string, request *saml.LogoutRequest) *http.Request {
	t.Helper()

	if binding == saml.HTTPRedirectBinding {
		u, err := f.idp.RedirectURL(context.Background(), request, "relay")
		require.NoError(t, err)

		return httptest.NewRequest(http.MethodGet, u.String(), nil)
	}

	if binding == saml.HTTPPostSimpleSignBinding {
		form, err := f.idp.PostSimpleSignForm(context.Background(), request, "relay", "")
		require.NoError(t, err)

		return postFields(request.Destination, hiddenFields(string(form)))
	}

	doc := etree.NewDocument()

	if binding == saml.SOAPBinding {
		envelope := doc.CreateElement("soapenv:Envelope")
		envelope.CreateAttr("xmlns:soapenv", "http://schemas.xmlsoap.org/soap/envelope/")
		envelope.CreateElement("soapenv:Body").AddChild(request.Element())
	} else {
		doc.SetRoot(request.Element())
	}

	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	contentType := "text/xml"

	if binding == saml.HTTPPostBinding {
		contentType = "application/x-www-form-urlencoded"
		body = []byte(url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}, "RelayState": {"relay"}}.Encode())
	}

	r := httptest.NewRequest(http.MethodPost, request.Destination, bytes.NewReader(body))
	r.Header.Set("Content-Type", contentType)

	return r
}

func (f *logoutFixture) sendResponse(t *testing.T, id, relayState, status string) *http.Request {
	t.Helper()

	response, err := f.idp.MakeLogoutResponse(context.Background(), f.Middleware.ServiceProvider.Config.(*samlsp.Config).SloURL.String(), id)
	require.NoError(t, err)

	response.Status.StatusCode.Value = status

	u, err := f.idp.RedirectURL(context.Background(), response, relayState)
	require.NoError(t, err)

	return httptest.NewRequest(http.MethodGet, u.String(), nil)
}

func (f *logoutFixture) serve(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	f.Middleware.ServeHTTP(w, r)

	return w
}

func (f *logoutFixture) startLogout(cookie *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "https://15661444.ngrok.io/logout", nil)
	if cookie != nil {
		r.AddCookie(cookie)
	}

	w := httptest.NewRecorder()
	f.Middleware.HandleStartLogout(w, r)

	return w
}

func (f *logoutFixture) response(t *testing.T, w *httptest.ResponseRecorder) saml.LogoutResponse {
	t.Helper()

	var response saml.LogoutResponse

	if w.Code == http.StatusFound {
		location, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "relay", location.Query().Get("RelayState"))
		assert.NotEmpty(t, location.Query().Get("Signature"))
		require.NoError(t, xml.Unmarshal(inflateMessage(t, location.Query().Get("SAMLResponse")), &response))

		return response
	}

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	if fields := hiddenFields(w.Body.String()); fields["SAMLResponse"] != "" {
		assert.Equal(t, "relay", fields["RelayState"])

		message, err := base64.StdEncoding.DecodeString(fields["SAMLResponse"])
		require.NoError(t, err)
		require.NoError(t, xml.Unmarshal(message, &response))

		return response
	}

	var envelope struct {
		Response saml.LogoutResponse `xml:"Body>LogoutResponse"`
	}

	require.NoError(t, xml.Unmarshal(w.Body.Bytes(), &envelope))

	return envelope.Response
}

func postFields(target string, fields map[string]string) *http.Request {
	values := url.Values{}
	for field, value := range fields {
		values.Set(field, value)
	}

	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return r
}

func sentLogoutRequest(t *testing.T, w *httptest.ResponseRecorder) (saml.LogoutRequest, string) {
	t.Helper()

	var request saml.LogoutRequest

	if w.Code == http.StatusFound {
		location, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		require.NotEmpty(t, location.Query().Get("Signature"))
		require.NoError(t, xml.Unmarshal(inflateMessage(t, location.Query().Get("SAMLRequest")), &request))

		return request, location.Query().Get("RelayState")
	}

	fields := hiddenFields(w.Body.String())
	message, err := base64.StdEncoding.DecodeString(fields["SAMLRequest"])
	require.NoError(t, err)
	require.NoError(t, xml.Unmarshal(message, &request))
	require.NotNil(t, request.Signature)

	return request, fields["RelayState"]
}

func inflateMessage(t *testing.T, encoded string) []byte {
	t.Helper()

	compressed, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)
	message, err := io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
	require.NoError(t, err)

	return message
}

func hiddenFields(body string) map[string]string {
	fields := map[string]string{}
	for _, match := range hiddenFieldPattern.FindAllStringSubmatch(body, -1) {
		fields[match[1]] = html.UnescapeString(match[2])
	}

	return fields
}

func advanceTestNow(t *testing.T, by time.Duration) {
	t.Helper()

	setTestNow(t, testNow().Add(by))
}

func newLogoutTestKey(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()

	key := testcert.ECDSA(t, elliptic.P256())

	return key, testcert.New(t, key, testcert.Validity(testNow().Add(-time.Hour), testNow().Add(time.Hour)))
}

type plainCodec struct {
	SessionCodec
}

type plainProvider struct {
	SessionProvider
}
