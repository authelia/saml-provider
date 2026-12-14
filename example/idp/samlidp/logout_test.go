package samlidp

import (
	"context"
	"encoding/base64"
	"errors"
	stdhtml "html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestLogoutAdvertisedInMetadata(t *testing.T) {
	test := logoutTest(t)
	assert.Equal(t, test.SP.GetSLOBindingLocation(saml.HTTPRedirectBinding), "https://idp.example.com/logout")
	assert.Equal(t, test.SP.GetSLOBindingLocation(saml.HTTPPostBinding), "https://idp.example.com/logout")
}

func TestLogoutEndsSession(t *testing.T) {
	test := logoutTest(t)
	cookie := loggedInCookie(t, test)
	require.True(t, sessionStored(t, test, cookie))

	w, id := logoutRedirect(t, test, issuedNameID(t, test, cookie), cookie, nil)
	assert.Equal(t, logoutStatus(t, test, w, id), saml.StatusSuccess)
	assert.False(t, sessionStored(t, test, cookie))

	var cleared *http.Cookie

	for _, c := range w.Result().Cookies() {
		if c.Name == "session" {
			cleared = c
		}
	}

	require.NotNil(t, cleared)
	assert.True(t, cleared.MaxAge < 0)
	assert.True(t, cleared.Secure)
	assert.True(t, cleared.HttpOnly)
	assert.Equal(t, cleared.Path, "/")

	w = serveWithCookie(test, constrainedRequestURL(t, test, false, false), cookie)
	assert.True(t, strings.Contains(w.Body.String(), `name="password"`), w.Body.String())
}

func TestLogoutWithMatchingSessionIndex(t *testing.T) {
	test := logoutTest(t)
	cookie := loggedInCookie(t, test)
	session := saml.Session{}
	require.NoError(t, test.Store.Get(context.Background(), "/sessions/"+cookie.Value, &session))

	w, id := logoutRedirect(t, test, issuedNameID(t, test, cookie), cookie, func(r *saml.LogoutRequest) {
		r.SessionIndexes = []saml.SessionIndex{{Value: "other"}, {Value: session.Index}}
	})
	assert.Equal(t, logoutStatus(t, test, w, id), saml.StatusSuccess)
	assert.False(t, sessionStored(t, test, cookie))
}

func TestLogoutKeepsOtherSessions(t *testing.T) {
	for name, tc := range map[string]struct {
		nameID string
		mutate func(*saml.LogoutRequest)
	}{
		"other principal":      {nameID: "bob@example.com"},
		"email of the session": {nameID: "alice@example.com"},
		"other session index": {mutate: func(r *saml.LogoutRequest) {
			r.SessionIndexes = []saml.SessionIndex{{Value: "other"}}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			test := logoutTest(t)
			cookie := loggedInCookie(t, test)

			nameID := tc.nameID
			if nameID == "" {
				nameID = issuedNameID(t, test, cookie)
			}

			w, id := logoutRedirect(t, test, nameID, cookie, tc.mutate)
			assert.ErrorContains(t, errorString(logoutStatus(t, test, w, id)), "status code")
			assert.True(t, sessionStored(t, test, cookie))

			for _, c := range w.Result().Cookies() {
				assert.True(t, c.Name != "session", "the cookie must not be cleared")
			}
		})
	}
}

func TestLogoutRefusesNameIDOfAnotherServiceProvider(t *testing.T) {
	test := logoutTest(t)
	cookie := loggedInCookie(t, test)

	w, id := logoutRedirect(t, test, issuedNameID(t, test, cookie), cookie, func(r *saml.LogoutRequest) {
		r.NameID.SPNameQualifier = "https://other.example.com/saml2/metadata"
	})
	assert.ErrorContains(t, errorString(logoutStatus(t, test, w, id)), "status code")
	assert.True(t, sessionStored(t, test, cookie))
}

func TestLogoutOfNonParticipantIsAnsweredAsWithoutSession(t *testing.T) {
	test := logoutTest(t)
	test.Server.Config.LogoutNameIDValueOnly = true
	cookie := loggedInCookie(t, test)
	nameID := issuedNameID(t, test, cookie)

	session := saml.Session{}
	require.NoError(t, test.Store.Get(context.Background(), "/sessions/"+cookie.Value, &session))

	participants, err := test.Server.SessionParticipants(context.Background(), &session)
	require.NoError(t, err)
	require.Len(t, participants, 1)

	participants[0].ServiceProviderEntityID = "https://other.example.com/saml2/metadata"
	require.NoError(t, test.Store.Put(context.Background(), "/session-participants/"+session.ID, participants))

	w, id := logoutRedirect(t, test, nameID, cookie, nil)
	assert.Equal(t, logoutStatus(t, test, w, id), saml.StatusSuccess)
	assert.True(t, sessionStored(t, test, cookie))

	for _, c := range w.Result().Cookies() {
		assert.NotEqual(t, "session", c.Name, "the cookie must not be cleared")
	}
}

func TestLogoutValueOnlyOption(t *testing.T) {
	test := logoutTest(t)
	test.Server.Config.LogoutNameIDValueOnly = true
	cookie := loggedInCookie(t, test)

	w, id := logoutRedirect(t, test, issuedNameID(t, test, cookie), cookie, func(r *saml.LogoutRequest) {
		r.NameID.SPNameQualifier = "https://other.example.com/saml2/metadata"
	})
	assert.Equal(t, logoutStatus(t, test, w, id), saml.StatusSuccess)
	assert.False(t, sessionStored(t, test, cookie))
}

func TestLogoutWithoutSession(t *testing.T) {
	test := logoutTest(t)
	w, id := logoutRedirect(t, test, "alice@example.com", nil, nil)
	assert.Equal(t, logoutStatus(t, test, w, id), saml.StatusSuccess)
}

func TestLogoutPostWithoutCookieIsNotSuccess(t *testing.T) {
	test := logoutTest(t)
	cookie := loggedInCookie(t, test)

	signer := signingServiceProvider(test)
	html, err := signer.MakePostLogoutRequest("alice@example.com", "frob")
	require.NoError(t, err)

	const marker = `name="SAMLRequest" value="`

	start := strings.Index(string(html), marker)
	require.True(t, start >= 0)
	encoded, _, _ := strings.Cut(string(html)[start+len(marker):], `"`)
	encoded = stdhtml.UnescapeString(encoded)
	_, err = base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)

	form := url.Values{"SAMLRequest": {encoded}, "RelayState": {"frob"}}
	r := httptest.NewRequest(http.MethodPost, "https://idp.example.com/logout", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	test.Server.ServeHTTP(w, r)
	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())
	assert.True(t, strings.Contains(w.Body.String(), `name="SAMLResponse"`))

	start = strings.Index(w.Body.String(), `name="SAMLResponse" value="`)
	value, _, _ := strings.Cut(w.Body.String()[start+len(`name="SAMLResponse" value="`):], `"`)
	value = stdhtml.UnescapeString(value)
	buf, err := base64.StdEncoding.DecodeString(value)
	require.NoError(t, err)
	assert.True(t, strings.Contains(string(buf), saml.StatusResponder), string(buf))
	assert.True(t, sessionStored(t, test, cookie))
}

func TestServerStartLogoutVisitsServiceProvider(t *testing.T) {
	test := logoutTest(t)
	cookie := loggedInCookie(t, test)

	w := postWithCookie(test, "/logout/start", cookie, nil)
	require.Equal(t, w.Code, http.StatusFound, "body: %s", w.Body.String())

	location, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, location.Scheme+"://"+location.Host+location.Path, "https://sp.example.com/saml2/slo")
	assert.True(t, location.Query().Get("SAMLRequest") != "")
	assert.True(t, location.Query().Get("RelayState") != "")
	assert.True(t, location.Query().Get("Signature") != "")
	assert.Equal(t, location.Query().Get("SigAlg"), rsaSHA256SignatureMethod)

	assert.False(t, sessionStored(t, test, cookie))
}

func TestServerStartLogoutWithoutSessionDoesNothing(t *testing.T) {
	test := logoutTest(t)

	w := postWithCookie(test, "/logout/start", nil, nil)
	assert.Equal(t, w.Code, http.StatusFound)
	assert.Equal(t, w.Header().Get("Location"), "/")
}

func TestServerStartLogoutRefusesCrossSite(t *testing.T) {
	test := logoutTest(t)
	cookie := loggedInCookie(t, test)

	w := postWithCookie(test, "/logout/start", cookie, map[string]string{"Sec-Fetch-Site": "cross-site"})
	assert.Equal(t, w.Code, http.StatusForbidden)
	assert.True(t, sessionStored(t, test, cookie))
}

func TestLogoutGetWithoutSAMLMessageDoesNotLogOut(t *testing.T) {
	test := logoutTest(t)
	cookie := loggedInCookie(t, test)

	w := serveWithCookie(test, "https://idp.example.com/logout", cookie)
	assert.True(t, w.Code != http.StatusFound || !strings.Contains(w.Header().Get("Location"), "sp.example.com"))
	assert.True(t, sessionStored(t, test, cookie))
}

func TestServerClosedSessionTakesNoParticipants(t *testing.T) {
	test := logoutTest(t)
	cookie := loggedInCookie(t, test)

	session := &saml.Session{ID: cookie.Value}
	participant := saml.SessionParticipant{ServiceProviderEntityID: "https://sp-two.example.com"}

	before, err := test.Server.CloseSessionParticipants(context.Background(), session)
	require.NoError(t, err)

	err = test.Server.AddSessionParticipant(context.Background(), session, participant)
	assert.True(t, errors.Is(err, saml.ErrSessionParticipantsClosed))

	after, err := test.Server.CloseSessionParticipants(context.Background(), session)
	require.NoError(t, err)
	assert.Equal(t, after, before)

	require.NoError(t, test.Server.TerminateSession(context.Background(), httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/logout/start", nil), session))
	assert.True(t, test.Server.AddSessionParticipant(context.Background(), session, participant) != nil)
}

func TestServerClosedSessionIsNotUsed(t *testing.T) {
	test := logoutTest(t)
	cookie := loggedInCookie(t, test)

	r := httptest.NewRequest(http.MethodGet, "/sso", nil)
	r.AddCookie(cookie)

	session, err := test.Server.existingSession(r.Context(), r)
	require.NoError(t, err)
	require.NotNil(t, session)

	_, err = test.Server.CloseSessionParticipants(context.Background(), session)
	require.NoError(t, err)

	session, err = test.Server.existingSession(r.Context(), r)
	require.NoError(t, err)
	assert.Nil(t, session)
}

func TestServerSaveLogoutStateIsConditional(t *testing.T) {
	test := logoutTest(t)

	state := &saml.LogoutState{ID: "state", Revision: 1}
	require.NoError(t, test.Server.SaveLogoutState(context.Background(), state))

	stale := *state
	state.Revision = 2
	require.NoError(t, test.Server.SaveLogoutState(context.Background(), state))

	stale.Revision = 2
	assert.True(t, errors.Is(test.Server.SaveLogoutState(context.Background(), &stale), saml.ErrLogoutStateConflict))

	require.NoError(t, test.Server.DeleteLogoutState(context.Background(), state.ID))
	state.Revision = 3
	assert.True(t, errors.Is(test.Server.SaveLogoutState(context.Background(), state), saml.ErrLogoutStateConflict))
}

func logoutTest(t *testing.T) *ServerTest {
	t.Helper()
	test := NewServerTest(t)
	hardeningAddUser(t, test)
	test.SP.SloURL = mustParseURL("https://sp.example.com/saml2/slo")
	test.SP.LogoutBindings = []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding}
	signer := signingServiceProvider(test)
	metadata := signer.Metadata()
	unsigned := false
	metadata.SPSSODescriptors[0].AuthnRequestsSigned = &unsigned
	test.Server.serviceProviders["https://sp.example.com/saml2/metadata"] = metadata

	test.Server.Config.IgnoreSigningCertificateValidityPeriod = true
	test.SP.IgnoreSigningCertificateValidityPeriod = true

	return test
}

func logoutRedirect(t *testing.T, test *ServerTest, nameID string, cookie *http.Cookie, mutate func(*saml.LogoutRequest)) (*httptest.ResponseRecorder, string) {
	t.Helper()

	signer := signingServiceProvider(test)
	request, err := signer.MakeLogoutRequest(signer.GetSLOBindingLocation(saml.HTTPRedirectBinding), nameID)
	require.NoError(t, err)

	if mutate != nil {
		mutate(request)
	}

	u, err := request.Redirect("frob", &signer)
	require.NoError(t, err)

	return serveWithCookie(test, u.String(), cookie), request.ID
}

func issuedNameID(t *testing.T, test *ServerTest, cookie *http.Cookie) string {
	t.Helper()

	session := saml.Session{}
	require.NoError(t, test.Store.Get(context.Background(), "/sessions/"+cookie.Value, &session))

	participants, err := test.Server.SessionParticipants(context.Background(), &session)
	require.NoError(t, err)
	require.Len(t, participants, 1)

	return participants[0].NameID.Value
}

func sessionStored(t *testing.T, test *ServerTest, cookie *http.Cookie) bool {
	t.Helper()

	err := test.Store.Get(context.Background(), "/sessions/"+cookie.Value, &saml.Session{})
	if err == ErrNotFound {
		return false
	}

	require.NoError(t, err)

	return true
}

func logoutStatus(t *testing.T, test *ServerTest, w *httptest.ResponseRecorder, id string) string {
	t.Helper()
	require.Equal(t, w.Code, http.StatusFound, "body: %s", w.Body.String())
	location, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)

	if err := test.SP.ValidateLogoutResponseRedirect(location, []string{id}); err != nil {
		var invalid *saml.InvalidResponseError
		require.ErrorAs(t, err, &invalid)

		return invalid.PrivateErr.Error()
	}

	return saml.StatusSuccess
}

type errorString string

func (e errorString) Error() string { return string(e) }

func signingServiceProvider(test *ServerTest) saml.ServiceProvider {
	signer := test.SP
	signer.SignatureMethod = rsaSHA256SignatureMethod

	return signer
}

func postWithCookie(test *ServerTest, target string, cookie *http.Cookie, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", target, nil)
	if cookie != nil {
		r.AddCookie(cookie)
	}

	for k, v := range headers {
		r.Header.Set(k, v)
	}

	w := httptest.NewRecorder()
	test.Server.ServeHTTP(w, r)

	return w
}
