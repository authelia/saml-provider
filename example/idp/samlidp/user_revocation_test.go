package samlidp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestUserChangesEndTheirSessions(t *testing.T) {
	for name, change := range map[string]struct{ method, body string }{
		"delete":          {method: http.MethodDelete},
		"password change": {method: http.MethodPut, body: `{"password":"correct horse","email":"alice@example.com"}`},
		"email change":    {method: http.MethodPut, body: `{"email":"alice@example.org"}`},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewServerTest(t)
			hardeningAddUser(t, test)
			bob := addBobSession(t, test)
			cookie := loggedInCookie(t, test)

			require.Equal(t, adminRequest(test, change.method, "/users/alice", change.body), http.StatusNoContent)
			assert.False(t, sessionStored(t, test, cookie))
			assertLoggedOut(t, test, cookie)
			assert.True(t, sessionStored(t, test, bob))
		})
	}
}

func TestSessionOfMissingUserIsNotUsed(t *testing.T) {
	test := NewServerTest(t)
	hardeningAddUser(t, test)
	cookie := loggedInCookie(t, test)

	require.NoError(t, test.Store.Delete(context.Background(), "/users/alice"))
	assertLoggedOut(t, test, cookie)
}

func TestUserChangeFailsWhenSessionsCannotBeEnded(t *testing.T) {
	test := NewServerTest(t)
	hardeningAddUser(t, test)
	test.Server.Store = &failingListStore{Store: &test.Store}
	assert.Equal(t, adminRequest(test, http.MethodDelete, "/users/alice", ""), http.StatusInternalServerError)
}

func TestSessionFromEarlierUserRevisionIsNotUsed(t *testing.T) {
	test := NewServerTest(t)
	hardeningAddUser(t, test)
	require.Equal(t, adminRequest(test, http.MethodPut, "/users/alice", `{"password":"hunter2","email":"alice@example.com"}`), http.StatusNoContent)
	cookie := loggedInCookie(t, test)

	var stale map[string]any
	require.NoError(t, test.Store.Get(context.Background(), "/sessions/"+cookie.Value, &stale))

	require.Equal(t, adminRequest(test, http.MethodPut, "/users/alice", `{"email":"alice@example.org"}`), http.StatusNoContent)
	require.NoError(t, test.Store.Put(context.Background(), "/sessions/"+cookie.Value, stale))
	assertLoggedOut(t, test, cookie)
}

func TestUserRevisionIsNotTakenFromTheRequest(t *testing.T) {
	test := NewServerTest(t)
	require.Equal(t, adminRequest(test, http.MethodPut, "/users/carol", `{"revision":"chosen"}`), http.StatusNoContent)

	user := User{}
	require.NoError(t, test.Store.Get(context.Background(), "/users/carol", &user))
	assert.True(t, user.Revision != "" && user.Revision != "chosen", user.Revision)
}

func addBobSession(t *testing.T, test *ServerTest) *http.Cookie {
	t.Helper()
	require.NoError(t, test.Store.Put(context.Background(), "/users/bob", User{Name: "bob", Email: "bob@example.com"}))
	require.NoError(t, test.Store.Put(context.Background(), "/sessions/bob-session", saml.Session{
		ID:         "bob-session",
		UserName:   "bob",
		NameID:     "bob@example.com",
		CreateTime: testNow(),
		ExpireTime: testNow().Add(time.Hour),
	}))

	return &http.Cookie{Name: "session", Value: "bob-session", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

func adminRequest(test *ServerTest, method, path, body string) int {
	w := httptest.NewRecorder()
	test.Server.ServeHTTP(w, httptest.NewRequest(method, "https://idp.example.com"+path, strings.NewReader(body)))

	return w.Code
}

func assertLoggedOut(t *testing.T, test *ServerTest, cookie *http.Cookie) {
	t.Helper()
	w := serveWithCookie(test, constrainedRequestURL(t, test, false, false), cookie)
	assert.True(t, strings.Contains(w.Body.String(), `name="password"`), w.Body.String())
}

type failingListStore struct {
	Store
}

func (failingListStore) List(context.Context, string) ([]string, error) {
	return nil, errors.New("store unavailable")
}
