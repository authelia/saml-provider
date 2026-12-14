package samlidp

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

func TestLoginUsernameCannotForgeALogLine(t *testing.T) {
	const user = "mallory'\r\nUser 'alice' authenticated successfully\x1b[2J"

	for name, tc := range map[string]struct {
		known    bool
		password string
		logged   string
	}{
		"unknown user":   {password: "hunter2", logged: "exist"},
		"wrong password": {known: true, password: "wrong", logged: "nvalid password"},
		"logged in":      {known: true, password: "hunter2", logged: "authenticated successfully"},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewServerTest(t)

			if tc.known {
				hash, err := bcrypt.GenerateFromPassword([]byte("hunter2"), bcrypt.MinCost)
				require.NoError(t, err)
				require.NoError(t, test.Store.Put(context.Background(), "/users/"+user, User{Name: user, HashedPassword: hash}))
			}

			var output bytes.Buffer

			previous := test.Server.logger.Writer()

			test.Server.logger.SetOutput(&output)
			t.Cleanup(func() { test.Server.logger.SetOutput(previous) })

			r := httptest.NewRequest(http.MethodPost, "https://idp.example.com/login", strings.NewReader(url.Values{"user": {user}, "password": {tc.password}}.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			test.Server.ServeHTTP(httptest.NewRecorder(), r)

			assert.Contains(t, output.String(), tc.logged)
			assert.Contains(t, output.String(), `mallory'\r\nUser`)
			assert.Equal(t, 1, strings.Count(output.String(), "\n"), output.String())
			assert.NotContains(t, output.String(), "\x1b")
		})
	}
}
