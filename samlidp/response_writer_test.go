// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestResponseFormWriterWritesTheResponse(t *testing.T) {
	session := &saml.Session{ID: "f00df00df00d", NameID: "alice", UserName: "alice", Index: "index-1"}
	test, provider, capture := newParticipantTest(t, session)

	test.Config().ResponseFormWriter = func(w http.ResponseWriter, req *AuthnRequest, form AuthnRequestForm) error {
		assert.Equal(t, "no-cache, no-store", w.Header().Get("Cache-Control"))
		assert.Equal(t, spConfig(&test.SP).AcsURL.String(), form.URL)
		assert.Same(t, session, req.Session)
		assert.Len(t, provider.added, 1)

		w.Header().Set("X-Page", "application")

		return defaultResponseFormTemplate.Execute(w, form)
	}

	w := serveParticipantSSO(t, test, nil)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "application", w.Header().Get("X-Page"))
	assertSuccessStatus(t, w)
	assertParticipantRecorded(t, test, provider, capture, session)
}

func TestResponseFormWriterGetsNoAssertionOnceALogoutHasBegun(t *testing.T) {
	test, provider, _ := newParticipantTest(t, &saml.Session{ID: "f00df00df00d", NameID: "alice", UserName: "alice", Index: "index-1"})
	provider.err = errors.New("the session is closed")

	calls := 0
	test.Config().ResponseFormWriter = func(w http.ResponseWriter, _ *AuthnRequest, form AuthnRequestForm) error {
		calls++

		return defaultResponseFormTemplate.Execute(w, form)
	}

	w := serveParticipantSSO(t, test, nil)
	_, response := postedResponse(t, w.Body.String())
	assert.Equal(t, saml.StatusResponder, response.Status.StatusCode.Value)
	assert.Nil(t, response.Assertion)
	assert.Nil(t, response.EncryptedAssertion)
	assert.Equal(t, 1, calls)
}

func TestResponseFormWriterErrors(t *testing.T) {
	session := &saml.Session{ID: "f00df00df00d", NameID: "alice", UserName: "alice", Index: "index-1"}

	t.Run("nothing written", func(t *testing.T) {
		test, _, _ := newParticipantTest(t, session)
		calls := 0
		test.Config().ResponseFormWriter = func(w http.ResponseWriter, _ *AuthnRequest, form AuthnRequestForm) error {
			if calls++; calls == 1 {
				return fmt.Errorf("%w: no page", saml.ErrResponseNotBuilt)
			}

			return defaultResponseFormTemplate.Execute(w, form)
		}

		_, response := postedResponse(t, serveParticipantSSO(t, test, nil).Body.String())
		assert.Equal(t, saml.StatusResponder, response.Status.StatusCode.Value)
		assert.Equal(t, 2, calls)
	})

	t.Run("nothing written for the error either", func(t *testing.T) {
		test, _, _ := newParticipantTest(t, session)
		test.Config().ResponseFormWriter = func(http.ResponseWriter, *AuthnRequest, AuthnRequestForm) error {
			return saml.ErrResponseNotBuilt
		}

		assert.Equal(t, http.StatusInternalServerError, serveParticipantSSO(t, test, nil).Code)
	})

	t.Run("written in part", func(t *testing.T) {
		test, _, _ := newParticipantTest(t, session)
		test.Config().ResponseFormWriter = func(w http.ResponseWriter, _ *AuthnRequest, _ AuthnRequestForm) error {
			_, err := w.Write([]byte("partial"))
			require.NoError(t, err)

			return errors.New("connection lost")
		}

		assert.Equal(t, "partial", serveParticipantSSO(t, test, nil).Body.String())
	})
}
