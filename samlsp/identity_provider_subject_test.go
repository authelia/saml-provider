// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlidp"
)

type subjectEnforcerFunc func(*samlidp.AuthnRequest, *saml.Session) error

func (f subjectEnforcerFunc) EnforceSubject(_ context.Context, req *samlidp.AuthnRequest, session *saml.Session) error {
	return f(req, session)
}

func subjectSession() *saml.Session {
	return &saml.Session{ID: "s", NameID: "alice", NameIDFormat: string(saml.EmailAddressNameIDFormat)}
}

func subjectResponse(t *testing.T, w *httptest.ResponseRecorder) saml.Response {
	t.Helper()
	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())
	_, response := postedResponse(t, w.Body.String())

	return response
}

func assertAuthnFailed(t *testing.T, response saml.Response) {
	t.Helper()
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusResponder)
	require.NotNil(t, response.Status.StatusCode.StatusCode)
	assert.Equal(t, response.Status.StatusCode.StatusCode.Value, saml.StatusAuthnFailed)
	assert.Nil(t, response.Assertion)
	assert.Nil(t, response.EncryptedAssertion)
}

type assertionMakerFunc func(*samlidp.AuthnRequest, *saml.Session) error

func (f assertionMakerFunc) MakeAssertion(_ context.Context, req *samlidp.AuthnRequest, session *saml.Session) error {
	return f(req, session)
}
