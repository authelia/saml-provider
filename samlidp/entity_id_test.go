// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestIDPEntityIDDefaultsToMetadataURL(t *testing.T) {
	test, req := entityIDRequest(t, "")

	assert.Equal(t, test.IDP.Metadata(context.Background()).EntityID, "https://idp.example.com/saml/metadata")

	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "session", NameID: "alice"}))
	assert.Equal(t, req.Assertion.Issuer.Value, "https://idp.example.com/saml/metadata")
	assert.Equal(t, req.Assertion.Subject.NameID.NameQualifier, "https://idp.example.com/saml/metadata")
}

func TestIDPEntityIDInMetadata(t *testing.T) {
	test, _ := entityIDRequest(t, entityIDTestValue)

	assert.Equal(t, test.IDP.Metadata(context.Background()).EntityID, entityIDTestValue)

	w := httptest.NewRecorder()
	test.IDP.Handler(context.Background()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, test.Config().MetadataURL.String(), nil))
	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	var metadata saml.EntityDescriptor
	require.NoError(t, xml.Unmarshal(w.Body.Bytes(), &metadata))
	assert.Equal(t, metadata.EntityID, entityIDTestValue)
}

func TestIDPEntityIDInAssertion(t *testing.T) {
	_, req := entityIDRequest(t, entityIDTestValue)

	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "session", NameID: "alice"}))
	assert.Equal(t, req.Assertion.Issuer.Value, entityIDTestValue)
	assert.Equal(t, req.Assertion.Subject.NameID.NameQualifier, entityIDTestValue)

	require.NoError(t, req.MakeResponse())
	issuer := req.responseEl.FindElement("./Issuer")
	require.NotNil(t, issuer)
	assert.Equal(t, issuer.Text(), entityIDTestValue)
}

func TestIDPEntityIDInErrorResponse(t *testing.T) {
	_, req := entityIDRequest(t, entityIDTestValue)

	w := httptest.NewRecorder()
	require.NoError(t, req.WriteErrorResponse(w, saml.ErrNoPassive))

	_, response := postedResponse(t, w.Body.String())
	require.NotNil(t, response.Issuer)
	assert.Equal(t, response.Issuer.Value, entityIDTestValue)
}

func TestIDPEntityIDInLogoutResponse(t *testing.T) {
	test, _ := logoutTestIDP(t)
	test.Config().EntityID = entityIDTestValue
	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())

	r, id := postLogoutRequest(t, &test.SP, nil)
	encoded, _, response := postedLogoutResponse(t, serveSLO(test, r))
	require.NotNil(t, response.Issuer)
	assert.Equal(t, response.Issuer.Value, entityIDTestValue)
	assert.NoError(t, test.SP.ValidateLogoutResponseForm(context.Background(), encoded, []string{id}))
}

func TestIDPEntityIDInLogoutRequest(t *testing.T) {
	test, _ := logoutTestIDP(t)
	test.Config().EntityID = entityIDTestValue

	state := &LogoutState{ExpireTime: testNow().Add(time.Minute)}
	participant := &LogoutParticipant{NameID: saml.NameID{Value: "alice"}}

	request, err := test.IDP.makeLogoutRequest(httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/slo", nil), state, participant, nil, &saml.Endpoint{Location: "https://sp.example.com/saml2/slo"})
	require.NoError(t, err)
	require.NotNil(t, request.Issuer)
	assert.Equal(t, request.Issuer.Value, entityIDTestValue)
}

func TestIDPEntityIDInArtifactSourceID(t *testing.T) {
	test, _ := logoutTestIDP(t)
	test.Config().EntityID = entityIDTestValue

	message := etree.NewElement("samlp:Response")

	artifact, _, err := test.IDP.issueArtifact(t.Context(), spConfig(&test.SP).EntityID, "", message)
	require.NoError(t, err)
	assert.Equal(t, artifact.SourceID, saml.ArtifactSourceID(test.IDP.Metadata(context.Background()).EntityID))
	assert.Equal(t, artifact.SourceID, saml.ArtifactSourceID(entityIDTestValue))
}

func TestIDPRefusesInvalidEntityID(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{name: "Relative", have: "idp"},
		{name: "Whitespace", have: "urn:example: idp"},
		{name: "TooLong", have: "urn:example:" + strings.Repeat("a", 256-len("urn:example:")+1)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, req := entityIDRequest(t, tc.have)

			w := httptest.NewRecorder()
			test.IDP.ServeMetadata(w, httptest.NewRequest(http.MethodGet, test.Config().MetadataURL.String(), nil))
			assert.Equal(t, w.Code, http.StatusInternalServerError)
			assert.False(t, strings.Contains(w.Body.String(), "EntityDescriptor"))

			require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "session", NameID: "alice"}))
			assert.ErrorContains(t, req.MakeAssertionEl(), "entity ID")

			w = httptest.NewRecorder()
			assert.ErrorContains(t, req.WriteErrorResponse(w, saml.ErrServerError), "entity ID")
			assert.Equal(t, w.Body.Len(), 0)
		})
	}
}

func TestIDPAcceptsLongestEntityID(t *testing.T) {
	entityID := "urn:example:" + strings.Repeat("a", 256-len("urn:example:"))
	_, req := entityIDRequest(t, entityID)

	w := httptest.NewRecorder()
	require.NoError(t, req.WriteErrorResponse(w, saml.ErrServerError))
	_, response := postedResponse(t, w.Body.String())
	assert.Equal(t, response.Issuer.Value, entityID)
}

func TestIDPRefusesInvalidEntityIDInLogoutResponse(t *testing.T) {
	test, _ := logoutTestIDP(t)
	r, _ := postLogoutRequest(t, &test.SP, nil)
	test.Config().EntityID = "idp"

	w := serveSLO(test, r)
	assert.Equal(t, w.Code, http.StatusInternalServerError)
	assert.False(t, strings.Contains(w.Body.String(), "SAMLResponse"))
}

func entityIDRequest(t *testing.T, entityID string) (*IdentityProviderTest, *AuthnRequest) {
	t.Helper()
	test, req := errorResponseRequest(t)
	test.Config().EntityID = entityID

	return test, req
}
