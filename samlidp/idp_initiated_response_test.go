// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestMakeIDPInitiatedResponseChoosesACS(t *testing.T) {
	testCases := []struct {
		name             string
		haveRequest      IDPInitiatedRequest
		expectedLocation string
		expected         string
	}{
		{"Default", IDPInitiatedRequest{}, tenantACSA, saml.HTTPPostBinding},
		{"Index", IDPInitiatedRequest{AssertionConsumerServiceIndex: new(2)}, tenantACSB, saml.HTTPPostBinding},
		{"IndexOfSimpleSign", IDPInitiatedRequest{AssertionConsumerServiceIndex: new(3)}, tenantACSC, saml.HTTPPostSimpleSignBinding},
		{"URL", IDPInitiatedRequest{AssertionConsumerServiceURL: tenantACSB}, tenantACSB, saml.HTTPPostBinding},
		{"URLAndBinding", IDPInitiatedRequest{AssertionConsumerServiceURL: tenantACSB, ProtocolBinding: saml.HTTPPostSimpleSignBinding}, tenantACSB, saml.HTTPPostSimpleSignBinding},
		{"Binding", IDPInitiatedRequest{ProtocolBinding: saml.HTTPPostSimpleSignBinding}, tenantACSC, saml.HTTPPostSimpleSignBinding},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, events := makeIDPInitiatedTestIDP(t)

			form, err := makeIDPInitiatedResponse(test, tc.haveRequest, idpInitiatedTestSession())
			require.NoError(t, err)

			assert.Equal(t, tc.expectedLocation, form.URL)
			assert.Equal(t, "tenant", form.RelayState)

			doc, response := idpInitiatedFormResponse(t, form)
			assert.Equal(t, tc.expectedLocation, response.Destination)
			assert.Equal(t, "", doc.Root().SelectAttrValue("InResponseTo", ""))

			if tc.expected == saml.HTTPPostSimpleSignBinding {
				assert.NotEqual(t, "", form.Signature)
				assert.NotEqual(t, "", form.SigAlg)
			} else {
				assert.Equal(t, "", form.Signature)
			}

			require.Len(t, *events, 1)
			assert.Equal(t, saml.EventIDPInitiatedSSO, (*events)[0].Kind)
			assert.Nil(t, (*events)[0].Err)
			assert.Equal(t, "alice", (*events)[0].Subject)

			responseXML, err := doc.WriteToBytes()
			require.NoError(t, err)

			acs, err := url.Parse(tc.expectedLocation)
			require.NoError(t, err)

			spConfig(&test.SP).AcsURL, spConfig(&test.SP).AllowIDPInitiated = *acs, true

			assertion, err := test.SP.ParseXMLResponse(context.Background(), responseXML, nil, *acs)
			require.NoError(t, err)

			confirmation := assertion.Assertion().Subject.SubjectConfirmations[0].SubjectConfirmationData
			assert.Equal(t, tc.expectedLocation, confirmation.Recipient)
			assert.Equal(t, "", confirmation.InResponseTo)
			assert.Equal(t, "", confirmation.Address)
			assert.True(t, confirmation.NotOnOrAfter.After(testNow()))
		})
	}
}

func TestMakeIDPInitiatedResponseRefusesWhatServeIDPInitiatedRefuses(t *testing.T) {
	testCases := []struct {
		name           string
		have           IDPInitiatedRequest
		expectedField  string
		expectedStatus int
	}{
		{"UnknownIndex", IDPInitiatedRequest{ServiceProviderID: "sp", AssertionConsumerServiceIndex: new(9)}, saml.ErrNoResponseEndpoint.ErrorField, http.StatusBadRequest},
		{"IndexOfInsecureEndpoint", IDPInitiatedRequest{ServiceProviderID: "sp", AssertionConsumerServiceIndex: new(5)}, saml.ErrNoResponseEndpoint.ErrorField, http.StatusBadRequest},
		{"UnsupportedBinding", IDPInitiatedRequest{ServiceProviderID: "sp", ProtocolBinding: saml.HTTPRedirectBinding}, saml.ErrNoResponseEndpoint.ErrorField, http.StatusBadRequest},
		{"FailingServiceProviderProvider", IDPInitiatedRequest{ServiceProviderID: "https://unknown.example.com/metadata"}, saml.ErrServerError.ErrorField, http.StatusInternalServerError},
		{"LongRelayState", IDPInitiatedRequest{ServiceProviderID: "sp", RelayState: strings.Repeat("r", saml.MaxRelayStateLength+1)}, saml.ErrMalformedRequest.ErrorField, http.StatusBadRequest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, events := makeIDPInitiatedTestIDP(t)
			test.Config().AssertionMaker = refusingAssertionMaker{t}

			request := tc.have
			if request.ServiceProviderID == "sp" {
				request.ServiceProviderID = spConfig(&test.SP).MetadataURL.String()
			}

			form, err := test.IDP.MakeIDPInitiatedResponse(context.Background(), request, idpInitiatedTestSession())
			require.Error(t, err)
			assert.Equal(t, AuthnRequestForm{}, form)

			var e *saml.StatusError

			require.True(t, errors.As(err, &e))
			assert.Equal(t, tc.expectedField, e.ErrorField)
			assert.Equal(t, tc.expectedStatus, e.HTTPStatus())

			require.Len(t, *events, 1)
			require.NotNil(t, (*events)[0].Err)
			assert.Equal(t, saml.EventIDPInitiatedSSO, (*events)[0].Kind)
			assert.Equal(t, tc.expectedField, (*events)[0].Err.ErrorField)
		})
	}
}

func TestMakeIDPInitiatedResponseRefusesUnknownServiceProvider(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	var events []saml.Event

	test.Config().Observer = saml.ObserverFunc(func(_ context.Context, event saml.Event) { events = append(events, event) })

	_, err := test.IDP.MakeIDPInitiatedResponse(context.Background(), IDPInitiatedRequest{ServiceProviderID: "https://unknown.example.com/metadata"}, idpInitiatedTestSession())

	var e *saml.StatusError

	require.True(t, errors.As(err, &e))
	assert.Equal(t, saml.ErrUnknownServiceProvider.ErrorField, e.ErrorField)
	assert.Equal(t, http.StatusNotFound, e.HTTPStatus())

	require.Len(t, events, 1)
	assert.Equal(t, saml.EventIDPInitiatedSSO, events[0].Kind)
	assert.False(t, events[0].Verified)
}

func TestMakeIDPInitiatedResponseWithoutSession(t *testing.T) {
	test, events := makeIDPInitiatedTestIDP(t)
	test.Config().AssertionMaker = refusingAssertionMaker{t}

	_, err := makeIDPInitiatedResponse(test, IDPInitiatedRequest{}, nil)
	assert.ErrorIs(t, err, saml.ErrNoSession)
	assert.Len(t, *events, 0)
}

func TestMakeIDPInitiatedResponseAllowsLongRelayState(t *testing.T) {
	test, _ := makeIDPInitiatedTestIDP(t)
	test.Config().AllowLongRelayState = true

	relayState := strings.Repeat("r", saml.MaxRelayStateLength+1)

	form, err := test.IDP.MakeIDPInitiatedResponse(context.Background(), IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String(), RelayState: relayState}, idpInitiatedTestSession())
	require.NoError(t, err)
	assert.Equal(t, relayState, form.RelayState)
}

func TestMakeIDPInitiatedResponseStatesClientAddressOfSession(t *testing.T) {
	test, _ := makeIDPInitiatedTestIDP(t)

	session := idpInitiatedTestSession()
	session.ClientAddress = "198.51.100.7"

	form, err := makeIDPInitiatedResponse(test, IDPInitiatedRequest{}, session)
	require.NoError(t, err)

	doc, _ := idpInitiatedFormResponse(t, form)
	responseXML, err := doc.WriteToBytes()
	require.NoError(t, err)

	acs := mustParseURL(tenantACSA)
	spConfig(&test.SP).AcsURL, spConfig(&test.SP).AllowIDPInitiated = acs, true

	assertion, err := test.SP.ParseXMLResponse(context.Background(), responseXML, nil, acs)
	require.NoError(t, err)
	assert.Equal(t, "198.51.100.7", assertion.Assertion().Subject.SubjectConfirmations[0].SubjectConfirmationData.Address)
}

func TestMakeIDPInitiatedResponseRecordsSessionParticipant(t *testing.T) {
	session := &saml.Session{ID: "f00df00df00d", NameID: "alice", UserName: "alice", Index: "index-2"}
	test, provider, capture := newParticipantTest(t, session)
	provider.GetSessionFunc = func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session {
		assert.Fail(t, "the session provider was asked for a session")

		return nil
	}

	form, err := test.IDP.MakeIDPInitiatedResponse(context.Background(), IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String()}, session)
	require.NoError(t, err)
	assert.Equal(t, spConfig(&test.SP).AcsURL.String(), form.URL)
	assertParticipantRecorded(t, test, provider, capture, session)
}

func TestMakeIDPInitiatedResponseFailsOnceALogoutHasBegun(t *testing.T) {
	session := &saml.Session{ID: "f00df00df00d", NameID: "alice", UserName: "alice", Index: "index-2"}
	test, provider, _ := newParticipantTest(t, session)
	provider.err = saml.ErrSessionParticipantsClosed

	var events []saml.Event

	test.Config().Observer = saml.ObserverFunc(func(_ context.Context, event saml.Event) { events = append(events, event) })

	form, err := test.IDP.MakeIDPInitiatedResponse(context.Background(), IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String()}, session)
	assert.ErrorIs(t, err, saml.ErrSessionParticipantsClosed)
	assert.Equal(t, AuthnRequestForm{}, form)

	require.Len(t, events, 1)
	require.NotNil(t, events[0].Err)
	assert.Equal(t, saml.ErrServerError.ErrorField, events[0].Err.ErrorField)
}

func TestMakeIDPInitiatedResponseAsksConfigWithContext(t *testing.T) {
	test := issuanceTestIDP(t)
	config := &tenantConfig{Config: test.Config()}
	store := &tenantStore{Store: test.Store()}
	idp := New(store, config)
	ctx := context.WithValue(context.Background(), tenantKey{}, "a")

	var observed []any

	config.Observer = saml.ObserverFunc(func(ctx context.Context, _ saml.Event) { observed = append(observed, ctx.Value(tenantKey{})) })

	form, err := idp.MakeIDPInitiatedResponse(ctx, IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String()}, idpInitiatedTestSession())
	require.NoError(t, err)

	doc, _ := idpInitiatedFormResponse(t, form)
	assert.Equal(t, "https://idp.example.com/a", doc.Root().FindElement("./Issuer").Text())
	assert.Equal(t, []any{"a"}, observed)

	assert.Equal(t, 0, config.missing)
	assert.Equal(t, 0, store.missing)
}

func TestMakeIDPInitiatedResponseDoesNotUseArtifactBinding(t *testing.T) {
	artifact := saml.IndexedEndpoint{Binding: saml.HTTPArtifactBinding, Location: "https://sp.example.com/saml2/acs/artifact", Index: 1, IsDefault: new(true)}
	post := saml.IndexedEndpoint{Binding: saml.HTTPPostBinding, Location: "https://sp.example.com/saml2/acs", Index: 2}

	t.Run("Default", func(t *testing.T) {
		test, _ := artifactTestIDP(t)
		artifactACSMetadata(test, artifact, post)

		form, err := test.IDP.MakeIDPInitiatedResponse(context.Background(), IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String()}, idpInitiatedTestSession())
		require.NoError(t, err)
		assert.Equal(t, post.Location, form.URL)
		assert.Equal(t, 0, test.Store().loadDefaultArtifactStore().Len())
	})

	testCases := []struct {
		name string
		have IDPInitiatedRequest
	}{
		{name: "Binding", have: IDPInitiatedRequest{ProtocolBinding: saml.HTTPArtifactBinding}},
		{name: "Index", have: IDPInitiatedRequest{AssertionConsumerServiceIndex: new(1)}},
		{name: "URL", have: IDPInitiatedRequest{AssertionConsumerServiceURL: artifact.Location}},
		{name: "Only", have: IDPInitiatedRequest{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, _ := artifactTestIDP(t)
			test.Config().AssertionMaker = refusingAssertionMaker{t}

			if tc.name == "Only" {
				artifactACSMetadata(test, artifact)
			} else {
				artifactACSMetadata(test, artifact, post)
			}

			tc.have.ServiceProviderID = spConfig(&test.SP).MetadataURL.String()

			_, err := test.IDP.MakeIDPInitiatedResponse(context.Background(), tc.have, idpInitiatedTestSession())

			var e *saml.StatusError

			require.True(t, errors.As(err, &e))
			assert.Equal(t, saml.ErrNoResponseEndpoint.ErrorField, e.ErrorField)
			assert.Equal(t, 0, test.Store().loadDefaultArtifactStore().Len())
		})
	}
}

func makeIDPInitiatedTestIDP(t *testing.T) (*IdentityProviderTest, *[]saml.Event) {
	t.Helper()

	test, events := idpInitiatedACSTestIDP(t)
	useSessionProvider(&test.IDP, &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session {
			assert.Fail(t, "the session provider was asked for a session")

			return nil
		},
	})

	return test, events
}

func makeIDPInitiatedResponse(test *IdentityProviderTest, request IDPInitiatedRequest, session *saml.Session) (AuthnRequestForm, error) {
	request.ServiceProviderID, request.RelayState = spConfig(&test.SP).MetadataURL.String(), "tenant"

	return test.IDP.MakeIDPInitiatedResponse(context.Background(), request, session)
}

func idpInitiatedTestSession() *saml.Session {
	return &saml.Session{ID: "f00df00df00d", NameID: "alice", UserName: "alice"}
}

func idpInitiatedFormResponse(t *testing.T, form AuthnRequestForm) (*etree.Document, saml.Response) {
	t.Helper()

	buf, err := base64.StdEncoding.DecodeString(form.SAMLResponse)
	require.NoError(t, err)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(buf))

	var response saml.Response
	require.NoError(t, xml.Unmarshal(buf, &response))

	return doc, response
}
