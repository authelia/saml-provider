// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/samlidp"
)

func TestSPRequestsAndReceivesASimpleSignResponse(t *testing.T) {
	test := signatureTestIDP(t)
	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) {
			return test.SP.Metadata(context.Background()), nil
		},
	}
	test.Config().SessionProvider = &mockSessionProvider{GetSessionFunc: func(http.ResponseWriter, *http.Request, *samlidp.AuthnRequest) *saml.Session {
		return &saml.Session{ID: "session", NameID: "alice", UserName: "alice"}
	}}

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), test.SP.GetSSOBindingLocation(context.Background(), saml.HTTPPostSimpleSignBinding), saml.HTTPPostSimpleSignBinding, saml.HTTPPostSimpleSignBinding)
	require.NoError(t, err)
	form, err := test.SP.PostSimpleSignForm(context.Background(), request, "relay", "")
	require.NoError(t, err)

	w := httptest.NewRecorder()
	test.IDP.ServeSSO(w, postForm(signatureTestSSOURL, formValues(string(form))))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	response := formValues(w.Body.String())
	require.NotEmpty(t, response.Get("Signature"))
	assert.Equal(t, "relay", response.Get("RelayState"))

	r := postForm(spConfig(&test.SP).AcsURL.String(), response)
	require.NoError(t, r.ParseForm())

	assertion, err := test.SP.ParseResponse(r, []string{request.ID})
	require.NoError(t, privateError(err))
	assert.NotEmpty(t, assertion.Assertion().Subject.NameID.Value)
}

func TestSPSendsSimpleSignAuthnRequest(t *testing.T) {
	for _, relayState := range []string{"relay", ""} {
		test := signatureTestIDP(t)
		spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())

		form, err := spPostSimpleSignAuthenticationRequest(context.Background(), &test.SP, relayState)
		require.NoError(t, err)

		fields := formValues(string(form))
		assert.Equal(t, relayState != "", fields.Has("RelayState"))
		assert.Contains(t, string(form), `action="`+signatureTestSSOURL+`"`)

		message, err := base64.StdEncoding.DecodeString(fields.Get("SAMLRequest"))
		require.NoError(t, err)
		assert.Contains(t, string(message), "<ds:Signature")

		req, err := samlidp.NewAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, fields))
		require.NoError(t, err)
		require.NotNil(t, req.SimpleSignature)
		require.NoError(t, req.Validate())
		assert.Equal(t, relayState, req.RelayState)
	}
}

func TestSPSendsUnsignedSimpleSignAuthnRequest(t *testing.T) {
	test := signatureTestIDP(t)
	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())
	spConfig(&test.SP).SignatureMethod = ""
	spConfig(&test.SP).SendUnsignedAuthnRequests = true

	form, err := spPostSimpleSignAuthenticationRequest(context.Background(), &test.SP, "relay")
	require.NoError(t, err)

	fields := formValues(string(form))
	assert.Equal(t, "relay", fields.Get("RelayState"))
	assert.NotEmpty(t, fields.Get("SAMLRequest"))
	assert.False(t, fields.Has("SigAlg"))
	assert.False(t, fields.Has("Signature"))
}

func TestSPPostFormHasNoSimpleSignature(t *testing.T) {
	for parameter, form := range map[string][]byte{
		"SAMLRequest":  messagePostForm(&saml.LogoutRequest{}, ""),
		"SAMLResponse": messagePostForm(&saml.LogoutResponse{}, ""),
	} {
		fields := formFields(string(form))
		assert.Len(t, fields, 2)
		assert.Contains(t, fields, parameter)
		assert.Contains(t, fields, "RelayState")
	}
}

func TestSPRefusesToSendOnSimpleSign(t *testing.T) {
	test, _ := logoutReceiver(t)
	long := strings.Repeat("a", saml.MaxRelayStateLength+1)

	_, err := spPostSimpleSignAuthenticationRequest(context.Background(), &test.SP, long)
	require.ErrorIs(t, err, saml.ErrRelayStateTooLong)
	_, err = spPostSimpleSignLogoutRequest(context.Background(), &test.SP, "alice", long)
	require.ErrorIs(t, err, saml.ErrRelayStateTooLong)
	_, err = test.SP.PostSimpleSignForm(context.Background(), &saml.AuthnRequest{}, long, "")
	require.ErrorIs(t, err, saml.ErrRelayStateTooLong)
	_, err = test.SP.PostSimpleSignForm(context.Background(), &saml.LogoutRequest{}, long, "")
	require.ErrorIs(t, err, saml.ErrRelayStateTooLong)

	spStore(&test.SP).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = []saml.Endpoint{{Binding: saml.HTTPPostBinding, Location: logoutTestSLOURL}}
	spStore(&test.SP).IDPMetadata.IDPSSODescriptors[0].SingleSignOnServices = []saml.Endpoint{{Binding: saml.HTTPPostBinding, Location: signatureTestSSOURL}}

	_, err = spPostSimpleSignAuthenticationRequest(context.Background(), &test.SP, "")
	require.ErrorContains(t, err, "no SingleSignOnService")
	_, err = spPostSimpleSignLogoutRequest(context.Background(), &test.SP, "alice", "")
	require.ErrorContains(t, err, "no SingleLogoutService")
	_, err = spPostSimpleSignLogoutResponse(context.Background(), &test.SP, "id-request", "")
	require.ErrorContains(t, err, "no SingleLogoutService")
}

func TestSPSimpleSignLogoutResponse(t *testing.T) {
	testCases := []struct {
		name     string
		response func(*saml.LogoutResponse)
		form     func(form url.Values)
		expected *saml.StatusError
	}{
		{name: "Valid"},
		{name: "AnotherRelayState", form: func(form url.Values) { form.Set("RelayState", "other") }, expected: saml.ErrInvalidSignature},
		{name: "NoSigAlg", form: func(form url.Values) { form.Del("SigAlg") }, expected: saml.ErrInvalidSignature},
		{name: "NoSignature", form: func(form url.Values) { form.Del("Signature") }, expected: saml.ErrInvalidSignature},
		{name: "Neither", form: func(form url.Values) { form.Del("Signature"); form.Del("SigAlg") }, expected: saml.ErrSignatureRequired},
		{name: "NoDestination", response: func(r *saml.LogoutResponse) { r.Destination = "" }, expected: saml.ErrDestinationMismatch},
		{name: "ToAnotherRequest", response: func(r *saml.LogoutResponse) { r.InResponseTo = "id-other" }, expected: saml.ErrInResponseToMismatch},
		{name: "NotValidInItself", response: func(r *saml.LogoutResponse) {
			r.Signature = etree.NewElement("ds:Signature")
			r.Signature.CreateAttr("xmlns:ds", dsig.Namespace)
		}, expected: saml.ErrInvalidSignature},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, peer := logoutReceiver(t)

			response, err := withoutSignatures(*peer).MakeLogoutResponse(context.Background(), spConfig(&test.SP).SloURL.String(), "id-request")
			require.NoError(t, err)

			if tc.response != nil {
				tc.response(response)
			}

			form := simpleSignedForm(t, peer, "SAMLResponse", elementXML(t, response.Element()), "relay")
			if tc.form != nil {
				tc.form(form)
			}

			err = test.SP.ValidateLogoutResponseRequest(postForm(spConfig(&test.SP).SloURL.String(), form), []string{"id-request"})
			if tc.expected == nil {
				require.NoError(t, privateError(err))

				return
			}

			requireOnlyResponseError(t, err, tc.expected)
		})
	}
}

func TestSPSimpleSignLogoutRequestWithOneInvalidSignature(t *testing.T) {
	testCases := []struct {
		name        string
		haveMessage bool
		haveForm    bool
	}{
		{"BothValid", true, true},
		{"InvalidMessage", false, true},
		{"InvalidForm", true, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, peer := logoutReceiver(t)
			other := *cloneSP(peer)
			otherSP := serviceProviderWithOtherKey(t, test)
			spConfig(&other).Key, spConfig(&other).Certificate = spConfig(&otherSP).Key, spConfig(&otherSP).Certificate

			signers := map[bool]*Provider{true: peer, false: &other}
			request := idpLogoutRequest(test)
			require.NoError(t, signers[tc.haveMessage].SignLogoutRequest(context.Background(), request))
			form := simpleSignedForm(t, signers[tc.haveForm], "SAMLRequest", elementXML(t, request.Element()), "relay")

			_, answered, err := receiveLogoutRequest(t, test, postForm(spConfig(&test.SP).SloURL.String(), form), nil)
			if tc.haveMessage && tc.haveForm {
				require.NoError(t, err)

				return
			}

			assert.False(t, answered)
			assert.ErrorIs(t, err, saml.ErrInvalidSignature)
		})
	}
}

func TestSPRefusesSimpleSignLogoutRequestWithAnotherRelayState(t *testing.T) {
	test, peer := logoutReceiver(t)
	form := simpleSignedForm(t, peer, "SAMLRequest", elementXML(t, idpLogoutRequest(test).Element()), "relay")
	form.Set("RelayState", "other")

	_, answered, err := receiveLogoutRequest(t, test, postForm(spConfig(&test.SP).SloURL.String(), form), nil)
	assert.False(t, answered)
	assert.ErrorIs(t, err, saml.ErrInvalidSignature)
}

func TestSPMetadataListsSimpleSign(t *testing.T) {
	test := signatureTestIDP(t)
	spConfig(&test.SP).LogoutBindings = []string{saml.HTTPPostSimpleSignBinding}

	role := test.SP.Metadata(context.Background()).SPSSODescriptors[0]
	acs, slo := spConfig(&test.SP).AcsURL.String(), spConfig(&test.SP).SloURL.String()

	assert.Equal(t, []saml.IndexedEndpoint{
		{Binding: saml.HTTPPostBinding, Location: acs, Index: 1},
		{Binding: saml.HTTPArtifactBinding, Location: acs, Index: 2},
		{Binding: simpleSignTestBinding, Location: acs, Index: 3},
	}, role.AssertionConsumerServices)
	assert.Equal(t, []saml.Endpoint{{Binding: simpleSignTestBinding, Location: slo, ResponseLocation: slo}}, role.SingleLogoutServices)
}

func formValues(body string) url.Values {
	values := url.Values{}
	for field, value := range formFields(body) {
		values.Set(field, value)
	}

	return values
}
