// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/sigverify"
)

func TestSPSimpleSignResponse(t *testing.T) {
	set := func(field, value string) func(*testing.T, *ServiceProvider, url.Values) {
		return func(_ *testing.T, _ *ServiceProvider, form url.Values) { form.Set(field, value) }
	}
	remove := func(field string) func(*testing.T, *ServiceProvider, url.Values) {
		return func(_ *testing.T, _ *ServiceProvider, form url.Values) { form.Del(field) }
	}

	for name, tc := range map[string]struct {
		relayState string
		response   func(sp *ServiceProvider, response *etree.Element)
		form       func(t *testing.T, signer *ServiceProvider, form url.Values)
		expected   *StatusError
	}{
		"with a RelayState":      {relayState: "relay & more"},
		"without a RelayState":   {},
		"an empty RelayState":    {form: set("RelayState", "")},
		"another RelayState":     {relayState: "relay", form: set("RelayState", "other"), expected: ErrInvalidSignature},
		"the RelayState is gone": {relayState: "relay", form: remove("RelayState"), expected: ErrInvalidSignature},
		"a RelayState is added":  {form: set("RelayState", "other"), expected: ErrInvalidSignature},
		"another algorithm":      {form: set("SigAlg", dsig.RSASHA512SignatureMethod), expected: ErrInvalidSignature},
		"an unknown algorithm":   {form: set("SigAlg", "none"), expected: ErrInvalidSignature},
		"no SigAlg":              {form: remove("SigAlg"), expected: ErrInvalidSignature},
		"no Signature":           {form: remove("Signature"), expected: ErrInvalidSignature},
		"an empty Signature":     {form: set("Signature", ""), expected: ErrInvalidSignature},
		"no Destination":         {response: setResponse(".", "Destination", ""), expected: ErrDestinationMismatch},
		"another Destination":    {response: setResponse(".", "Destination", "https://other.example.com/acs"), expected: ErrDestinationMismatch},
		"another status":         {response: setResponse("./Status/StatusCode", "Value", StatusResponder), expected: ErrReceivedStatus},
		"another message": {form: func(t *testing.T, _ *ServiceProvider, form url.Values) {
			message, err := base64.StdEncoding.DecodeString(form.Get("SAMLResponse"))
			require.NoError(t, err)
			form.Set("SAMLResponse", base64.StdEncoding.EncodeToString(append(message, '\n')))
		}, expected: ErrInvalidSignature},
		"signed as a request": {form: func(t *testing.T, signer *ServiceProvider, form url.Values) {
			message, err := base64.StdEncoding.DecodeString(form.Get("SAMLResponse"))
			require.NoError(t, err)
			form.Set("Signature", simpleSignedForm(t, signer, "SAMLRequest", string(message), "").Get("Signature"))
		}, expected: ErrInvalidSignature},
		"the RelayState is in the message": {relayState: "relay", form: func(t *testing.T, _ *ServiceProvider, form url.Values) {
			message, err := base64.StdEncoding.DecodeString(form.Get("SAMLResponse"))
			require.NoError(t, err)
			form.Set("SAMLResponse", base64.StdEncoding.EncodeToString(append(message, "&RelayState=relay;"...)))
			form.Del("RelayState")
		}, expected: ErrMalformedRequest},
	} {
		t.Run(name, func(t *testing.T) {
			test, response := responseOfUnsignedAssertion(t)
			if tc.response != nil {
				tc.response(&test.SP, response)
			}

			signer := identityProviderAsPeer(test)
			form := simpleSignedForm(t, signer, "SAMLResponse", string(receivedXML(t, response)), tc.relayState)

			if tc.form != nil {
				tc.form(t, signer, form)
			}

			assertion, err := parsePostedResponse(t, &test.SP, form)
			if tc.expected != nil {
				requireOnlyResponseError(t, err, tc.expected)

				return
			}

			require.NoError(t, privateError(err))
			assert.NotNil(t, assertion.Subject)

			_, err = parsePostedResponse(t, &test.SP, form)
			requireOnlyResponseError(t, err, ErrReplayed)
		})
	}
}

func TestSPSimpleSignResponseWithContentAfterTheMessage(t *testing.T) {
	test, response := responseOfUnsignedAssertion(t)

	for _, after := range []string{"text", "&amp;RelayState=relay", "&#32;x", "<b/>"} {
		form := simpleSignedForm(t, identityProviderAsPeer(test), "SAMLResponse", string(receivedXML(t, response))+after, "")
		_, err := parsePostedResponse(t, &test.SP, form)
		assert.True(t, errors.Is(err, ErrMalformedRequest) || errors.Is(err, ErrInvalidSignature), "%s: %v", after, privateError(err))
	}
}

func TestSPSimpleSignResponseOfAnotherKey(t *testing.T) {
	test, response := responseOfUnsignedAssertion(t)
	other := serviceProviderWithOtherKey(t, test)
	now := testNow()
	cert := certificateOfKey(t, spConfig(&other).Key, now.Add(-time.Hour), now.Add(time.Hour))

	form := simpleSignedForm(t, &other, "SAMLResponse", string(receivedXML(t, response)), "")
	form.Set("KeyInfo", base64.StdEncoding.EncodeToString([]byte(`<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>`+
		base64.StdEncoding.EncodeToString(cert.Raw)+`</ds:X509Certificate></ds:X509Data></ds:KeyInfo>`)))

	_, err := parsePostedResponse(t, &test.SP, form)
	requireOnlyResponseError(t, err, ErrInvalidSignature)
}

func TestSPSimpleSignResponseOfAnExpiredCertificate(t *testing.T) {
	test, response := responseOfUnsignedAssertion(t)
	spConfig(&test.SP).IgnoreSigningCertificateValidityPeriod = false
	now := testNow()
	useIdentityProviderKeys(&test.SP, certificateOfKey(t, test.Config().SigningKeys[0].Signer, now.Add(-2*time.Hour), now.Add(-time.Hour)))

	form := simpleSignedForm(t, identityProviderAsPeer(test), "SAMLResponse", string(receivedXML(t, response)), "relay")
	_, err := parsePostedResponse(t, &test.SP, form)
	requireOnlyResponseError(t, err, ErrInvalidSignature, ErrCertificateNotCurrent)

	spConfig(&test.SP).IgnoreSigningCertificateValidityPeriod = true
	_, err = parsePostedResponse(t, &test.SP, form)
	require.NoError(t, privateError(err))
}

func TestSPSimpleSignResponseWithEnvelopedSignatures(t *testing.T) {
	change := func(el *etree.Element) { el.CreateAttr("Consent", "urn:example:consent") }

	for name, tc := range map[string]struct {
		message func(t *testing.T, test *IdentityProviderTest, response *etree.Element) *etree.Element
		form    func(form url.Values)
		valid   bool
	}{
		"of the response": {message: func(t *testing.T, test *IdentityProviderTest, response *etree.Element) *etree.Element {
			return signedByIDP(t, &test.IDP, response)
		}, valid: true},
		"of the response and not valid": {message: func(t *testing.T, test *IdentityProviderTest, response *etree.Element) *etree.Element {
			signed := signedByIDP(t, &test.IDP, response)
			change(signed)

			return signed
		}},
		"of the assertion and not valid": {message: func(t *testing.T, test *IdentityProviderTest, response *etree.Element) *etree.Element {
			assertion := response.SelectElement("Assertion")
			signed := signedByIDP(t, &test.IDP, assertion)
			signed.SelectElement("Subject").SelectElement("NameID").SetText("mallory")
			response.RemoveChild(assertion)
			response.AddChild(signed)

			return response
		}},
		"but none in the form that is valid": {message: func(t *testing.T, test *IdentityProviderTest, response *etree.Element) *etree.Element {
			return signedByIDP(t, &test.IDP, response)
		}, form: func(form url.Values) { form.Set("RelayState", "other") }},
		"but an algorithm alone in the form": {message: func(t *testing.T, test *IdentityProviderTest, response *etree.Element) *etree.Element {
			return signedByIDP(t, &test.IDP, response)
		}, form: func(form url.Values) { form.Del("Signature") }},
	} {
		t.Run(name, func(t *testing.T) {
			test, response := responseOfUnsignedAssertion(t)
			message := tc.message(t, test, response)
			form := simpleSignedForm(t, identityProviderAsPeer(test), "SAMLResponse", string(receivedXML(t, message)), "relay")

			if tc.form != nil {
				tc.form(form)
			}

			_, err := parsePostedResponse(t, &test.SP, form)
			if tc.valid {
				require.NoError(t, privateError(err))

				return
			}

			requireOnlyResponseError(t, err, ErrInvalidSignature)
		})
	}
}

func TestSPRequestsAndReceivesASimpleSignResponse(t *testing.T) {
	test := signatureTestIDP(t)
	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(context.Context, string) (RegisteredServiceProvider, error) {
			return test.SP.Metadata(context.Background()), nil
		},
	}
	test.Config().SessionProvider = &mockSessionProvider{GetSessionFunc: func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session {
		return &Session{ID: "session", NameID: "alice", UserName: "alice"}
	}}

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), test.SP.GetSSOBindingLocation(context.Background(), HTTPPostSimpleSignBinding), HTTPPostSimpleSignBinding, HTTPPostSimpleSignBinding)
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

		req, err := NewIdpAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, fields))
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

func TestSPSendsSimpleSignLogoutMessages(t *testing.T) {
	for _, relayState := range []string{"relay", ""} {
		test, _ := logoutReceiver(t)
		spStore(&test.SP).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = []Endpoint{{Binding: HTTPPostSimpleSignBinding, Location: logoutTestSLOURL, ResponseLocation: logoutTestSLOURL + "/response"}}

		keys, err := serviceProviderSigningKeys(test.SP.Metadata(context.Background()))
		require.NoError(t, err)

		request, err := spPostSimpleSignLogoutRequest(context.Background(), &test.SP, "alice", relayState)
		require.NoError(t, err)
		response, err := spPostSimpleSignLogoutResponse(context.Background(), &test.SP, "id-request", relayState)
		require.NoError(t, err)

		for parameter, form := range map[string]string{"SAMLRequest": string(request), "SAMLResponse": string(response)} {
			fields := formValues(form)
			assert.Equal(t, relayState != "", fields.Has("RelayState"))

			message, err := base64.StdEncoding.DecodeString(fields.Get(parameter))
			require.NoError(t, err)
			require.NoError(t, verifySimpleSignature(readSimpleSignature(fields), parameter, message, relayState, keys, anySignaturePolicy))

			root, err := rootElement(message)
			require.NoError(t, err)
			_, err = sigverify.VerifyEnveloped(root, keys, anySignaturePolicy)
			require.NoError(t, err)
			assert.Contains(t, form, `action="`+root.SelectAttrValue("Destination", "")+`"`)
		}

		assert.Contains(t, string(request), `action="`+logoutTestSLOURL+`"`)
		assert.Contains(t, string(response), `action="`+logoutTestSLOURL+`/response"`)
	}
}

func TestSPPostFormHasNoSimpleSignature(t *testing.T) {
	for parameter, form := range map[string][]byte{
		"SAMLRequest":  messagePostForm(&LogoutRequest{}, ""),
		"SAMLResponse": messagePostForm(&LogoutResponse{}, ""),
	} {
		fields := formFields(string(form))
		assert.Len(t, fields, 2)
		assert.Contains(t, fields, parameter)
		assert.Contains(t, fields, "RelayState")
	}
}

func TestSPRefusesToSendOnSimpleSign(t *testing.T) {
	test, _ := logoutReceiver(t)
	long := strings.Repeat("a", MaxRelayStateLength+1)

	_, err := spPostSimpleSignAuthenticationRequest(context.Background(), &test.SP, long)
	require.ErrorIs(t, err, ErrRelayStateTooLong)
	_, err = spPostSimpleSignLogoutRequest(context.Background(), &test.SP, "alice", long)
	require.ErrorIs(t, err, ErrRelayStateTooLong)
	_, err = test.SP.PostSimpleSignForm(context.Background(), &AuthnRequest{}, long, "")
	require.ErrorIs(t, err, ErrRelayStateTooLong)
	_, err = test.SP.PostSimpleSignForm(context.Background(), &LogoutRequest{}, long, "")
	require.ErrorIs(t, err, ErrRelayStateTooLong)

	spStore(&test.SP).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = []Endpoint{{Binding: HTTPPostBinding, Location: logoutTestSLOURL}}
	spStore(&test.SP).IDPMetadata.IDPSSODescriptors[0].SingleSignOnServices = []Endpoint{{Binding: HTTPPostBinding, Location: signatureTestSSOURL}}

	_, err = spPostSimpleSignAuthenticationRequest(context.Background(), &test.SP, "")
	require.ErrorContains(t, err, "no SingleSignOnService")
	_, err = spPostSimpleSignLogoutRequest(context.Background(), &test.SP, "alice", "")
	require.ErrorContains(t, err, "no SingleLogoutService")
	_, err = spPostSimpleSignLogoutResponse(context.Background(), &test.SP, "id-request", "")
	require.ErrorContains(t, err, "no SingleLogoutService")
}

func TestSPSimpleSignLogoutResponse(t *testing.T) {
	for name, tc := range map[string]struct {
		response func(*LogoutResponse)
		form     func(form url.Values)
		expected *StatusError
	}{
		"valid":              {},
		"another RelayState": {form: func(form url.Values) { form.Set("RelayState", "other") }, expected: ErrInvalidSignature},
		"no SigAlg":          {form: func(form url.Values) { form.Del("SigAlg") }, expected: ErrInvalidSignature},
		"no Signature":       {form: func(form url.Values) { form.Del("Signature") }, expected: ErrInvalidSignature},
		"neither":            {form: func(form url.Values) { form.Del("Signature"); form.Del("SigAlg") }, expected: ErrSignatureRequired},
		"no Destination":     {response: func(r *LogoutResponse) { r.Destination = "" }, expected: ErrDestinationMismatch},
		"to another request": {response: func(r *LogoutResponse) { r.InResponseTo = "id-other" }, expected: ErrInResponseToMismatch},
		"not valid in itself": {response: func(r *LogoutResponse) {
			r.Signature = etree.NewElement("ds:Signature")
			r.Signature.CreateAttr("xmlns:ds", dsig.Namespace)
		}, expected: ErrInvalidSignature},
	} {
		t.Run(name, func(t *testing.T) {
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
	for name, tc := range map[string]struct {
		message bool
		form    bool
	}{
		"both valid":      {true, true},
		"invalid message": {false, true},
		"invalid form":    {true, false},
	} {
		t.Run(name, func(t *testing.T) {
			test, peer := logoutReceiver(t)
			other := *cloneSP(peer)
			otherSP := serviceProviderWithOtherKey(t, test)
			spConfig(&other).Key, spConfig(&other).Certificate = spConfig(&otherSP).Key, spConfig(&otherSP).Certificate

			signers := map[bool]*ServiceProvider{true: peer, false: &other}
			request := idpLogoutRequest(test)
			require.NoError(t, signers[tc.message].SignLogoutRequest(context.Background(), request))
			form := simpleSignedForm(t, signers[tc.form], "SAMLRequest", elementXML(t, request.Element()), "relay")

			_, answered, err := receiveLogoutRequest(t, test, postForm(spConfig(&test.SP).SloURL.String(), form), nil)
			if tc.message && tc.form {
				require.NoError(t, err)

				return
			}

			assert.False(t, answered)
			assert.ErrorIs(t, err, ErrInvalidSignature)
		})
	}
}

func TestSPRefusesSimpleSignLogoutRequestWithAnotherRelayState(t *testing.T) {
	test, peer := logoutReceiver(t)
	form := simpleSignedForm(t, peer, "SAMLRequest", elementXML(t, idpLogoutRequest(test).Element()), "relay")
	form.Set("RelayState", "other")

	_, answered, err := receiveLogoutRequest(t, test, postForm(spConfig(&test.SP).SloURL.String(), form), nil)
	assert.False(t, answered)
	assert.ErrorIs(t, err, ErrInvalidSignature)
}

func TestSPAnswersSimpleSignLogoutRequestOnSimpleSign(t *testing.T) {
	test, peer := logoutReceiver(t)
	spStore(&test.SP).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = []Endpoint{
		{Binding: HTTPRedirectBinding, Location: logoutTestSLOURL},
		{Binding: HTTPPostBinding, Location: logoutTestSLOURL},
		{Binding: HTTPPostSimpleSignBinding, Location: logoutTestSLOURL},
	}

	w, _, err := receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, HTTPPostSimpleSignBinding, idpLogoutRequest(test)), nil)
	require.NoError(t, err)

	fields := formValues(w.Body.String())
	require.True(t, fields.Has("Signature"))

	message, err := base64.StdEncoding.DecodeString(fields.Get("SAMLResponse"))
	require.NoError(t, err)
	keys, err := serviceProviderSigningKeys(test.SP.Metadata(context.Background()))
	require.NoError(t, err)
	require.NoError(t, verifySimpleSignature(readSimpleSignature(fields), "SAMLResponse", message, "relay", keys, anySignaturePolicy))
	answeredLogoutResponse(t, test, HTTPPostSimpleSignBinding, w)

	spStore(&test.SP).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = []Endpoint{{Binding: HTTPPostSimpleSignBinding, Location: logoutTestSLOURL}}
	request := idpLogoutRequest(test)
	request.ID = "id-another"

	w, answered, err := receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, HTTPRedirectBinding, request), nil)
	require.NoError(t, err)
	assert.True(t, answered)
	assert.True(t, formValues(w.Body.String()).Has("Signature"))
}

func TestSPMetadataListsSimpleSign(t *testing.T) {
	test := signatureTestIDP(t)
	spConfig(&test.SP).LogoutBindings = []string{HTTPPostSimpleSignBinding}

	role := test.SP.Metadata(context.Background()).SPSSODescriptors[0]
	acs, slo := spConfig(&test.SP).AcsURL.String(), spConfig(&test.SP).SloURL.String()

	assert.Equal(t, []IndexedEndpoint{
		{Binding: HTTPPostBinding, Location: acs, Index: 1},
		{Binding: HTTPArtifactBinding, Location: acs, Index: 2},
		{Binding: simpleSignTestBinding, Location: acs, Index: 3},
	}, role.AssertionConsumerServices)
	assert.Equal(t, []Endpoint{{Binding: simpleSignTestBinding, Location: slo, ResponseLocation: slo}}, role.SingleLogoutServices)
}

func identityProviderAsPeer(test *IdentityProviderTest) *ServiceProvider {
	return &ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{Key: test.Config().SigningKeys[0].Signer, Certificate: test.Config().SigningKeys[0].Certificate}}
}

func formValues(body string) url.Values {
	values := url.Values{}
	for field, value := range formFields(body) {
		values.Set(field, value)
	}

	return values
}

func parsePostedResponse(t *testing.T, sp *ServiceProvider, form url.Values) (*Assertion, error) {
	t.Helper()

	r := postForm(spConfig(sp).AcsURL.String(), form)
	require.NoError(t, r.ParseForm())

	assertion, err := sp.ParseResponse(r, []string{"id-request"})

	return assertion.Assertion(), err
}
