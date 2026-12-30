// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/samlsp"
)

func TestSPSimpleSignResponse(t *testing.T) {
	set := func(field, value string) func(*testing.T, *samlsp.Provider, url.Values) {
		return func(_ *testing.T, _ *samlsp.Provider, form url.Values) { form.Set(field, value) }
	}
	remove := func(field string) func(*testing.T, *samlsp.Provider, url.Values) {
		return func(_ *testing.T, _ *samlsp.Provider, form url.Values) { form.Del(field) }
	}

	testCases := []struct {
		name       string
		relayState string
		response   func(sp *samlsp.Provider, response *etree.Element)
		form       func(t *testing.T, signer *samlsp.Provider, form url.Values)
		expected   *saml.StatusError
	}{
		{name: "WithARelayState", relayState: "relay & more"},
		{name: "WithoutARelayState"},
		{name: "AnEmptyRelayState", form: set("RelayState", "")},
		{name: "AnotherRelayState", relayState: "relay", form: set("RelayState", "other"), expected: saml.ErrInvalidSignature},
		{name: "TheRelayStateIsGone", relayState: "relay", form: remove("RelayState"), expected: saml.ErrInvalidSignature},
		{name: "ARelayStateIsAdded", form: set("RelayState", "other"), expected: saml.ErrInvalidSignature},
		{name: "AnotherAlgorithm", form: set("SigAlg", dsig.RSASHA512SignatureMethod), expected: saml.ErrInvalidSignature},
		{name: "AnUnknownAlgorithm", form: set("SigAlg", "none"), expected: saml.ErrInvalidSignature},
		{name: "NoSigAlg", form: remove("SigAlg"), expected: saml.ErrInvalidSignature},
		{name: "NoSignature", form: remove("Signature"), expected: saml.ErrInvalidSignature},
		{name: "AnEmptySignature", form: set("Signature", ""), expected: saml.ErrInvalidSignature},
		{name: "NoDestination", response: setResponse(".", "Destination", ""), expected: saml.ErrDestinationMismatch},
		{name: "AnotherDestination", response: setResponse(".", "Destination", "https://other.example.com/acs"), expected: saml.ErrDestinationMismatch},
		{name: "AnotherStatus", response: setResponse("./Status/StatusCode", "Value", saml.StatusResponder), expected: saml.ErrReceivedStatus},
		{name: "AnotherMessage", form: func(t *testing.T, _ *samlsp.Provider, form url.Values) {
			message, err := base64.StdEncoding.DecodeString(form.Get("SAMLResponse"))
			require.NoError(t, err)
			form.Set("SAMLResponse", base64.StdEncoding.EncodeToString(append(message, '\n')))
		}, expected: saml.ErrInvalidSignature},
		{name: "SignedAsARequest", form: func(t *testing.T, signer *samlsp.Provider, form url.Values) {
			message, err := base64.StdEncoding.DecodeString(form.Get("SAMLResponse"))
			require.NoError(t, err)
			form.Set("Signature", simpleSignedForm(t, signer, "SAMLRequest", string(message), "").Get("Signature"))
		}, expected: saml.ErrInvalidSignature},
		{name: "TheRelayStateIsInTheMessage", relayState: "relay", form: func(t *testing.T, _ *samlsp.Provider, form url.Values) {
			message, err := base64.StdEncoding.DecodeString(form.Get("SAMLResponse"))
			require.NoError(t, err)
			form.Set("SAMLResponse", base64.StdEncoding.EncodeToString(append(message, "&RelayState=relay;"...)))
			form.Del("RelayState")
		}, expected: saml.ErrMalformedRequest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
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
			requireOnlyResponseError(t, err, saml.ErrReplayed)
		})
	}
}

func TestSPSimpleSignResponseWithASignatureVerifier(t *testing.T) {
	refuse := errors.New("the certificate is revoked")

	testCases := []struct {
		name     string
		have     samlsp.SignatureVerifier
		expected string
	}{
		{name: "OnlyXMLSignatures", have: acceptingVerifier{}, expected: "not a DetachedSignatureVerifier"},
		{name: "Verifies", have: detachedVerifier{verify: (*samlsp.DetachedSignature).Verify}},
		{name: "Refuses", have: detachedVerifier{verify: func(*samlsp.DetachedSignature) error { return refuse }}, expected: refuse.Error()},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, response := responseOfUnsignedAssertion(t)
			spConfig(&test.SP).SignatureVerifier = tc.have
			form := simpleSignedForm(t, identityProviderAsPeer(test), "SAMLResponse", string(receivedXML(t, response)), "relay")

			assertion, err := parsePostedResponse(t, &test.SP, form)
			if tc.expected != "" {
				requireOnlyResponseError(t, err, saml.ErrInvalidSignature)
				assert.Contains(t, saml.ToStatusError(privateError(err)).Debug(), tc.expected)

				return
			}

			require.NoError(t, privateError(err))
			assert.NotNil(t, assertion.Subject)
		})
	}
}

func TestSPSimpleSignResponseWithContentAfterTheMessage(t *testing.T) {
	test, response := responseOfUnsignedAssertion(t)

	for _, after := range []string{"text", "&amp;RelayState=relay", "&#32;x", "<b/>"} {
		form := simpleSignedForm(t, identityProviderAsPeer(test), "SAMLResponse", string(receivedXML(t, response))+after, "")
		_, err := parsePostedResponse(t, &test.SP, form)
		assert.True(t, errors.Is(err, saml.ErrMalformedRequest) || errors.Is(err, saml.ErrInvalidSignature), "%s: %v", after, privateError(err))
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
	requireOnlyResponseError(t, err, saml.ErrInvalidSignature)
}

func TestSPSimpleSignResponseOfAnExpiredCertificate(t *testing.T) {
	test, response := responseOfUnsignedAssertion(t)
	spConfig(&test.SP).IgnoreSigningCertificateValidityPeriod = false
	now := testNow()
	useIdentityProviderKeys(&test.SP, certificateOfKey(t, test.Config().SigningKeys[0].Signer, now.Add(-2*time.Hour), now.Add(-time.Hour)))

	form := simpleSignedForm(t, identityProviderAsPeer(test), "SAMLResponse", string(receivedXML(t, response)), "relay")
	_, err := parsePostedResponse(t, &test.SP, form)
	requireOnlyResponseError(t, err, saml.ErrInvalidSignature, saml.ErrCertificateNotCurrent)

	spConfig(&test.SP).IgnoreSigningCertificateValidityPeriod = true
	_, err = parsePostedResponse(t, &test.SP, form)
	require.NoError(t, privateError(err))
}

func TestSPSimpleSignResponseWithEnvelopedSignatures(t *testing.T) {
	change := func(el *etree.Element) { el.CreateAttr("Consent", "urn:example:consent") }

	testCases := []struct {
		name        string
		haveMessage func(t *testing.T, test *IdentityProviderTest, response *etree.Element) *etree.Element
		haveForm    func(form url.Values)
		expected    bool
	}{
		{name: "OfTheResponse", haveMessage: func(t *testing.T, test *IdentityProviderTest, response *etree.Element) *etree.Element {
			return signedByIDP(t, &test.IDP, response)
		}, expected: true},
		{name: "OfTheResponseAndNotValid", haveMessage: func(t *testing.T, test *IdentityProviderTest, response *etree.Element) *etree.Element {
			signed := signedByIDP(t, &test.IDP, response)
			change(signed)

			return signed
		}},
		{name: "OfTheAssertionAndNotValid", haveMessage: func(t *testing.T, test *IdentityProviderTest, response *etree.Element) *etree.Element {
			assertion := response.SelectElement("Assertion")
			signed := signedByIDP(t, &test.IDP, assertion)
			signed.SelectElement("Subject").SelectElement("NameID").SetText("mallory")
			response.RemoveChild(assertion)
			response.AddChild(signed)

			return response
		}},
		{name: "ButNoneInTheFormThatIsValid", haveMessage: func(t *testing.T, test *IdentityProviderTest, response *etree.Element) *etree.Element {
			return signedByIDP(t, &test.IDP, response)
		}, haveForm: func(form url.Values) { form.Set("RelayState", "other") }},
		{name: "ButAnAlgorithmAloneInTheForm", haveMessage: func(t *testing.T, test *IdentityProviderTest, response *etree.Element) *etree.Element {
			return signedByIDP(t, &test.IDP, response)
		}, haveForm: func(form url.Values) { form.Del("Signature") }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, response := responseOfUnsignedAssertion(t)
			message := tc.haveMessage(t, test, response)
			form := simpleSignedForm(t, identityProviderAsPeer(test), "SAMLResponse", string(receivedXML(t, message)), "relay")

			if tc.haveForm != nil {
				tc.haveForm(form)
			}

			_, err := parsePostedResponse(t, &test.SP, form)
			if tc.expected {
				require.NoError(t, privateError(err))

				return
			}

			requireOnlyResponseError(t, err, saml.ErrInvalidSignature)
		})
	}
}

func TestSPSendsSimpleSignLogoutMessages(t *testing.T) {
	for _, relayState := range []string{"relay", ""} {
		test, _ := logoutReceiver(t)
		spStore(&test.SP).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = []saml.Endpoint{{Binding: saml.HTTPPostSimpleSignBinding, Location: logoutTestSLOURL, ResponseLocation: logoutTestSLOURL + "/response"}}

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
			require.NoError(t, samlcore.VerifySimpleSignature(samlcore.ReadSimpleSignature(fields), parameter, message, relayState, keys, anySignaturePolicy))

			root, err := samlcore.RootElement(message)
			require.NoError(t, err)
			_, err = sigverify.VerifyEnveloped(root, keys, anySignaturePolicy)
			require.NoError(t, err)
			assert.Contains(t, form, `action="`+root.SelectAttrValue("Destination", "")+`"`)
		}

		assert.Contains(t, string(request), `action="`+logoutTestSLOURL+`"`)
		assert.Contains(t, string(response), `action="`+logoutTestSLOURL+`/response"`)
	}
}

func TestSPAnswersSimpleSignLogoutRequestOnSimpleSign(t *testing.T) {
	test, peer := logoutReceiver(t)
	spStore(&test.SP).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = []saml.Endpoint{
		{Binding: saml.HTTPRedirectBinding, Location: logoutTestSLOURL},
		{Binding: saml.HTTPPostBinding, Location: logoutTestSLOURL},
		{Binding: saml.HTTPPostSimpleSignBinding, Location: logoutTestSLOURL},
	}

	w, _, err := receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, saml.HTTPPostSimpleSignBinding, idpLogoutRequest(test)), nil)
	require.NoError(t, err)

	fields := formValues(w.Body.String())
	require.True(t, fields.Has("Signature"))

	message, err := base64.StdEncoding.DecodeString(fields.Get("SAMLResponse"))
	require.NoError(t, err)
	keys, err := serviceProviderSigningKeys(test.SP.Metadata(context.Background()))
	require.NoError(t, err)
	require.NoError(t, samlcore.VerifySimpleSignature(samlcore.ReadSimpleSignature(fields), "SAMLResponse", message, "relay", keys, anySignaturePolicy))
	answeredLogoutResponse(t, test, saml.HTTPPostSimpleSignBinding, w)

	spStore(&test.SP).IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = []saml.Endpoint{{Binding: saml.HTTPPostSimpleSignBinding, Location: logoutTestSLOURL}}
	request := idpLogoutRequest(test)
	request.ID = "id-another"

	w, answered, err := receiveLogoutRequest(t, test, sendLogoutRequest(t, peer, saml.HTTPRedirectBinding, request), nil)
	require.NoError(t, err)
	assert.True(t, answered)
	assert.True(t, formValues(w.Body.String()).Has("Signature"))
}

func identityProviderAsPeer(test *IdentityProviderTest) *samlsp.Provider {
	return &samlsp.Provider{Store: &samlsp.Store{}, Config: &samlsp.Config{Key: test.Config().SigningKeys[0].Signer, Certificate: test.Config().SigningKeys[0].Certificate}}
}

func formValues(body string) url.Values {
	values := url.Values{}
	for field, value := range formFields(body) {
		values.Set(field, value)
	}

	return values
}

func parsePostedResponse(t *testing.T, sp *samlsp.Provider, form url.Values) (*saml.Assertion, error) {
	t.Helper()

	r := postForm(spConfig(sp).AcsURL.String(), form)
	require.NoError(t, r.ParseForm())

	assertion, err := sp.ParseResponse(r, []string{"id-request"})

	return assertion.Assertion(), err
}

type detachedVerifier struct {
	samlsp.SignatureVerifier

	verify func(signature *samlsp.DetachedSignature) error
}

func (v detachedVerifier) VerifyDetachedSignature(_ context.Context, signature *samlsp.DetachedSignature) error {
	return v.verify(signature)
}
