// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"html"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/samlsp"
)

func TestSimpleSignAuthnRequest(t *testing.T) {
	wrapped := func(value string) string { return value[:64] + "\r\n" + value[64:] + "\n" }

	testCases := []struct {
		name           string
		haveRelayState string
		haveRequest    func(*saml.AuthnRequest)
		haveForm       func(t *testing.T, test *IdentityProviderTest, form url.Values)
		expected       string
	}{
		{name: "WithARelayState", haveRelayState: "relay & more"},
		{name: "WithoutARelayState"},
		{name: "AnEmptyRelayState", haveForm: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) { form.Set("RelayState", "") }},
		{name: "ASignedEmptyOne", haveForm: signEmptyRelayState},
		{name: "TheBase64IsWrapped", haveForm: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) {
			form.Set("Signature", wrapped(form.Get("Signature")))
			form.Set("SAMLRequest", wrapped(form.Get("SAMLRequest")))
		}},
		{name: "AnotherRelayState", haveRelayState: "relay", haveForm: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) { form.Set("RelayState", "other") }, expected: "no currently valid key"},
		{name: "TheRelayStateIsGone", haveRelayState: "relay", haveForm: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) { form.Del("RelayState") }, expected: "no currently valid key"},
		{name: "ARelayStateIsAdded", haveForm: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) { form.Set("RelayState", "other") }, expected: "no currently valid key"},
		{name: "AnotherMessage", haveForm: func(t *testing.T, test *IdentityProviderTest, form url.Values) {
			form.Set("SAMLRequest", base64.StdEncoding.EncodeToString([]byte(simpleSignAuthnRequest(t, test, nil)+"\n")))
		}, expected: "no currently valid key"},
		{name: "AnotherAlgorithm", haveForm: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) {
			form.Set("SigAlg", dsig.RSASHA512SignatureMethod)
		}, expected: "no currently valid key"},
		{name: "SHA1", haveForm: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) {
			form.Set("SigAlg", dsig.RSASHA1SignatureMethod)
		}, expected: "is not allowed"},
		{name: "AnUnknownAlgorithm", haveForm: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) { form.Set("SigAlg", "none") }, expected: "unsupported"},
		{name: "NoSigAlg", haveForm: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) { form.Del("SigAlg") }, expected: "missing"},
		{name: "NoSignature", haveForm: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) { form.Del("Signature") }, expected: "missing"},
		{name: "AnEmptySignature", haveForm: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) { form.Set("Signature", "") }, expected: "missing"},
		{name: "NotBase64", haveForm: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) { form.Set("Signature", "!") }, expected: "malformed"},
		{name: "NoDestination", haveRequest: func(r *saml.AuthnRequest) { r.Destination = "" }, expected: "no destination"},
		{name: "AnotherDestination", haveRequest: func(r *saml.AuthnRequest) { r.Destination = "https://other.example.com/sso" }, expected: "expected destination"},
		{name: "AnotherServiceProvider", haveForm: func(t *testing.T, test *IdentityProviderTest, form url.Values) {
			other := serviceProviderWithOtherKey(t, test)
			message, _ := base64.StdEncoding.DecodeString(form.Get("SAMLRequest"))
			form.Set("Signature", simpleSignedForm(t, &other, "SAMLRequest", string(message), "").Get("Signature"))
		}, expected: "no currently valid key"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := signatureTestIDP(t)
			form := simpleSignedForm(t, &test.SP, "SAMLRequest", simpleSignAuthnRequest(t, test, tc.haveRequest), tc.haveRelayState)

			if tc.haveForm != nil {
				tc.haveForm(t, test, form)
			}

			req, err := NewAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, form))
			require.NoError(t, err)

			err = req.Validate()
			if tc.expected != "" {
				require.Error(t, err)
				assert.Contains(t, errorDebug(err), tc.expected)

				return
			}

			require.NoError(t, err)
			assert.True(t, req.requestAuthenticated)
			assert.Equal(t, tc.haveRelayState, req.RelayState)
		})
	}
}

func TestSimpleSignBoundary(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{name: "NotAnEntity", have: "relay"},
		{name: "AnEntity", have: "relay;"},
		{name: "AfterIt", have: "a&RelayState=b"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := signatureTestIDP(t)
			message := simpleSignAuthnRequest(t, test, nil)
			form := simpleSignedForm(t, &test.SP, "SAMLRequest", message, tc.have)

			form.Set("SAMLRequest", base64.StdEncoding.EncodeToString([]byte(message+"&RelayState="+tc.have)))
			form.Del("RelayState")

			req, err := NewAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, form))
			require.NoError(t, err)
			assert.Error(t, req.Validate())
		})
	}

	for _, after := range []string{"text", "<!-- c --><b/>", "&amp;RelayState=relay"} {
		test := signatureTestIDP(t)
		form := simpleSignedForm(t, &test.SP, "SAMLRequest", simpleSignAuthnRequest(t, test, nil)+after, "")

		req, err := NewAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, form))
		require.NoError(t, err)
		assert.Error(t, req.Validate(), after)
	}

	for _, around := range []string{"<a/>text", "text<a/>", "<a/><b/>", "<a/>&amp;RelayState=x", "<a/>&#32;x", "<a/><![CDATA[x]]>", "", "<!-- -->"} {
		assert.Error(t, samlcore.CheckNothingAroundRoot([]byte(around)), around)
	}

	for _, around := range []string{"<a/>", "\n<a/>\r\n", `<?xml version="1.0"?><!-- c --><a>text</a><!-- c --><?pi?>`} {
		assert.NoError(t, samlcore.CheckNothingAroundRoot([]byte(around)), around)
	}
}

func TestSimpleSignWithEnvelopedSignature(t *testing.T) {
	test := signatureTestIDP(t)

	form := simpleSignedForm(t, &test.SP, "SAMLRequest", string(signedPostBody(t, &test.SP, nil)), "")
	req, err := NewAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, form))
	require.NoError(t, err)
	require.NoError(t, req.Validate())

	other := serviceProviderWithOtherKey(t, test)
	form = simpleSignedForm(t, &test.SP, "SAMLRequest", string(signedPostBody(t, &other, nil)), "")
	req, err = NewAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, form))
	require.NoError(t, err)
	require.Error(t, req.Validate())
}

func TestSimpleSignResume(t *testing.T) {
	for _, relayState := range []string{"relay", ""} {
		test := signatureTestIDP(t)
		test.Config().WantAuthnRequestsSigned = true

		form := simpleSignedForm(t, &test.SP, "SAMLRequest", simpleSignAuthnRequest(t, test, nil), relayState)
		first, err := NewAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, form))
		require.NoError(t, err)

		second, err := NewAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, first.ResumeFormValues()))
		require.NoError(t, err)
		require.NoError(t, second.Validate())
		assert.Equal(t, relayState, second.RelayState)
	}
}

func TestSimpleSignResponse(t *testing.T) {
	for _, relayState := range []string{"relay", ""} {
		for _, protocolBinding := range []string{simpleSignTestBinding, ""} {
			test := signatureTestIDP(t)
			withSimpleSignEndpoints(test)

			test.Config().SessionProvider = &mockSessionProvider{GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session {
				return &saml.Session{ID: "session", NameID: "alice", UserName: "alice"}
			}}

			message := simpleSignAuthnRequest(t, test, func(r *saml.AuthnRequest) {
				r.ProtocolBinding, r.AssertionConsumerServiceURL = protocolBinding, ""
			})

			w := httptest.NewRecorder()
			test.IDP.ServeSSO(w, postForm(signatureTestSSOURL, simpleSignedForm(t, &test.SP, "SAMLRequest", message, relayState)))
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			fields := formFields(w.Body.String())
			_, present := fields["RelayState"]
			assert.Equal(t, relayState != "", present)

			var response saml.Response

			sent := verifySimpleSigned(t, test, w.Body.String(), "SAMLResponse")
			require.NoError(t, xml.Unmarshal([]byte(sent), &response))
			assert.Equal(t, saml.StatusSuccess, response.Status.StatusCode.Value)
			assert.Equal(t, "https://sp.example.com/saml2/acs", response.Destination)

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromString(sent))
			_, err := sigverify.VerifyEnveloped(doc.Root(), sigverify.CertificateKeys([]*x509.Certificate{test.Config().SigningKeys[0].Certificate}), anySignaturePolicy)
			assert.NoError(t, err)
		}
	}
}

func TestPostFormHasNoSimpleSignature(t *testing.T) {
	test, _ := logoutTestIDP(t)
	spConfig(&test.SP).LogoutBindings = []string{saml.HTTPPostBinding}

	r, _ := postLogoutRequest(t, &test.SP, nil)
	fields := formFields(serveSLO(test, r).Body.String())
	assert.Contains(t, fields, "SAMLResponse")
	assert.Contains(t, fields, "RelayState")
	assert.NotContains(t, fields, "Signature")
	assert.NotContains(t, fields, "SigAlg")
}

func TestSimpleSignLogout(t *testing.T) {
	test, provider := logoutTestIDP(t)
	withSimpleSignEndpoints(test)

	request, err := withoutSignatures(test.SP).MakeLogoutRequest(context.Background(), logoutTestSLOURL, "alice")
	require.NoError(t, err)

	form := simpleSignedForm(t, &test.SP, "SAMLRequest", elementXML(t, request.Element()), "relay")

	forged := url.Values{}
	maps.Copy(forged, form)

	forged.Set("RelayState", "other")
	assert.NotEqual(t, http.StatusOK, serveSLO(test, postForm(logoutTestSLOURL, forged)).Code)
	assert.Empty(t, provider.terminated)

	w := serveSLO(test, postForm(logoutTestSLOURL, form))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var response saml.LogoutResponse

	require.NoError(t, xml.Unmarshal([]byte(verifySimpleSigned(t, test, w.Body.String(), "SAMLResponse")), &response))
	assert.Equal(t, saml.StatusSuccess, response.Status.StatusCode.Value)
	assert.Equal(t, request.ID, response.InResponseTo)
}

func TestSimpleSignLogoutPropagation(t *testing.T) {
	test, _ := logoutTestIDP(t)
	withSimpleSignEndpoints(test)

	w := httptest.NewRecorder()
	state := propagationState(spConfig(&test.SP).MetadataURL.String())
	require.NoError(t, test.IDP.continueLogout(w, httptest.NewRequest(http.MethodGet, "/logout", nil), &memoryLogoutStateProvider{}, state))

	var request saml.LogoutRequest

	require.NoError(t, xml.Unmarshal([]byte(verifySimpleSigned(t, test, w.Body.String(), "SAMLRequest")), &request))
	assert.Equal(t, "alice", request.NameID.Value)
	assert.Equal(t, state.ID, formFields(w.Body.String())["RelayState"])

	response, err := withoutSignatures(test.SP).MakeLogoutResponse(context.Background(), logoutTestSLOURL, request.ID)
	require.NoError(t, err)

	message := elementXML(t, response.Element())
	form := simpleSignedForm(t, &test.SP, "SAMLResponse", message, state.ID)

	_, err = validateLogoutResponse(test, postForm(logoutTestSLOURL, form), state)
	require.NoError(t, err)

	form.Set("Signature", simpleSignedForm(t, &test.SP, "SAMLRequest", message, state.ID).Get("Signature"))
	_, err = validateLogoutResponse(test, postForm(logoutTestSLOURL, form), state)
	assert.Contains(t, errorDebug(err), "no currently valid key")
}

func TestSimpleSignManageNameID(t *testing.T) {
	test, _ := logoutTestIDP(t)
	withSimpleSignEndpoints(test)

	test.Config().ManageNameIDURL = mustParseURL(manageNameIDTestURL)
	provider := &nameIDManagementProvider{known: []string{"alice"}}
	test.Config().NameIDProvider = provider

	request := &saml.ManageNameIDRequest{
		ID: "id-manage", Version: "2.0", IssueInstant: saml.RelaxedTime{Time: testNow()}, Destination: manageNameIDTestURL,
		Issuer:    &saml.Issuer{Value: spConfig(&test.SP).MetadataURL.String()},
		NameID:    &saml.NameID{Value: "alice", Format: string(saml.PersistentNameIDFormat)},
		Terminate: true,
	}

	form := simpleSignedForm(t, &test.SP, "SAMLRequest", elementXML(t, request.Element()), "relay")

	w := httptest.NewRecorder()
	test.IDP.ServeManageNameID(w, postForm(manageNameIDTestURL, form))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Len(t, provider.calls, 1)

	var response saml.ManageNameIDResponse

	require.NoError(t, xml.Unmarshal([]byte(verifySimpleSigned(t, test, w.Body.String(), "SAMLResponse")), &response))
	assert.Equal(t, saml.StatusSuccess, response.Status.StatusCode.Value)
}

func TestSimpleSignMetadata(t *testing.T) {
	test, _ := logoutTestIDP(t)
	test.Config().ManageNameIDURL = mustParseURL(manageNameIDTestURL)
	test.Config().NameIDProvider = &nameIDManagementProvider{}

	role := test.IDP.Metadata(context.Background()).IDPSSODescriptors[0]
	assert.Contains(t, role.SingleSignOnServices, saml.Endpoint{Binding: simpleSignTestBinding, Location: test.Config().SSOURL.String()})
	assert.Contains(t, role.SingleLogoutServices, saml.Endpoint{Binding: simpleSignTestBinding, Location: logoutTestSLOURL})
	assert.Contains(t, role.ManageNameIDServices, saml.Endpoint{Binding: simpleSignTestBinding, Location: manageNameIDTestURL})

	metadata := parseEntity(t, entityMetadata("", spRole("", `<md:AssertionConsumerService index="1" Binding="`+simpleSignTestBinding+`" Location="https://sp.example.com/acs"/>`)))
	assert.Equal(t, "https://sp.example.com/acs", metadata.SPSSODescriptors[0].AssertionConsumerServices[0].Location)
	assert.NoError(t, test.IDP.CheckServiceProviderMetadata(context.Background(), metadata, testNow()))

	err := xml.Unmarshal([]byte(entityMetadata("", spRole("", `<md:AssertionConsumerService index="1" Binding="`+simpleSignTestBinding+`" Location="javascript:alert(1)"/>`))), &saml.EntityDescriptor{})
	assert.ErrorContains(t, err, "invalid url scheme")
}

func simpleSign(t *testing.T, sp *samlsp.Provider, signed string) string {
	t.Helper()

	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(nil, spConfig(sp).Key.(*rsa.PrivateKey), crypto.SHA256, digest[:])
	require.NoError(t, err)

	return base64.StdEncoding.EncodeToString(signature)
}

func elementXML(t *testing.T, el *etree.Element) string {
	t.Helper()

	doc := etree.NewDocument()
	doc.SetRoot(el)

	return mustString(t, doc)
}

func mustString(t *testing.T, doc *etree.Document) string {
	t.Helper()

	out, err := doc.WriteToString()
	require.NoError(t, err)

	return out
}

func withoutSignatures(sp samlsp.Provider) *samlsp.Provider {
	clone := cloneSP(&sp)
	spConfig(clone).SignatureMethod, spConfig(clone).Key = "", nil

	return clone
}

func simpleSignedForm(t *testing.T, sp *samlsp.Provider, parameter, message, relayState string) url.Values {
	t.Helper()

	signed := parameter + "=" + message
	form := url.Values{parameter: {base64.StdEncoding.EncodeToString([]byte(message))}}

	if relayState != "" {
		signed += "&RelayState=" + relayState

		form.Set("RelayState", relayState)
	}

	signed += "&SigAlg=" + dsig.RSASHA256SignatureMethod

	form.Set("SigAlg", dsig.RSASHA256SignatureMethod)
	form.Set("Signature", simpleSign(t, sp, signed))

	return form
}

func postForm(target string, form url.Values) *http.Request {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return r
}

func simpleSignAuthnRequest(t *testing.T, test *IdentityProviderTest, mutate func(*saml.AuthnRequest)) string {
	t.Helper()

	request, err := withoutSignatures(test.SP).MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	if mutate != nil {
		mutate(request)
	}

	return elementXML(t, request.Element())
}

func formFields(body string) map[string]string {
	fields := map[string]string{}
	for _, match := range regexp.MustCompile(`name="(\w+)" value="([^"]*)"`).FindAllStringSubmatch(body, -1) {
		fields[match[1]] = html.UnescapeString(match[2])
	}

	return fields
}

func verifySimpleSigned(t *testing.T, test *IdentityProviderTest, body, parameter string) string {
	t.Helper()

	fields := formFields(body)
	message, err := base64.StdEncoding.DecodeString(fields[parameter])
	require.NoError(t, err)

	signed := parameter + "=" + string(message)
	if relayState, ok := fields["RelayState"]; ok {
		signed += "&RelayState=" + relayState
	}

	require.Equal(t, dsig.RSASHA256SignatureMethod, fields["SigAlg"], body)

	digest := sha256.Sum256([]byte(signed + "&SigAlg=" + fields["SigAlg"]))
	signature, err := base64.StdEncoding.DecodeString(fields["Signature"])
	require.NoError(t, err)
	require.NoError(t, rsa.VerifyPKCS1v15(test.Config().SigningKeys[0].Certificate.PublicKey.(*rsa.PublicKey), crypto.SHA256, digest[:], signature))

	return string(message)
}

func signEmptyRelayState(t *testing.T, test *IdentityProviderTest, form url.Values) {
	t.Helper()

	message, err := base64.StdEncoding.DecodeString(form.Get("SAMLRequest"))
	require.NoError(t, err)

	form.Set("RelayState", "")
	form.Set("Signature", simpleSign(t, &test.SP, "SAMLRequest="+string(message)+"&RelayState=&SigAlg="+form.Get("SigAlg")))
}

func withSimpleSignEndpoints(test *IdentityProviderTest) {
	metadata := test.SP.Metadata(context.Background())
	role := &metadata.SPSSODescriptors[0]
	role.AssertionConsumerServices = []saml.IndexedEndpoint{{Binding: simpleSignTestBinding, Location: "https://sp.example.com/saml2/acs", Index: 1}}
	role.SingleLogoutServices = []saml.Endpoint{{Binding: simpleSignTestBinding, Location: "https://sp.example.com/saml2/slo"}}
	role.ManageNameIDServices = []saml.Endpoint{{Binding: simpleSignTestBinding, Location: manageNameIDTestSPURL}}

	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) { return metadata, nil },
	}
}
