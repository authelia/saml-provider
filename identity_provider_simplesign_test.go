package saml

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
)

const simpleSignTestBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST-SimpleSign"

// simpleSign returns the signature of signed, which a test writes out as SimpleSign §2.5 has it, by the service provider.
func simpleSign(t *testing.T, sp *ServiceProvider, signed string) string {
	t.Helper()

	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(nil, sp.Key.(*rsa.PrivateKey), crypto.SHA256, digest[:])
	require.NoError(t, err)

	return base64.StdEncoding.EncodeToString(signature)
}

// elementXML returns the XML of the element.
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

func withoutSignatures(sp ServiceProvider) *ServiceProvider {
	sp.SignatureMethod = ""

	return &sp
}

// simpleSignedForm returns the form of a message that the service provider signed.
func simpleSignedForm(t *testing.T, sp *ServiceProvider, parameter, message, relayState string) url.Values {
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

func simpleSignAuthnRequest(t *testing.T, test *IdentityProviderTest, mutate func(*AuthnRequest)) string {
	t.Helper()

	request, err := withoutSignatures(test.SP).MakeAuthenticationRequest(signatureTestSSOURL, HTTPPostBinding, HTTPPostBinding)
	require.NoError(t, err)

	if mutate != nil {
		mutate(request)
	}

	return elementXML(t, request.Element())
}

// formFields returns the fields of the form in body.
func formFields(body string) map[string]string {
	fields := map[string]string{}
	for _, match := range regexp.MustCompile(`name="(\w+)" value="([^"]*)"`).FindAllStringSubmatch(body, -1) {
		fields[match[1]] = html.UnescapeString(match[2])
	}

	return fields
}

// verifySimpleSigned checks the signature in the form of a message that the identity provider sent, and returns its XML.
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
	require.NoError(t, rsa.VerifyPKCS1v15(test.IDP.Certificate.PublicKey.(*rsa.PublicKey), crypto.SHA256, digest[:], signature))

	return string(message)
}

func TestSimpleSignAuthnRequest(t *testing.T) {
	wrapped := func(value string) string { return value[:64] + "\r\n" + value[64:] + "\n" }

	for name, tc := range map[string]struct {
		relayState string
		request    func(*AuthnRequest)
		form       func(t *testing.T, test *IdentityProviderTest, form url.Values)
		err        string
	}{
		"with a RelayState":    {relayState: "relay & more"},
		"without a RelayState": {},
		"an empty RelayState":  {form: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) { form.Set("RelayState", "") }},
		"a signed empty one":   {form: signEmptyRelayState},
		"the base64 is wrapped": {form: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) {
			form.Set("Signature", wrapped(form.Get("Signature")))
			form.Set("SAMLRequest", wrapped(form.Get("SAMLRequest")))
		}},
		"another RelayState":     {relayState: "relay", form: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) { form.Set("RelayState", "other") }, err: "no currently valid key"},
		"the RelayState is gone": {relayState: "relay", form: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) { form.Del("RelayState") }, err: "no currently valid key"},
		"a RelayState is added":  {form: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) { form.Set("RelayState", "other") }, err: "no currently valid key"},
		"another message": {form: func(t *testing.T, test *IdentityProviderTest, form url.Values) {
			form.Set("SAMLRequest", base64.StdEncoding.EncodeToString([]byte(simpleSignAuthnRequest(t, test, nil)+"\n")))
		}, err: "no currently valid key"},
		"another algorithm": {form: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) {
			form.Set("SigAlg", dsig.RSASHA512SignatureMethod)
		}, err: "no currently valid key"},
		"SHA-1": {form: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) {
			form.Set("SigAlg", dsig.RSASHA1SignatureMethod)
		}, err: "is not allowed"},
		"an unknown algorithm": {form: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) { form.Set("SigAlg", "none") }, err: "unsupported"},
		"no SigAlg":            {form: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) { form.Del("SigAlg") }, err: "missing"},
		"no Signature":         {form: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) { form.Del("Signature") }, err: "missing"},
		"an empty Signature":   {form: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) { form.Set("Signature", "") }, err: "missing"},
		"not base64":           {form: func(_ *testing.T, _ *IdentityProviderTest, form url.Values) { form.Set("Signature", "!") }, err: "malformed"},
		"no Destination":       {request: func(r *AuthnRequest) { r.Destination = "" }, err: "no destination"},
		"another Destination":  {request: func(r *AuthnRequest) { r.Destination = "https://other.example.com/sso" }, err: "expected destination"},
		"another service provider": {form: func(t *testing.T, test *IdentityProviderTest, form url.Values) {
			other := serviceProviderWithOtherKey(t, test)
			message, _ := base64.StdEncoding.DecodeString(form.Get("SAMLRequest"))
			form.Set("Signature", simpleSignedForm(t, &other, "SAMLRequest", string(message), "").Get("Signature"))
		}, err: "no currently valid key"},
	} {
		t.Run(name, func(t *testing.T) {
			test := signatureTestIDP(t)
			form := simpleSignedForm(t, &test.SP, "SAMLRequest", simpleSignAuthnRequest(t, test, tc.request), tc.relayState)

			if tc.form != nil {
				tc.form(t, test, form)
			}

			req, err := NewIdpAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, form))
			require.NoError(t, err)

			err = req.Validate()
			if tc.err != "" {
				require.Error(t, err)
				assert.Contains(t, errorDebug(err), tc.err)

				return
			}

			require.NoError(t, err)
			assert.True(t, req.requestAuthenticated)
			assert.Equal(t, tc.relayState, req.RelayState)
		})
	}
}

func signEmptyRelayState(t *testing.T, test *IdentityProviderTest, form url.Values) {
	t.Helper()

	message, err := base64.StdEncoding.DecodeString(form.Get("SAMLRequest"))
	require.NoError(t, err)

	form.Set("RelayState", "")
	form.Set("Signature", simpleSign(t, &test.SP, "SAMLRequest="+string(message)+"&RelayState=&SigAlg="+form.Get("SigAlg")))
}

// The parts of what is signed are not escaped, so the same octets can be divided between the message and the RelayState in
// more than one way. Only the way it was signed is accepted.
func TestSimpleSignBoundary(t *testing.T) {
	for name, relayState := range map[string]string{
		"not an entity": "relay",
		"an entity":     "relay;",
		"after it":      "a&RelayState=b",
	} {
		t.Run(name, func(t *testing.T) {
			test := signatureTestIDP(t)
			message := simpleSignAuthnRequest(t, test, nil)
			form := simpleSignedForm(t, &test.SP, "SAMLRequest", message, relayState)

			form.Set("SAMLRequest", base64.StdEncoding.EncodeToString([]byte(message+"&RelayState="+relayState)))
			form.Del("RelayState")

			req, err := NewIdpAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, form))
			require.NoError(t, err)
			assert.Error(t, req.Validate())
		})
	}

	// What follows the message is refused even if the service provider did sign it.
	for _, after := range []string{"text", "<!-- c --><b/>", "&amp;RelayState=relay"} {
		test := signatureTestIDP(t)
		form := simpleSignedForm(t, &test.SP, "SAMLRequest", simpleSignAuthnRequest(t, test, nil)+after, "")

		req, err := NewIdpAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, form))
		require.NoError(t, err)
		assert.Error(t, req.Validate(), after)
	}

	for _, around := range []string{"<a/>text", "text<a/>", "<a/><b/>", "<a/>&amp;RelayState=x", "<a/>&#32;x", "<a/><![CDATA[x]]>", "", "<!-- -->"} {
		assert.Error(t, checkNothingAroundRoot([]byte(around)), around)
	}

	for _, around := range []string{"<a/>", "\n<a/>\r\n", `<?xml version="1.0"?><!-- c --><a>text</a><!-- c --><?pi?>`} {
		assert.NoError(t, checkNothingAroundRoot([]byte(around)), around)
	}
}

// A message may also have an enveloped signature, and then both must be valid (SimpleSign §2.4).
func TestSimpleSignWithEnvelopedSignature(t *testing.T) {
	test := signatureTestIDP(t)

	form := simpleSignedForm(t, &test.SP, "SAMLRequest", string(signedPostBody(t, &test.SP, nil)), "")
	req, err := NewIdpAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, form))
	require.NoError(t, err)
	require.NoError(t, req.Validate())

	other := serviceProviderWithOtherKey(t, test)
	form = simpleSignedForm(t, &test.SP, "SAMLRequest", string(signedPostBody(t, &other, nil)), "")
	req, err = NewIdpAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, form))
	require.NoError(t, err)
	require.Error(t, req.Validate())
}

// A login form re-presents the request with its signature.
func TestSimpleSignResume(t *testing.T) {
	for _, relayState := range []string{"relay", ""} {
		test := signatureTestIDP(t)
		test.IDP.WantAuthnRequestsSigned = true

		form := simpleSignedForm(t, &test.SP, "SAMLRequest", simpleSignAuthnRequest(t, test, nil), relayState)
		first, err := NewIdpAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, form))
		require.NoError(t, err)

		second, err := NewIdpAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, first.ResumeFormValues()))
		require.NoError(t, err)
		require.NoError(t, second.Validate())
		assert.Equal(t, relayState, second.RelayState)
	}
}

// withSimpleSignEndpoints has the service provider list only endpoints of the binding.
func withSimpleSignEndpoints(test *IdentityProviderTest) {
	metadata := test.SP.Metadata()
	role := &metadata.SPSSODescriptors[0]
	role.AssertionConsumerServices = []IndexedEndpoint{{Binding: simpleSignTestBinding, Location: "https://sp.example.com/saml2/acs", Index: 1}}
	role.SingleLogoutServices = []Endpoint{{Binding: simpleSignTestBinding, Location: "https://sp.example.com/saml2/slo"}}
	role.ManageNameIDServices = []Endpoint{{Binding: simpleSignTestBinding, Location: manageNameIDTestSPURL}}

	test.IDP.ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(*http.Request, string) (*EntityDescriptor, error) { return metadata, nil },
	}
}

func TestSimpleSignResponse(t *testing.T) {
	for _, relayState := range []string{"relay", ""} {
		for _, protocolBinding := range []string{simpleSignTestBinding, ""} {
			test := signatureTestIDP(t)
			withSimpleSignEndpoints(test)

			test.IDP.SessionProvider = &mockSessionProvider{GetSessionFunc: func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session {
				return &Session{ID: "session", NameID: "alice", UserName: "alice"}
			}}

			message := simpleSignAuthnRequest(t, test, func(r *AuthnRequest) {
				r.ProtocolBinding, r.AssertionConsumerServiceURL = protocolBinding, ""
			})

			w := httptest.NewRecorder()
			test.IDP.ServeSSO(w, postForm(signatureTestSSOURL, simpleSignedForm(t, &test.SP, "SAMLRequest", message, relayState)))
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			fields := formFields(w.Body.String())
			_, present := fields["RelayState"]
			assert.Equal(t, relayState != "", present)

			var response Response

			sent := verifySimpleSigned(t, test, w.Body.String(), "SAMLResponse")
			require.NoError(t, xml.Unmarshal([]byte(sent), &response))
			assert.Equal(t, StatusSuccess, response.Status.StatusCode.Value)
			assert.Equal(t, "https://sp.example.com/saml2/acs", response.Destination)

			// What the IssuancePolicy has signed still is.
			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromString(sent))
			_, err := verifyEnvelopedSignature(doc.Root(), certificateVerificationKeys([]*x509.Certificate{test.IDP.Certificate}), anySignaturePolicy)
			assert.NoError(t, err)
		}
	}
}

// The form of the HTTP-POST binding has neither of the fields, which would make it one of the other binding.
func TestPostFormHasNoSimpleSignature(t *testing.T) {
	test, _ := logoutTestIDP(t)
	test.SP.LogoutBindings = []string{HTTPPostBinding}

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

	request, err := withoutSignatures(test.SP).MakeLogoutRequest(logoutTestSLOURL, "alice")
	require.NoError(t, err)

	form := simpleSignedForm(t, &test.SP, "SAMLRequest", elementXML(t, request.Element()), "relay")

	forged := url.Values{}
	for key, value := range form {
		forged[key] = value
	}

	forged.Set("RelayState", "other")
	assert.NotEqual(t, http.StatusOK, serveSLO(test, postForm(logoutTestSLOURL, forged)).Code)
	assert.Empty(t, provider.terminated)

	w := serveSLO(test, postForm(logoutTestSLOURL, form))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var response LogoutResponse

	require.NoError(t, xml.Unmarshal([]byte(verifySimpleSigned(t, test, w.Body.String(), "SAMLResponse")), &response))
	assert.Equal(t, StatusSuccess, response.Status.StatusCode.Value)
	assert.Equal(t, request.ID, response.InResponseTo)
}

func TestSimpleSignLogoutPropagation(t *testing.T) {
	test, _ := logoutTestIDP(t)
	withSimpleSignEndpoints(test)

	w := httptest.NewRecorder()
	state := propagationState(test.SP.MetadataURL.String())
	require.NoError(t, test.IDP.continueLogout(w, httptest.NewRequest(http.MethodGet, "/logout", nil), &memoryLogoutStateProvider{}, state))

	var request LogoutRequest

	require.NoError(t, xml.Unmarshal([]byte(verifySimpleSigned(t, test, w.Body.String(), "SAMLRequest")), &request))
	assert.Equal(t, "alice", request.NameID.Value)
	assert.Equal(t, state.ID, formFields(w.Body.String())["RelayState"])

	// The participant answers on the same binding.
	response, err := withoutSignatures(test.SP).MakeLogoutResponse(logoutTestSLOURL, request.ID)
	require.NoError(t, err)

	message := elementXML(t, response.Element())
	form := simpleSignedForm(t, &test.SP, "SAMLResponse", message, state.ID)

	_, err = validateLogoutResponse(test, postForm(logoutTestSLOURL, form), state)
	require.NoError(t, err)

	// A signature of a request isn't one of a response.
	form.Set("Signature", simpleSignedForm(t, &test.SP, "SAMLRequest", message, state.ID).Get("Signature"))
	_, err = validateLogoutResponse(test, postForm(logoutTestSLOURL, form), state)
	assert.Contains(t, errorDebug(err), "no currently valid key")
}

func TestSimpleSignManageNameID(t *testing.T) {
	test, _ := logoutTestIDP(t)
	withSimpleSignEndpoints(test)

	test.IDP.ManageNameIDURL = mustParseURL(manageNameIDTestURL)
	provider := &nameIDManagementProvider{known: []string{"alice"}}
	test.IDP.NameIDProvider = provider

	request := &ManageNameIDRequest{
		ID: "id-manage", Version: "2.0", IssueInstant: TimeNow(), Destination: manageNameIDTestURL,
		Issuer:    &Issuer{Value: test.SP.MetadataURL.String()},
		NameID:    &NameID{Value: "alice", Format: string(PersistentNameIDFormat)},
		Terminate: true,
	}

	form := simpleSignedForm(t, &test.SP, "SAMLRequest", elementXML(t, request.Element()), "relay")

	w := httptest.NewRecorder()
	test.IDP.ServeManageNameID(w, postForm(manageNameIDTestURL, form))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Len(t, provider.calls, 1)

	var response ManageNameIDResponse

	require.NoError(t, xml.Unmarshal([]byte(verifySimpleSigned(t, test, w.Body.String(), "SAMLResponse")), &response))
	assert.Equal(t, StatusSuccess, response.Status.StatusCode.Value)
}

// SimpleSign §2.9: the endpoints of the binding are in the metadata, and those of a service provider are read.
func TestSimpleSignMetadata(t *testing.T) {
	test, _ := logoutTestIDP(t)
	test.IDP.ManageNameIDURL = mustParseURL(manageNameIDTestURL)
	test.IDP.NameIDProvider = &nameIDManagementProvider{}

	role := test.IDP.Metadata().IDPSSODescriptors[0]
	assert.Contains(t, role.SingleSignOnServices, Endpoint{Binding: simpleSignTestBinding, Location: test.IDP.SSOURL.String()})
	assert.Contains(t, role.SingleLogoutServices, Endpoint{Binding: simpleSignTestBinding, Location: logoutTestSLOURL})
	assert.Contains(t, role.ManageNameIDServices, Endpoint{Binding: simpleSignTestBinding, Location: manageNameIDTestURL})

	metadata := parseEntity(t, entityMetadata("", spRole("", `<md:AssertionConsumerService index="1" Binding="`+simpleSignTestBinding+`" Location="https://sp.example.com/acs"/>`)))
	assert.Equal(t, "https://sp.example.com/acs", metadata.SPSSODescriptors[0].AssertionConsumerServices[0].Location)
	assert.NoError(t, test.IDP.CheckServiceProviderMetadata(metadata, TimeNow()))

	err := xml.Unmarshal([]byte(entityMetadata("", spRole("", `<md:AssertionConsumerService index="1" Binding="`+simpleSignTestBinding+`" Location="javascript:alert(1)"/>`))), &EntityDescriptor{})
	assert.ErrorContains(t, err, "invalid url scheme")
}
