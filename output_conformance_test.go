// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/xhtml"
	"authelia.com/provider/saml/internal/xhtml/xhtmltest"
)

func TestMarshalledTimesAreUTC(t *testing.T) {
	at := time.Date(2026, time.January, 2, 1, 30, 0, 0, time.FixedZone("", 2*60*60))

	for name, value := range map[string]any{
		"LogoutRequest":           LogoutRequest{IssueInstant: RelaxedTime{Time: at}, NotOnOrAfter: &RelaxedTime{Time: at}},
		"AuthnRequest":            AuthnRequest{IssueInstant: RelaxedTime{Time: at}},
		"ArtifactResolve":         ArtifactResolve{IssueInstant: RelaxedTime{Time: at}},
		"ArtifactResponse":        ArtifactResponse{IssueInstant: RelaxedTime{Time: at}},
		"Response":                Response{IssueInstant: RelaxedTime{Time: at}},
		"LogoutResponse":          LogoutResponse{IssueInstant: RelaxedTime{Time: at}},
		"Assertion":               Assertion{IssueInstant: RelaxedTime{Time: at}},
		"SubjectConfirmationData": SubjectConfirmationData{NotBefore: RelaxedTime{Time: at}, NotOnOrAfter: RelaxedTime{Time: at}},
		"Conditions":              Conditions{NotBefore: RelaxedTime{Time: at}, NotOnOrAfter: RelaxedTime{Time: at}},
		"AuthnStatement":          AuthnStatement{AuthnInstant: RelaxedTime{Time: at}, SessionNotOnOrAfter: &RelaxedTime{Time: at}},
		"ManageNameIDRequest":     ManageNameIDRequest{IssueInstant: RelaxedTime{Time: at}},
		"ManageNameIDResponse":    ManageNameIDResponse{IssueInstant: RelaxedTime{Time: at}},
		"NameIDMappingRequest":    NameIDMappingRequest{IssueInstant: RelaxedTime{Time: at}},
		"NameIDMappingResponse":   NameIDMappingResponse{IssueInstant: RelaxedTime{Time: at}},
		"AttributeQuery":          AttributeQuery{IssueInstant: RelaxedTime{Time: at}},
		"AuthnQuery":              AuthnQuery{IssueInstant: RelaxedTime{Time: at}},
		"AssertionIDRequest":      AssertionIDRequest{IssueInstant: RelaxedTime{Time: at}},
	} {
		t.Run(name, func(t *testing.T) {
			buf, err := xml.Marshal(value)
			require.NoError(t, err)
			assert.Contains(t, string(buf), `="2026-01-01T23:30:00Z"`)
			assert.NotContains(t, string(buf), "+02:00")
		})
	}
}

func TestRelayStateWithSemicolonIsReturnedExactly(t *testing.T) {
	test, _ := logoutTestIDP(t)
	r, _ := redirectLogoutRequest(t, &test.SP, nil)

	signed := "SAMLRequest=" + url.QueryEscape(r.URL.Query().Get("SAMLRequest")) + "&RelayState=one;two+three%2B&SigAlg=" + url.QueryEscape(dsig.RSASHA256SignatureMethod)
	digest := sha256.Sum256([]byte(signed))
	signature, err := spConfig(&test.SP).Key.Sign(RandReader, digest[:], crypto.SHA256)
	require.NoError(t, err)

	w := serveSLO(test, httptest.NewRequest(http.MethodGet, logoutTestSLOURL+"?"+signed+"&Signature="+url.QueryEscape(base64.StdEncoding.EncodeToString(signature)), nil))
	location, response := redirectedLogoutResponse(t, w)
	assert.Equal(t, StatusSuccess, response.Status.StatusCode.Value)
	assert.Equal(t, "one;two three+", location.Query().Get("RelayState"))

	u, err := test.SP.makeRedirectAuthenticationRequest(context.Background(), "")
	require.NoError(t, err)

	req, err := NewIdpAuthnRequest(&test.IDP, httptest.NewRequest(http.MethodGet, u.String()+"&RelayState=one;two", nil))
	require.NoError(t, err)
	assert.Equal(t, "one;two", req.RelayState)
}

func TestRedirectRequestRefusesAmbiguousParameters(t *testing.T) {
	test, _ := logoutTestIDP(t)
	u, err := test.SP.makeRedirectAuthenticationRequest(context.Background(), "one")
	require.NoError(t, err)

	for name, query := range map[string]string{
		"repeated RelayState":  "&RelayState=two",
		"repeated SAMLRequest": "&SAML%52equest=other",
		"malformed RelayState": "",
	} {
		t.Run(name, func(t *testing.T) {
			target := u.String() + query
			if query == "" {
				target = strings.Replace(target, "RelayState=one", "RelayState=%zz", 1)
			}

			r := httptest.NewRequest(http.MethodGet, logoutTestSLOURL, nil)
			r.URL.RawQuery = target[strings.Index(target, "?")+1:]

			_, err := NewIdpAuthnRequest(&test.IDP, r)
			assert.ErrorIs(t, err, ErrMalformedRequest)
		})
	}
}

func TestRedirectRequestWithHalfASignatureIsSigned(t *testing.T) {
	test, _ := logoutTestIDP(t)
	u, err := test.SP.makeRedirectAuthenticationRequest(context.Background(), "one")
	require.NoError(t, err)

	for _, parameter := range []string{"SigAlg", "Signature"} {
		t.Run(parameter, func(t *testing.T) {
			query := "SAMLRequest=" + url.QueryEscape(u.Query().Get("SAMLRequest")) + "&" + parameter + "=other"
			_, _, signedQuery, err := readRedirectRequest(query)
			require.NoError(t, err)
			assert.Equal(t, query, signedQuery)
		})
	}
}

func TestLongRelayStateOfARequestIsReturnedExactly(t *testing.T) {
	test, _ := logoutTestIDP(t)
	relayState := strings.Repeat("r", 500)
	request, err := test.SP.MakeLogoutRequest(context.Background(), logoutTestSLOURL, "alice")
	require.NoError(t, err)

	request.Signature = nil
	u, err := redirectURL(context.Background(), logoutTestSLOURL, request.Element(), relayState, &test.SP)
	require.NoError(t, err)

	location, _ := redirectedLogoutResponse(t, serveSLO(test, httptest.NewRequest(http.MethodGet, u.String(), nil)))
	assert.Equal(t, relayState, location.Query().Get("RelayState"))
}

func TestAuthnRequestRedirectHasNoXMLSignature(t *testing.T) {
	test, _ := logoutTestIDP(t)
	request, err := test.SP.MakeAuthenticationRequest(context.Background(), logoutTestSLOURL, HTTPPostBinding, HTTPPostBinding)
	require.NoError(t, err)
	require.NotNil(t, request.Signature)

	u, err := test.SP.RedirectURL(context.Background(), request, "relay")
	require.NoError(t, err)
	assert.NotNil(t, request.Signature)

	message, _, signedQuery, err := readRedirectRequest(u.RawQuery)
	require.NoError(t, err)
	assert.NotContains(t, string(message), "Signature")
	assert.NotEmpty(t, signedQuery)
}

func TestRelayStateLimitOfAServiceProvider(t *testing.T) {
	for name, send := range map[string]func(*ServiceProvider, string) error{
		"redirect authentication request": func(sp *ServiceProvider, relayState string) error {
			_, err := sp.makeRedirectAuthenticationRequest(context.Background(), relayState)

			return err
		},
		"post authentication request": func(sp *ServiceProvider, relayState string) error {
			_, err := sp.makePostAuthenticationRequest(context.Background(), relayState)

			return err
		},
		"redirect logout request": func(sp *ServiceProvider, relayState string) error {
			_, err := sp.makeRedirectLogoutRequest(context.Background(), "alice", relayState)

			return err
		},
		"post logout request": func(sp *ServiceProvider, relayState string) error {
			_, err := sp.makePostLogoutRequest(context.Background(), "alice", relayState)

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			test, _ := logoutTestIDP(t)

			assert.NoError(t, send(&test.SP, strings.Repeat("r", 80)))
			assert.ErrorIs(t, send(&test.SP, strings.Repeat("r", 81)), ErrRelayStateTooLong)
			assert.ErrorIs(t, send(&test.SP, strings.Repeat("é", 41)), ErrRelayStateTooLong)

			spConfig(&test.SP).AllowLongRelayState = true
			assert.NoError(t, send(&test.SP, strings.Repeat("r", 81)))
		})
	}

	t.Run("a response returns what the request had", func(t *testing.T) {
		test, _ := logoutTestIDP(t)
		relayState := strings.Repeat("r", 81)

		u, err := test.SP.makeRedirectLogoutResponse(context.Background(), "id-request", relayState)
		require.NoError(t, err)
		assert.Equal(t, relayState, u.Query().Get("RelayState"))
	})
}

func TestRelayStateLimitOfAnIDPInitiatedResponse(t *testing.T) {
	for name, tc := range map[string]struct {
		length int
		allow  bool
		status int
	}{
		"at the limit":       {length: 80, status: http.StatusOK},
		"over the limit":     {length: 81, status: http.StatusBadRequest},
		"over, when allowed": {length: 81, allow: true, status: http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.Config().AllowLongRelayState = tc.allow
			test.Config().SessionProvider = &mockSessionProvider{
				GetSessionFunc: func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session {
					return &Session{ID: "session", NameID: "alice", UserName: "alice"}
				},
			}

			w := httptest.NewRecorder()
			test.IDP.ServeIDPInitiated(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/services/sp", nil), IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String(), RelayState: strings.Repeat("r", tc.length)})
			assert.Equal(t, tc.status, w.Code)
			assert.Equal(t, tc.status == http.StatusOK, strings.Contains(w.Body.String(), "SAMLResponse"))
		})
	}
}

func TestDefaultFormPagesAreXHTML(t *testing.T) {
	const hostile = `<relay> & "state" 'one'`

	render := map[string]func(*strings.Builder) error{
		"response": func(b *strings.Builder) error {
			return defaultResponseFormTemplate.Execute(b, IdpAuthnRequestForm{URL: logoutTestSLOURL + "?a=1&b=2", SAMLResponse: "PHgv+/8=", RelayState: hostile})
		},
		"signed response": func(b *strings.Builder) error {
			return defaultResponseFormTemplate.Execute(b, IdpAuthnRequestForm{URL: logoutTestSLOURL, SAMLResponse: "PHgv+/8=", SigAlg: "alg", Signature: "sig"})
		},
		"logout request": func(b *strings.Builder) error {
			return defaultLogoutRequestFormTemplate.Execute(b, IdpLogoutRequestForm{URL: logoutTestSLOURL, SAMLRequest: "PHgv+/8=", RelayState: hostile, SigAlg: "alg", Signature: "sig"})
		},
		"artifact": func(b *strings.Builder) error {
			return defaultArtifactFormTemplate.Execute(b, IdpAuthnRequestArtifact{URL: logoutTestSLOURL, SAMLart: "AAQAAA+/", RelayState: hostile})
		},
		"authentication request of the service provider": func(b *strings.Builder) error {
			_, err := b.Write(xhtml.Page(messagePostForm(&AuthnRequest{Destination: logoutTestSLOURL}, hostile)))

			return err
		},
		"logout request of the service provider": func(b *strings.Builder) error {
			_, err := b.Write(xhtml.Page(messagePostForm(&LogoutRequest{Destination: logoutTestSLOURL}, hostile)))

			return err
		},
		"logout response of the service provider": func(b *strings.Builder) error {
			_, err := b.Write(xhtml.Page(messagePostForm(&LogoutResponse{Destination: logoutTestSLOURL}, hostile)))

			return err
		},
	}

	for name, write := range render {
		t.Run(name, func(t *testing.T) {
			var b strings.Builder

			require.NoError(t, write(&b))
			assert.NoError(t, xhtmltest.Check([]byte(b.String())), b.String())
			assert.Equal(t, "text/html; charset=utf-8", http.DetectContentType([]byte(b.String())))
		})
	}
}

func TestNullAttributeValue(t *testing.T) {
	for value, null := range map[string]bool{`xsi:nil="true"`: true, `xsi:nil="1"`: true, `xsi:nil="false"`: false, `xsi:nil="0"`: false, "": false, `nil="true"`: false} {
		t.Run(value, func(t *testing.T) {
			var attribute Attribute

			require.NoError(t, xml.Unmarshal([]byte(`<saml:Attribute xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" Name="a"><saml:AttributeValue `+value+`/></saml:Attribute>`), &attribute))
			assert.Equal(t, []AttributeValue{{Nil: null}}, attribute.Values)
		})
	}

	null := AttributeValue{Nil: true, Type: "xs:string", Value: "ignored", NameID: &NameID{Value: "ignored"}}
	attribute := Attribute{Name: "a", Values: []AttributeValue{null, {}}}
	element := attribute.Element()
	element.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")

	marshalled, err := xml.Marshal(attribute)
	require.NoError(t, err)

	metadata, err := xml.Marshal(Extensions{EntityAttributes: &EntityAttributes{Attributes: []Attribute{attribute}}})
	require.NoError(t, err)

	for name, document := range map[string]string{"Element": elementXML(t, element), "MarshalXML": string(marshalled)} {
		t.Run(name, func(t *testing.T) {
			assert.NotContains(t, document, "ignored")

			var got Attribute

			require.NoError(t, xml.Unmarshal([]byte(document), &got))
			assert.Equal(t, []AttributeValue{{Nil: true, Type: "xs:string"}, {}}, got.Values)
		})
	}

	assert.NotContains(t, string(metadata), "ignored")
	assert.Equal(t, 1, strings.Count(string(metadata), `xsi:nil="true"`))

	untyped, err := xml.Marshal(AttributeValue{Nil: true})
	require.NoError(t, err)
	assert.Equal(t, `<AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:nil="true"></AttributeValue>`, string(untyped))

	metadata, err = xml.Marshal(Extensions{EntityAttributes: &EntityAttributes{Attributes: []Attribute{{Name: "a", Values: []AttributeValue{{Nil: true}}}}}})
	require.NoError(t, err)
	assert.Contains(t, string(metadata), `<saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:nil="true">`)

	assert.True(t, attributeValuesEqual(AttributeValue{Nil: true}, AttributeValue{Nil: true}))
	assert.False(t, attributeValuesEqual(AttributeValue{Nil: true}, AttributeValue{}))
	assert.False(t, attributeValuesEqual(AttributeValue{NameID: &NameID{Value: "a"}}, AttributeValue{Nil: true, NameID: &NameID{Value: "a"}}))
}

func TestScopedAffiliationHasTheNameOfTheAttributeType(t *testing.T) {
	for _, attribute := range sessionAttributes(&Session{UserScopedAffiliation: "member@example.com"}) {
		if attribute.Name == EduPersonScopedAffiliationAttributeName {
			assert.Equal(t, "eduPersonScopedAffiliation", attribute.FriendlyName)

			return
		}
	}

	t.Error("the attribute is missing")
}
