// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xhtml"
	"authelia.com/provider/saml/internal/xhtml/xhtmltest"
	"authelia.com/provider/saml/samlsp"
)

func TestRedirectRequestRefusesAmbiguousParameters(t *testing.T) {
	test, _ := logoutTestIDP(t)
	u, err := spRedirectAuthenticationRequest(context.Background(), &test.SP, "one")
	require.NoError(t, err)

	testCases := []struct {
		name string
		have string
	}{
		{name: "RepeatedRelayState", have: "&RelayState=two"},
		{name: "RepeatedSAMLRequest", have: "&SAML%52equest=other"},
		{name: "MalformedRelayState", have: ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			target := u.String() + tc.have
			if tc.have == "" {
				target = strings.Replace(target, "RelayState=one", "RelayState=%zz", 1)
			}

			r := httptest.NewRequest(http.MethodGet, logoutTestSLOURL, nil)
			r.URL.RawQuery = target[strings.Index(target, "?")+1:]

			_, err := NewAuthnRequest(&test.IDP, r)
			assert.ErrorIs(t, err, saml.ErrMalformedRequest)
		})
	}
}

func TestRedirectRequestWithHalfASignatureIsSigned(t *testing.T) {
	test, _ := logoutTestIDP(t)
	u, err := spRedirectAuthenticationRequest(context.Background(), &test.SP, "one")
	require.NoError(t, err)

	for _, parameter := range []string{"SigAlg", "Signature"} {
		t.Run(parameter, func(t *testing.T) {
			query := "SAMLRequest=" + url.QueryEscape(u.Query().Get("SAMLRequest")) + "&" + parameter + "=other"
			_, _, signedQuery, err := samlcore.ReadRedirectRequest(query)
			require.NoError(t, err)
			assert.Equal(t, query, signedQuery)
		})
	}
}

func TestAuthnRequestRedirectHasNoXMLSignature(t *testing.T) {
	test, _ := logoutTestIDP(t)
	request, err := test.SP.MakeAuthenticationRequest(context.Background(), logoutTestSLOURL, saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)
	require.NotNil(t, request.Signature)

	u, err := test.SP.RedirectURL(context.Background(), request, "relay")
	require.NoError(t, err)
	assert.NotNil(t, request.Signature)

	message, _, signedQuery, err := samlcore.ReadRedirectRequest(u.RawQuery)
	require.NoError(t, err)
	assert.NotContains(t, string(message), "Signature")
	assert.NotEmpty(t, signedQuery)
}

func TestRelayStateLimitOfAServiceProvider(t *testing.T) {
	testCases := []struct {
		name string
		have func(*samlsp.Provider, string) error
	}{
		{name: "RedirectAuthenticationRequest", have: func(sp *samlsp.Provider, relayState string) error {
			_, err := spRedirectAuthenticationRequest(context.Background(), sp, relayState)

			return err
		}},
		{name: "PostAuthenticationRequest", have: func(sp *samlsp.Provider, relayState string) error {
			_, err := spPostAuthenticationRequest(context.Background(), sp, relayState)

			return err
		}},
		{name: "RedirectLogoutRequest", have: func(sp *samlsp.Provider, relayState string) error {
			_, err := spRedirectLogoutRequest(context.Background(), sp, "alice", relayState)

			return err
		}},
		{name: "PostLogoutRequest", have: func(sp *samlsp.Provider, relayState string) error {
			_, err := spPostLogoutRequest(context.Background(), sp, "alice", relayState)

			return err
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, _ := logoutTestIDP(t)

			assert.NoError(t, tc.have(&test.SP, strings.Repeat("r", 80)))
			assert.ErrorIs(t, tc.have(&test.SP, strings.Repeat("r", 81)), saml.ErrRelayStateTooLong)
			assert.ErrorIs(t, tc.have(&test.SP, strings.Repeat("é", 41)), saml.ErrRelayStateTooLong)

			spConfig(&test.SP).AllowLongRelayState = true
			assert.NoError(t, tc.have(&test.SP, strings.Repeat("r", 81)))
		})
	}

	t.Run("AResponseReturnsWhatTheRequestHad", func(t *testing.T) {
		test, _ := logoutTestIDP(t)
		relayState := strings.Repeat("r", 81)

		u, err := spRedirectLogoutResponse(context.Background(), &test.SP, "id-request", relayState)
		require.NoError(t, err)
		assert.Equal(t, relayState, u.Query().Get("RelayState"))
	})
}

func TestRelayStateLimitOfAnIDPInitiatedResponse(t *testing.T) {
	testCases := []struct {
		name       string
		haveLength int
		haveAllow  bool
		expected   int
	}{
		{name: "AtTheLimit", haveLength: 80, expected: http.StatusOK},
		{name: "OverTheLimit", haveLength: 81, expected: http.StatusBadRequest},
		{name: "OverWhenAllowed", haveLength: 81, haveAllow: true, expected: http.StatusOK},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.Config().AllowLongRelayState = tc.haveAllow
			test.Config().SessionProvider = &mockSessionProvider{
				GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session {
					return &saml.Session{ID: "session", NameID: "alice", UserName: "alice"}
				},
			}

			w := httptest.NewRecorder()
			test.IDP.ServeIDPInitiated(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/services/sp", nil), IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String(), RelayState: strings.Repeat("r", tc.haveLength)})
			assert.Equal(t, tc.expected, w.Code)
			assert.Equal(t, tc.expected == http.StatusOK, strings.Contains(w.Body.String(), "SAMLResponse"))
		})
	}
}

func TestDefaultFormPagesAreXHTML(t *testing.T) {
	const hostile = `<relay> & "state" 'one'`

	testCases := []struct {
		name string
		have func(*strings.Builder) error
	}{
		{name: "Response", have: func(b *strings.Builder) error {
			return defaultResponseFormTemplate.Execute(b, AuthnRequestForm{URL: logoutTestSLOURL + "?a=1&b=2", SAMLResponse: "PHgv+/8=", RelayState: hostile})
		}},
		{name: "SignedResponse", have: func(b *strings.Builder) error {
			return defaultResponseFormTemplate.Execute(b, AuthnRequestForm{URL: logoutTestSLOURL, SAMLResponse: "PHgv+/8=", SigAlg: "alg", Signature: "sig"})
		}},
		{name: "LogoutRequest", have: func(b *strings.Builder) error {
			return defaultLogoutRequestFormTemplate.Execute(b, LogoutRequestForm{URL: logoutTestSLOURL, SAMLRequest: "PHgv+/8=", RelayState: hostile, SigAlg: "alg", Signature: "sig"})
		}},
		{name: "Artifact", have: func(b *strings.Builder) error {
			return defaultArtifactFormTemplate.Execute(b, AuthnRequestArtifact{URL: logoutTestSLOURL, SAMLart: "AAQAAA+/", RelayState: hostile})
		}},
		{name: "AuthenticationRequestOfTheServiceProvider", have: func(b *strings.Builder) error {
			_, err := b.Write(xhtml.Page(messagePostForm(&saml.AuthnRequest{Destination: logoutTestSLOURL}, hostile)))

			return err
		}},
		{name: "LogoutRequestOfTheServiceProvider", have: func(b *strings.Builder) error {
			_, err := b.Write(xhtml.Page(messagePostForm(&saml.LogoutRequest{Destination: logoutTestSLOURL}, hostile)))

			return err
		}},
		{name: "LogoutResponseOfTheServiceProvider", have: func(b *strings.Builder) error {
			_, err := b.Write(xhtml.Page(messagePostForm(&saml.LogoutResponse{Destination: logoutTestSLOURL}, hostile)))

			return err
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var b strings.Builder

			require.NoError(t, tc.have(&b))
			assert.NoError(t, xhtmltest.Check([]byte(b.String())), b.String())
			assert.Equal(t, "text/html; charset=utf-8", http.DetectContentType([]byte(b.String())))
		})
	}
}

func TestNullAttributeValue(t *testing.T) {
	testCases := []struct {
		name      string
		haveInput string
		have      bool
	}{{name: "XsiNilEqualsTrue", haveInput: `xsi:nil="true"`, have: true}, {name: "XsiNilEquals1", haveInput: `xsi:nil="1"`, have: true}, {name: "XsiNilEqualsFalse", haveInput: `xsi:nil="false"`, have: false}, {name: "XsiNilEquals0", haveInput: `xsi:nil="0"`, have: false}, {name: "Empty", haveInput: "", have: false}, {name: "NilEqualsTrue", haveInput: `nil="true"`, have: false}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var attribute saml.Attribute

			require.NoError(t, xml.Unmarshal([]byte(`<saml:Attribute xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" Name="a"><saml:AttributeValue `+tc.haveInput+`/></saml:Attribute>`), &attribute))
			assert.Equal(t, []saml.AttributeValue{{Nil: tc.have}}, attribute.Values)
		})
	}

	null := saml.AttributeValue{Nil: true, Type: "xs:string", Value: "ignored", NameID: &saml.NameID{Value: "ignored"}}
	attribute := saml.Attribute{Name: "a", Values: []saml.AttributeValue{null, {}}}
	element := attribute.Element()
	element.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")

	marshalled, err := xml.Marshal(attribute)
	require.NoError(t, err)

	metadata, err := xml.Marshal(saml.Extensions{EntityAttributes: &saml.EntityAttributes{Attributes: []saml.Attribute{attribute}}})
	require.NoError(t, err)

	documentTestCases := []struct {
		name string
		have string
	}{{name: "Element", have: elementXML(t, element)}, {name: "MarshalXML", have: string(marshalled)}}

	for _, tc := range documentTestCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.NotContains(t, tc.have, "ignored")

			var got saml.Attribute

			require.NoError(t, xml.Unmarshal([]byte(tc.have), &got))
			assert.Equal(t, []saml.AttributeValue{{Nil: true, Type: "xs:string"}, {}}, got.Values)
		})
	}

	assert.NotContains(t, string(metadata), "ignored")
	assert.Equal(t, 1, strings.Count(string(metadata), `xsi:nil="true"`))

	untyped, err := xml.Marshal(saml.AttributeValue{Nil: true})
	require.NoError(t, err)
	assert.Equal(t, `<AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:nil="true"></AttributeValue>`, string(untyped))

	metadata, err = xml.Marshal(saml.Extensions{EntityAttributes: &saml.EntityAttributes{Attributes: []saml.Attribute{{Name: "a", Values: []saml.AttributeValue{{Nil: true}}}}}})
	require.NoError(t, err)
	assert.Contains(t, string(metadata), `<saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:nil="true">`)

	assert.True(t, attributeValuesEqual(saml.AttributeValue{Nil: true}, saml.AttributeValue{Nil: true}))
	assert.False(t, attributeValuesEqual(saml.AttributeValue{Nil: true}, saml.AttributeValue{}))
	assert.False(t, attributeValuesEqual(saml.AttributeValue{NameID: &saml.NameID{Value: "a"}}, saml.AttributeValue{Nil: true, NameID: &saml.NameID{Value: "a"}}))
}

func TestScopedAffiliationHasTheNameOfTheAttributeType(t *testing.T) {
	for _, attribute := range sessionAttributes(&saml.Session{UserScopedAffiliation: "member@example.com"}) {
		if attribute.Name == saml.EduPersonScopedAffiliationAttributeName {
			assert.Equal(t, "eduPersonScopedAffiliation", attribute.FriendlyName)

			return
		}
	}

	assert.Fail(t, "the attribute is missing")
}
