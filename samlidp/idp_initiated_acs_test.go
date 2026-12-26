// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestServeIDPInitiatedChoosesACS(t *testing.T) {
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
		{"BindingOfDefault", IDPInitiatedRequest{ProtocolBinding: saml.HTTPPostBinding}, tenantACSA, saml.HTTPPostBinding},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, events := idpInitiatedACSTestIDP(t)

			w := idpInitiatedACSServe(test, tc.haveRequest)
			require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

			assert.Contains(t, w.Body.String(), `action="`+tc.expectedLocation+`"`)

			doc, _ := postedResponse(t, w.Body.String())
			assert.Equal(t, doc.Root().SelectAttrValue("Destination", ""), tc.expectedLocation)
			assert.Equal(t, doc.Root().SelectAttrValue("InResponseTo", ""), "")

			require.Len(t, *events, 1)
			assert.Equal(t, (*events)[0].Kind, saml.EventIDPInitiatedSSO)
			assert.Nil(t, (*events)[0].Err)

			if tc.expected == saml.HTTPPostSimpleSignBinding {
				assert.Contains(t, w.Body.String(), `name="Signature"`)
			} else {
				assert.NotContains(t, w.Body.String(), `name="Signature"`)
			}

			responseXML, err := doc.WriteToBytes()
			require.NoError(t, err)

			acs, err := url.Parse(tc.expectedLocation)
			require.NoError(t, err)

			spConfig(&test.SP).AcsURL, spConfig(&test.SP).AllowIDPInitiated = *acs, true

			_, err = test.SP.ParseXMLResponse(context.Background(), responseXML, nil, *acs)
			require.NoError(t, err)
		})
	}
}

func TestServeIDPInitiatedRefusesACSThatCannotBeUsed(t *testing.T) {
	testCases := []struct {
		name string
		have IDPInitiatedRequest
	}{
		{"UnknownIndex", IDPInitiatedRequest{AssertionConsumerServiceIndex: new(9)}},
		{"NegativeIndex", IDPInitiatedRequest{AssertionConsumerServiceIndex: new(-1)}},
		{"IndexOutOfRange", IDPInitiatedRequest{AssertionConsumerServiceIndex: new(65536 + 2)}},
		{"IndexOfUnsupportedBinding", IDPInitiatedRequest{AssertionConsumerServiceIndex: new(4)}},
		{"IndexOfInsecureEndpoint", IDPInitiatedRequest{AssertionConsumerServiceIndex: new(5)}},
		{"IndexWithURL", IDPInitiatedRequest{AssertionConsumerServiceIndex: new(2), AssertionConsumerServiceURL: tenantACSB}},
		{"IndexWithBinding", IDPInitiatedRequest{AssertionConsumerServiceIndex: new(2), ProtocolBinding: saml.HTTPPostBinding}},
		{"UnknownURL", IDPInitiatedRequest{AssertionConsumerServiceURL: "https://evil.example.com/acs"}},
		{"URLOfUnsupportedBinding", IDPInitiatedRequest{AssertionConsumerServiceURL: tenantACSD}},
		{"URLOfInsecureEndpoint", IDPInitiatedRequest{AssertionConsumerServiceURL: tenantACSInsecure}},
		{"URLWithOtherBinding", IDPInitiatedRequest{AssertionConsumerServiceURL: tenantACSC, ProtocolBinding: saml.HTTPPostBinding}},
		{"UnsupportedBinding", IDPInitiatedRequest{ProtocolBinding: saml.HTTPRedirectBinding}},
		{"ArtifactBindingWithoutResolution", IDPInitiatedRequest{ProtocolBinding: saml.HTTPArtifactBinding}},
		{"UnknownBinding", IDPInitiatedRequest{ProtocolBinding: "urn:example:binding"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, events := idpInitiatedACSTestIDP(t)
			test.Config().AssertionMaker = refusingAssertionMaker{t}

			w := idpInitiatedACSServe(test, tc.have)
			assert.Equal(t, w.Code, http.StatusBadRequest)
			assert.NotContains(t, w.Body.String(), "SAMLResponse")

			require.Len(t, *events, 1)
			require.NotNil(t, (*events)[0].Err)
			assert.Equal(t, (*events)[0].Err.ErrorField, saml.ErrNoResponseEndpoint.ErrorField)
		})
	}
}

func TestServeIDPInitiatedWithoutUsableDefaultACS(t *testing.T) {
	test, _ := idpInitiatedACSTestIDP(t, tenantACS[3], tenantACS[4])
	test.Config().AssertionMaker = refusingAssertionMaker{t}

	w := idpInitiatedACSServe(test, IDPInitiatedRequest{})
	assert.Equal(t, w.Code, http.StatusInternalServerError)
	assert.False(t, strings.Contains(w.Body.String(), "SAMLResponse"))
}

func idpInitiatedACSTestIDP(t *testing.T, acs ...saml.IndexedEndpoint) (*IdentityProviderTest, *[]saml.Event) {
	t.Helper()

	if len(acs) == 0 {
		acs = tenantACS
	}

	test := insecureEndpointTestIDP(t, acs...)
	useSessionProvider(&test.IDP, &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session {
			return &saml.Session{ID: "f00df00df00d", NameID: "alice", UserName: "alice"}
		},
	})

	var events []saml.Event

	test.Config().Observer = saml.ObserverFunc(func(_ context.Context, event saml.Event) { events = append(events, event) })

	return test, &events
}

func idpInitiatedACSServe(test *IdentityProviderTest, request IDPInitiatedRequest) *httptest.ResponseRecorder {
	request.ServiceProviderID, request.RelayState = spConfig(&test.SP).MetadataURL.String(), "tenant"

	w := httptest.NewRecorder()
	test.IDP.ServeIDPInitiated(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/services/sp", nil), request)

	return w
}
