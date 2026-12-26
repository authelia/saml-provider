// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/xmlenc"
)

func TestIDPACSSelection(t *testing.T) {
	const (
		post     = saml.HTTPPostBinding
		artifact = saml.HTTPArtifactBinding
		redirect = saml.HTTPRedirectBinding
	)

	yes, no := true, false

	testCases := []struct {
		name         string
		haveAttrs    string
		haveMetadata *saml.EntityDescriptor
		expected     string
	}{
		{
			name:         "URLSharedByArtifactAndPostUsesPost",
			haveAttrs:    `AssertionConsumerServiceURL="https://sp/acs" ProtocolBinding="` + post + `"`,
			haveMetadata: interopSP(interopDescriptor(interopACS(0, artifact, "https://sp/acs", nil), interopACS(1, post, "https://sp/acs", nil))),
			expected:     "https://sp/acs",
		},
		{
			name:         "IndexWithURLIsRejected",
			haveAttrs:    `AssertionConsumerServiceIndex="1" AssertionConsumerServiceURL="https://sp/b"`,
			haveMetadata: interopSP(interopDescriptor(interopACS(1, post, "https://sp/b", nil))),
		},
		{
			name:         "IndexWithProtocolBindingIsRejected",
			haveAttrs:    `AssertionConsumerServiceIndex="1" ProtocolBinding="` + post + `"`,
			haveMetadata: interopSP(interopDescriptor(interopACS(1, post, "https://sp/b", nil))),
		},
		{
			name:         "UnsupportedProtocolBindingWithAnUnlistedURLIsRejected",
			haveAttrs:    `AssertionConsumerServiceURL="https://attacker/acs" ProtocolBinding="` + artifact + `"`,
			haveMetadata: interopSP(interopDescriptor(interopACS(0, post, "https://sp/b", nil))),
		},
		{
			name:         "UnsupportedProtocolBindingWithNoPostEndpointIsRejected",
			haveAttrs:    `ProtocolBinding="` + artifact + `"`,
			haveMetadata: interopSP(interopDescriptor(interopACS(0, artifact, "https://sp/a", nil))),
		},
		{
			name:         "URLWithOnlyArtifactIsRejected",
			haveAttrs:    `AssertionConsumerServiceURL="https://sp/acs"`,
			haveMetadata: interopSP(interopDescriptor(interopACS(0, artifact, "https://sp/acs", nil))),
		},
		{
			name:         "IndexOfAnArtifactEndpointIsRejected",
			haveAttrs:    `AssertionConsumerServiceIndex="0"`,
			haveMetadata: interopSP(interopDescriptor(interopACS(0, artifact, "https://sp/a", nil), interopACS(1, post, "https://sp/b", nil))),
		},
		{
			name:         "IndexOfAPostEndpoint",
			haveAttrs:    `AssertionConsumerServiceIndex="1"`,
			haveMetadata: interopSP(interopDescriptor(interopACS(0, artifact, "https://sp/a", nil), interopACS(1, post, "https://sp/b", nil))),
			expected:     "https://sp/b",
		},
		{
			name:         "IndexWithALeadingZero",
			haveAttrs:    `AssertionConsumerServiceIndex="01"`,
			haveMetadata: interopSP(interopDescriptor(interopACS(0, post, "https://sp/a", nil), interopACS(1, post, "https://sp/b", nil))),
			expected:     "https://sp/b",
		},
		{
			name:         "IndexWithAPlusSign",
			haveAttrs:    `AssertionConsumerServiceIndex="+1"`,
			haveMetadata: interopSP(interopDescriptor(interopACS(0, post, "https://sp/a", nil), interopACS(1, post, "https://sp/b", nil))),
			expected:     "https://sp/b",
		},
		{
			name:         "IndexThatIsNotANumberIsRejected",
			haveAttrs:    `AssertionConsumerServiceIndex="one"`,
			haveMetadata: interopSP(interopDescriptor(interopACS(1, post, "https://sp/b", nil))),
		},
		{
			name:         "NegativeIndexIsRejected",
			haveAttrs:    `AssertionConsumerServiceIndex="-1"`,
			haveMetadata: interopSP(interopDescriptor(interopACS(-1, post, "https://sp/b", nil))),
		},
		{
			name:         "DefaultSkipsRedirectListedFirst",
			haveMetadata: interopSP(interopDescriptor(interopACS(0, redirect, "https://sp/a", nil), interopACS(1, post, "https://sp/b", nil))),
			expected:     "https://sp/b",
		},
		{
			name:         "DefaultSkipsRedirectMarkedDefault",
			haveMetadata: interopSP(interopDescriptor(interopACS(0, redirect, "https://sp/a", &yes), interopACS(1, post, "https://sp/b", nil))),
			expected:     "https://sp/b",
		},
		{
			name:         "NoPostEndpointIsRejected",
			haveMetadata: interopSP(interopDescriptor(interopACS(0, redirect, "https://sp/a", nil))),
		},
		{
			name:         "ExplicitDefaultWins",
			haveMetadata: interopSP(interopDescriptor(interopACS(0, post, "https://sp/a", nil), interopACS(1, post, "https://sp/b", &yes))),
			expected:     "https://sp/b",
		},
		{
			name:         "UnsetIsPreferredOverFalse",
			haveMetadata: interopSP(interopDescriptor(interopACS(0, post, "https://sp/a", &no), interopACS(1, post, "https://sp/b", nil))),
			expected:     "https://sp/b",
		},
		{
			name:         "AllFalseUsesTheFirst",
			haveMetadata: interopSP(interopDescriptor(interopACS(0, post, "https://sp/a", &no), interopACS(1, post, "https://sp/b", &no))),
			expected:     "https://sp/a",
		},
		{
			name: "ExplicitDefaultInALaterDescriptorWins",
			haveMetadata: interopSP(
				interopDescriptor(interopACS(0, post, "https://sp/a", nil)),
				interopDescriptor(interopACS(1, post, "https://sp/b", &yes)),
			),
			expected: "https://sp/b",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := interopValidate(interopIDP(t, tc.haveMetadata), tc.haveAttrs)
			if tc.expected == "" {
				assert.True(t, errors.Is(err, saml.ErrNoResponseEndpoint), "%v", err)
				assert.Contains(t, saml.ToStatusError(err).Debug(), "cannot find assertion consumer service")
				assert.False(t, req.Respondable(), "a request with no usable endpoint can't be answered with a status")

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, req.acsEndpoint.Location)
			assert.Equal(t, post, req.acsEndpoint.Binding)
			assert.NotNil(t, req.spSSODescriptor)
		})
	}
}

func TestIDPInitiatedUsesDefaultACS(t *testing.T) {
	yes := true
	test := interopIDP(t, interopSP(interopDescriptor(
		interopACS(0, saml.HTTPRedirectBinding, "https://sp/redirect", &yes),
		interopACS(1, saml.HTTPPostBinding, "https://sp/legacy", nil),
		interopACS(2, saml.HTTPPostBinding, "https://sp/new", &yes),
	)))

	w := httptest.NewRecorder()
	test.IDP.ServeIDPInitiated(w, httptest.NewRequest("GET", "https://idp.example.com/x", nil), IDPInitiatedRequest{ServiceProviderID: interopEntityID})
	assert.Equal(t, http.StatusOK, w.Code)
	assert.True(t, strings.Contains(w.Body.String(), `action="https://sp/new"`), w.Body.String())
}

func TestIDPAssertionDeclaresQNamePrefixes(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().AttributeReleasePolicy = releaseEveryAttribute
	req := &AuthnRequest{Now: testNow(), IDP: &test.IDP, RequestBuffer: hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer)}
	req.HTTPRequest, _ = http.NewRequest("POST", "https://idp.example.com/saml/sso", nil)
	require.NoError(t, req.Validate())
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: "alice", UserName: "alice"}))
	require.NoError(t, req.MakeAssertionEl())

	doc := etree.NewDocument()
	doc.SetRoot(req.assertionEl)
	plaintext, err := xmlenc.Decrypt(test.SPKey, doc.FindElement("//EncryptedAssertion/EncryptedData"))
	require.NoError(t, err)

	decrypted := etree.NewDocument()
	require.NoError(t, decrypted.ReadFromBytes(plaintext))
	assert.Equal(t, "http://www.w3.org/2001/XMLSchema", decrypted.Root().SelectAttrValue("xmlns:xs", ""), string(plaintext))
	assert.True(t, strings.Contains(string(plaintext), `xsi:type="xs:string"`), string(plaintext))

	ctx := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{test.Certificate}})
	ctx.Clock = dsig.NewFakeClockAt(test.Certificate.NotBefore)
	_, err = ctx.Validate(decrypted.Root())
	assert.NoError(t, err)
}

func TestIDPOmitsEmptyAttributeStatement(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)

	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: "alice"}))
	assert.Len(t, req.Assertion.AttributeStatements, 0)

	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: "alice", UserName: "alice"}))
	assert.Len(t, req.Assertion.AttributeStatements, 0)

	test.Config().AttributeReleasePolicy = releaseEveryAttribute

	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: "alice", UserName: "alice"}))
	assert.Len(t, req.Assertion.AttributeStatements, 1)

	test.Config().AttributeReleasePolicy = attributeReleasePolicyFunc(func(AttributeReleaseRequest, *saml.Session, []saml.Attribute) ([]saml.Attribute, error) {
		return []saml.Attribute{}, nil
	})

	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: "alice", UserName: "alice"}))
	assert.Len(t, req.Assertion.AttributeStatements, 0)
}

func interopACS(index int, binding, location string, isDefault *bool) saml.IndexedEndpoint {
	return saml.IndexedEndpoint{Index: index, Binding: binding, Location: location, IsDefault: isDefault}
}

func interopSP(descriptors ...saml.SPSSODescriptor) *saml.EntityDescriptor {
	return &saml.EntityDescriptor{EntityID: interopEntityID, SPSSODescriptors: descriptors}
}

func interopDescriptor(endpoints ...saml.IndexedEndpoint) saml.SPSSODescriptor {
	return saml.SPSSODescriptor{AssertionConsumerServices: endpoints}
}

func interopIDP(t *testing.T, metadata *saml.EntityDescriptor) *IdentityProviderTest {
	t.Helper()
	test := NewIdentityProviderTest(t, applyKey)
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) {
			if metadata == nil {
				return nil, os.ErrNotExist
			}

			return metadata, nil
		},
	}
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session {
			return &saml.Session{ID: "f00d", NameID: "alice", UserName: "alice"}
		},
	}

	return test
}

func interopValidate(test *IdentityProviderTest, attrs string) (*AuthnRequest, error) {
	buf := `<AuthnRequest xmlns="urn:oasis:names:tc:SAML:2.0:protocol" ID="id-1" Version="2.0" ` + attrs +
		` IssueInstant="` + testNow().UTC().Format(time.RFC3339) + `">` + hardeningIssuer + `</AuthnRequest>`

	return hardeningValidate(test, []byte(buf))
}
