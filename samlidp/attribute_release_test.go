// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
)

func TestDefaultAttributeReleasePolicyReleasesNothingUnrequested(t *testing.T) {
	testCases := []struct {
		name string
		have []saml.AttributeConsumingService
	}{
		{name: "NoService", have: nil},
		{name: "ServiceWithoutAnyAttribute", have: []saml.AttributeConsumingService{service(0, nil)}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			req := attributeReleaseRequest(t, test, "", tc.have...)
			assert.Len(t, releasedAttributes(t, req, attributeReleaseSession()), 0)
			assert.Len(t, req.Assertion.AttributeStatements, 0)
			assert.Equal(t, req.Assertion.Subject.NameID.Value, "alice")
		})
	}
}

func TestDefaultAttributeReleasePolicyReleasesOnlyRequested(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req := attributeReleaseRequest(t, test, "", service(0, nil,
		requested(affiliationAttributeName, uriAttrNameFormat),
		requested(mailAttributeName, uriAttrNameFormat),
		requested("urn:oid:2.16.840.1.113730.3.1.241", uriAttrNameFormat),
	))

	attributes := releasedAttributes(t, req, attributeReleaseSession())
	assert.Equal(t, attributeNames(attributes), []string{mailAttributeName, affiliationAttributeName})
	assert.Equal(t, attributes[0], saml.Attribute{
		FriendlyName: "mail",
		Name:         mailAttributeName,
		NameFormat:   uriAttrNameFormat,
		Attrs:        []xml.Attr{x500EncodingAttr()},
		Values:       []saml.AttributeValue{{Type: "xs:string", Value: "alice@example.com"}},
	})
}

func TestDefaultAttributeReleasePolicyReleasesRequestedCustomAttributes(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req := attributeReleaseRequest(t, test, "", service(0, nil, requested("employeeNumber", "")))
	assert.Equal(t, attributeNames(releasedAttributes(t, req, attributeReleaseSession())), []string{"employeeNumber"})
}

func TestDefaultAttributeReleasePolicyMatchesNameFormat(t *testing.T) {
	testCases := []struct {
		name     string
		have     saml.RequestedAttribute
		expected bool
	}{
		{"SameFormat", requested(mailAttributeName, uriAttrNameFormat), true},
		{"OmittedFormat", requested(mailAttributeName, ""), true},
		{"UnspecifiedFormat", requested(mailAttributeName, unspecifiedAttrNameFormat), true},
		{"OtherFormat", requested(mailAttributeName, basicAttrNameFormat), false},
		{"NameDiffersInCase", requested(strings.ToUpper(mailAttributeName), uriAttrNameFormat), false},
		{"CustomAttributeAnyFmt", requested("employeeNumber", uriAttrNameFormat), true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			req := attributeReleaseRequest(t, test, "", service(0, nil, tc.have))

			attributes := releasedAttributes(t, req, attributeReleaseSession())
			if tc.expected {
				assert.Equal(t, attributeNames(attributes), []string{tc.have.Name})
			} else {
				assert.Len(t, attributes, 0)
			}
		})
	}
}

func TestDefaultAttributeReleasePolicyIgnoresFriendlyName(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	byFriendlyName := requested("urn:example:mail", uriAttrNameFormat)
	byFriendlyName.FriendlyName = "mail"
	req := attributeReleaseRequest(t, test, "", service(0, nil, byFriendlyName))
	assert.Len(t, releasedAttributes(t, req, attributeReleaseSession()), 0)
}

func TestDefaultAttributeReleasePolicyReleasesRequestedValues(t *testing.T) {
	t.Run("MatchingValue", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(affiliationAttributeName, uriAttrNameFormat, "Administrators", "Nobody")))
		attributes := releasedAttributes(t, req, attributeReleaseSession())
		require.Len(t, attributes, 1)
		assert.Equal(t, attributes[0].Values, []saml.AttributeValue{{Type: "xs:string", Value: "Administrators"}})
	})

	t.Run("NoMatchingValue", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(affiliationAttributeName, uriAttrNameFormat, "Nobody")))
		assert.Len(t, releasedAttributes(t, req, attributeReleaseSession()), 0)
	})
}

func TestDefaultAttributeReleasePolicyReleasesRequestedNameIDValues(t *testing.T) {
	candidate := saml.NameID{Format: string(saml.PersistentNameIDFormat), NameQualifier: "https://idp.example.com", Value: "alice"}
	testCases := []struct {
		name     string
		have     saml.NameID
		expected bool
	}{
		{"SameNameID", candidate, true},
		{"DifferentContent", saml.NameID{Format: candidate.Format, NameQualifier: candidate.NameQualifier, Value: "mallory"}, false},
		{"DifferentQualifier", saml.NameID{Format: candidate.Format, NameQualifier: "https://other.example.com", Value: "alice"}, false},
		{"DifferentFormat", saml.NameID{Format: string(saml.TransientNameIDFormat), NameQualifier: candidate.NameQualifier, Value: "alice"}, false},
		{"DifferentSPProvidedID", saml.NameID{Format: candidate.Format, NameQualifier: candidate.NameQualifier, SPProvidedID: "a", Value: "alice"}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			wanted := requested("urn:oid:1.3.6.1.4.1.5923.1.1.1.10", uriAttrNameFormat)
			wanted.Values = []saml.AttributeValue{{NameID: &tc.have}}
			req := attributeReleaseRequest(t, test, "", service(0, nil, wanted))

			session := attributeReleaseSession()
			nameID := candidate
			session.CustomAttributes = append(session.CustomAttributes, saml.Attribute{
				Name:       "urn:oid:1.3.6.1.4.1.5923.1.1.1.10",
				NameFormat: uriAttrNameFormat,
				Values:     []saml.AttributeValue{{NameID: &nameID}},
			})

			attributes := releasedAttributes(t, req, session)
			if tc.expected {
				require.Len(t, attributes, 1)
				assert.Equal(t, attributes[0].Values, []saml.AttributeValue{{NameID: &candidate}})
			} else {
				assert.Len(t, attributes, 0)
			}
		})
	}
}

func TestDefaultAssertionMakerCopiesCustomAttributes(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().AttributeReleasePolicy = attributeReleasePolicyFunc(func(_ AttributeReleaseRequest, _ *saml.Session, candidates []saml.Attribute) ([]saml.Attribute, error) {
		for i := range candidates {
			for j := range candidates[i].Values {
				candidates[i].Values[j].Value = "changed"
				if candidates[i].Values[j].NameID != nil {
					candidates[i].Values[j].NameID.Value = "changed"
				}
			}
		}

		return candidates, nil
	})
	req := attributeReleaseRequest(t, test, "")

	session := attributeReleaseSession()
	session.CustomAttributes = append(session.CustomAttributes, saml.Attribute{
		Name:   "urn:oid:1.3.6.1.4.1.5923.1.1.1.10",
		Values: []saml.AttributeValue{{NameID: &saml.NameID{Value: "alice"}}},
	})
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, session))
	assert.Equal(t, session.CustomAttributes[0].Values[0].Value, "42")
	assert.Equal(t, session.CustomAttributes[2].Values[0].NameID.Value, "alice")
}

func TestDefaultAssertionMakerCopiesCustomAttributeAttrs(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().AttributeReleasePolicy = attributeReleasePolicyFunc(func(_ AttributeReleaseRequest, _ *saml.Session, candidates []saml.Attribute) ([]saml.Attribute, error) {
		for i := range candidates {
			for j := range candidates[i].Attrs {
				candidates[i].Attrs[j].Value = "changed"
			}
		}

		return candidates, nil
	})
	req := attributeReleaseRequest(t, test, "")

	session := attributeReleaseSession()
	session.CustomAttributes = append(session.CustomAttributes, saml.NewX500Attribute("2.5.4.3", "cn", "alice"))
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, session))
	assert.Equal(t, session.CustomAttributes[len(session.CustomAttributes)-1].Attrs, []xml.Attr{x500EncodingAttr()})
}

func TestDefaultAssertionMakerReleasesEmailUnderRequestedName(t *testing.T) {
	testCases := []struct {
		name          string
		haveRequested saml.RequestedAttribute
		haveValue     string
	}{
		{"Basic", requested("email", basicAttrNameFormat), "alice@example.com"},
		{"OmittedFormat", requested("Email", ""), "alice@example.com"},
		{"Unspecified", requested("EmailAddress", unspecifiedAttrNameFormat), "alice@example.com"},
		{"MixedCase", requested("First_Name", basicAttrNameFormat), "Alice"},
		{"CommonName", requested("FullName", basicAttrNameFormat), "Alice Smith"},
		{"Surname", requested("lastName", basicAttrNameFormat), "Smith"},
		{"User", requested("UserID", basicAttrNameFormat), "alice"},
		{"URIFormat", requested("email", uriAttrNameFormat), ""},
		{"UnknownAttribute", requested("shoe_size", basicAttrNameFormat), ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			req := attributeReleaseRequest(t, test, "", service(0, nil, tc.haveRequested))

			attributes := releasedAttributes(t, req, attributeReleaseSession())
			if tc.haveValue == "" {
				assert.Len(t, attributes, 0)
				return
			}

			assert.Equal(t, attributes, []saml.Attribute{{
				Name:       tc.haveRequested.Name,
				NameFormat: tc.haveRequested.NameFormat,
				Values:     []saml.AttributeValue{{Type: "xs:string", Value: tc.haveValue}},
			}})
		})
	}
}

func TestDefaultAssertionMakerOmitsEmptyRequestedNameAttributes(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req := attributeReleaseRequest(t, test, "", service(0, nil,
		requested("email", basicAttrNameFormat),
		requested("first_name", basicAttrNameFormat),
		requested("uid", basicAttrNameFormat),
	))
	attributes := releasedAttributes(t, req, &saml.Session{ID: "s", NameID: "alice", UserName: "alice"})
	assert.Equal(t, attributeNames(attributes), []string{"uid"})
}

func TestDefaultAssertionMakerReleasesRequestedNameOnce(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req := attributeReleaseRequest(t, test, "", service(0, nil,
		requested("email", basicAttrNameFormat),
		requested("email", basicAttrNameFormat),
	))
	assert.Len(t, releasedAttributes(t, req, attributeReleaseSession()), 1)
}

func TestAttributeConsumingServiceDefault(t *testing.T) {
	yes, no := true, false
	testCases := []struct {
		name     string
		have     []saml.AttributeConsumingService
		expected int
	}{
		{"OnlyService", []saml.AttributeConsumingService{service(4, nil)}, 4},
		{"IsDefaultTrue", []saml.AttributeConsumingService{service(1, nil), service(2, &yes)}, 2},
		{"SkipsIsDefaultFalse", []saml.AttributeConsumingService{service(1, &no), service(2, nil)}, 2},
		{"FirstWhenAllAreNot", []saml.AttributeConsumingService{service(1, &no), service(2, &no)}, 1},
		{"TrueBeforeOmitted", []saml.AttributeConsumingService{service(1, nil), service(2, &no), service(3, &yes)}, 3},
		{"FirstOfSeveralIsDefaults", []saml.AttributeConsumingService{service(1, &no), service(2, nil), service(3, nil)}, 2},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			got := attributeReleaseRequest(t, test, "", tc.have...).AttributeConsumingService()
			require.NotNil(t, got)
			assert.Equal(t, got.Index, tc.expected)
		})
	}

	t.Run("None", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		assert.True(t, attributeReleaseRequest(t, test, "").AttributeConsumingService() == nil)
	})

	t.Run("NoSPSSODescriptor", func(t *testing.T) {
		assert.True(t, (&AuthnRequest{}).AttributeConsumingService() == nil)
	})
}

func TestAttributeConsumingServiceIndex(t *testing.T) {
	yes := true
	services := []saml.AttributeConsumingService{
		service(1, &yes, requested(mailAttributeName, uriAttrNameFormat)),
		service(2, nil, requested(uidAttributeName, uriAttrNameFormat)),
	}

	testCases := []struct {
		name     string
		have     string
		expected []string
	}{
		{"NoIndex", "", []string{mailAttributeName}},
		{"DefaultIndex", "1", []string{mailAttributeName}},
		{"OtherIndex", "2", []string{uidAttributeName}},
		{"LeadingZero", "02", []string{uidAttributeName}},
		{"UnknownIndex", "3", nil},
		{"InvalidIndex", "two", nil},
		{"NegativeIndex", "-1", nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			req := attributeReleaseRequest(t, test, tc.have, services...)

			attributes := releasedAttributes(t, req, attributeReleaseSession())
			if tc.expected == nil {
				assert.Len(t, attributes, 0)
				assert.Nil(t, req.AttributeConsumingService())

				return
			}

			assert.Equal(t, attributeNames(attributes), tc.expected)
		})
	}
}

func TestDefaultAssertionMakerUsesConfiguredAttributeReleasePolicy(t *testing.T) {
	t.Run("ReceivesEveryCandidate", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)

		var candidates []saml.Attribute

		test.Config().AttributeReleasePolicy = attributeReleasePolicyFunc(func(_ AttributeReleaseRequest, _ *saml.Session, c []saml.Attribute) ([]saml.Attribute, error) {
			candidates = c
			return c, nil
		})
		req := attributeReleaseRequest(t, test, "")
		attributes := releasedAttributes(t, req, attributeReleaseSession())
		assert.Equal(t, attributeNames(candidates), []string{
			uidAttributeName,
			mailAttributeName,
			"urn:oid:1.3.6.1.4.1.5923.1.1.1.6",
			"urn:oid:2.5.4.4",
			"urn:oid:2.5.4.42",
			"urn:oid:2.5.4.3",
			"urn:oid:1.3.6.1.4.1.5923.1.1.1.9",
			"employeeNumber",
			"urn:oid:2.5.4.20",
			affiliationAttributeName,
			"urn:oasis:names:tc:SAML:attribute:subject-id",
		})
		assert.Equal(t, attributes, candidates)
	})

	t.Run("ReleasesNothing", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().AttributeReleasePolicy = attributeReleasePolicyFunc(func(AttributeReleaseRequest, *saml.Session, []saml.Attribute) ([]saml.Attribute, error) {
			return nil, nil
		})
		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(mailAttributeName, uriAttrNameFormat)))
		assert.Len(t, releasedAttributes(t, req, attributeReleaseSession()), 0)
	})

	t.Run("Refuses", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().AttributeReleasePolicy = attributeReleasePolicyFunc(func(AttributeReleaseRequest, *saml.Session, []saml.Attribute) ([]saml.Attribute, error) {
			return nil, errors.New("refused")
		})
		req := attributeReleaseRequest(t, test, "")
		assert.ErrorContains(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, attributeReleaseSession()), "refused")
	})
}

func TestServeSSOReleasesAttributesOfRequestedService(t *testing.T) {
	yes := true
	test := NewIdentityProviderTest(t, applyKey)
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			if serviceProviderID != spConfig(&test.SP).MetadataURL.String() {
				return nil, os.ErrNotExist
			}

			metadata := test.SP.Metadata(context.Background())
			metadata.SPSSODescriptors[0].AttributeConsumingServices = []saml.AttributeConsumingService{
				service(1, &yes, requested(mailAttributeName, uriAttrNameFormat)),
				service(2, nil, requested(uidAttributeName, uriAttrNameFormat)),
			}

			return metadata, nil
		},
	}
	session := attributeReleaseSession()
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session { return session },
	}

	var released []saml.Attribute

	test.Config().AttributeReleasePolicy = attributeReleasePolicyFunc(func(req AttributeReleaseRequest, session *saml.Session, candidates []saml.Attribute) ([]saml.Attribute, error) {
		var err error

		assert.NotNil(t, req.AuthnRequest)
		assert.Nil(t, req.Query)
		assert.Len(t, req.Requested, 0)
		assert.Equal(t, req.ServiceProviderMetadata.EntityID, spConfig(&test.SP).MetadataURL.String())
		assert.NotNil(t, req.HTTPRequest)

		released, err = DefaultAttributeReleasePolicy{}.ReleaseAttributes(samlcore.RequestContext(req.HTTPRequest), req, session, candidates)

		return released, err
	})

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/saml/sso", saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	request.AttributeConsumingServiceIndex = "2"
	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
	r := httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	test.IDP.ServeSSO(w, r)
	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())
	_, response := postedResponse(t, w.Body.String())
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	assert.Equal(t, attributeNames(released), []string{uidAttributeName})
}

func TestDefaultAssertionMakerReleasesX500CustomAttribute(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req := attributeReleaseRequest(t, test, "", service(0, nil, requested("urn:oid:2.5.4.20", uriAttrNameFormat)))

	attributes := releasedAttributes(t, req, attributeReleaseSession())
	require.Len(t, attributes, 1)
	assert.Equal(t, attributes[0], saml.NewX500Attribute("2.5.4.20", "telephoneNumber", "+1 555 0100"))
}

func TestSessionAttributesStateX500Encoding(t *testing.T) {
	directory := map[string]string{
		"uid":                        "urn:oid:0.9.2342.19200300.100.1.1",
		"mail":                       "urn:oid:0.9.2342.19200300.100.1.3",
		"eduPersonPrincipalName":     "urn:oid:1.3.6.1.4.1.5923.1.1.1.6",
		"sn":                         "urn:oid:2.5.4.4",
		"givenName":                  "urn:oid:2.5.4.42",
		"cn":                         "urn:oid:2.5.4.3",
		"displayName":                "urn:oid:2.16.840.1.113730.3.1.241",
		"eduPersonScopedAffiliation": "urn:oid:1.3.6.1.4.1.5923.1.1.1.9",
		"eduPersonAffiliation":       "urn:oid:1.3.6.1.4.1.5923.1.1.1.1",
	}

	attributes := sessionAttributes(fullAttributeSession())
	assert.Equal(t, friendlyNames([]saml.AttributeStatement{{Attributes: attributes}}), []string{
		"uid", "mail", "eduPersonPrincipalName", "sn", "givenName", "cn", "displayName", "eduPersonScopedAffiliation",
		"", "telephoneNumber", "eduPersonAffiliation",
	})

	seen := 0

	for _, attribute := range attributes {
		name, ok := directory[attribute.FriendlyName]
		if !ok {
			continue
		}

		seen++

		assert.Equal(t, attribute.Name, name)
		assert.Equal(t, attribute.NameFormat, saml.AttributeNameFormatURI)
		assert.Equal(t, attribute.Attrs, []xml.Attr{x500EncodingAttr()}, "attribute %s", attribute.FriendlyName)
		require.NotEmpty(t, attribute.Values)

		for _, value := range attribute.Values {
			assert.Equal(t, value.Type, "xs:string")
		}
	}

	assert.Equal(t, seen, len(directory))
}

func TestOnlyDirectoryAttributesStateX500Encoding(t *testing.T) {
	assert.Nil(t, subjectIdentifierAttribute(saml.SubjectIDAttributeName, "alice@example.com").Attrs)
	assert.Nil(t, subjectIdentifierAttribute(saml.PairwiseIDAttributeName, "alice@example.com").Attrs)

	email := service(0, nil, requested("email", basicAttrNameFormat))
	named := requestedNameAttributes(&email, fullAttributeSession())
	require.Len(t, named, 1)
	assert.Nil(t, named[0].Attrs)

	custom := saml.Attribute{Name: "urn:oid:2.5.4.20", NameFormat: uriAttrNameFormat, Values: []saml.AttributeValue{{Type: "xs:string", Value: "+1 555 0100"}}}
	attributes := sessionAttributes(&saml.Session{CustomAttributes: []saml.Attribute{custom}})
	require.Len(t, attributes, 1)
	assert.Equal(t, attributes[0], custom)
	assert.Nil(t, attributes[0].Attrs)
}

func TestAssertionElementBindsX500Prefix(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().AttributeReleasePolicy = releaseEveryAttribute
	req := attributeReleaseRequest(t, test, "")
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, fullAttributeSession()))

	el, err := req.Assertion.Element()
	require.NoError(t, err)

	doc := etree.NewDocument()
	doc.SetRoot(el)
	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	var back saml.Assertion

	require.NoError(t, xml.Unmarshal(buf, &back))
	require.Len(t, back.AttributeStatements, 1)
	assertX500Encoded(t, back.AttributeStatements[0].Attributes, 10)
	assertAttributeElementsBindX500(t, el)
}

func TestServeSSOSignedAssertionKeepsX500Encoding(t *testing.T) {
	test := issuanceTestIDP(t)
	test.Config().AttributeReleasePolicy = releaseEveryAttribute
	issuanceMetadata(test, issuanceUnencrypted)

	session := fullAttributeSession()
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session { return session },
	}

	responseEl, _, _ := issuanceSSO(t, test)

	assertionEl, err := samlcore.FindChild(responseEl, samlcore.SamlAssertionNS, "Assertion")
	require.NoError(t, err)
	require.True(t, assertionEl != nil, "the assertion is not sent in plaintext")

	verified, err := sigverify.VerifyEnveloped(assertionEl, sigverify.CertificateKeys([]*x509.Certificate{mustParseCertificate(golden.Get(t, "keys/idp_cert.pem"))}), anySignaturePolicy)
	require.NoError(t, err)
	assertAttributeElementsBindX500(t, verified)

	assertion := &saml.Assertion{}
	require.NoError(t, samlcore.UnmarshalElement(verified, assertion))
	require.Len(t, assertion.AttributeStatements, 1)
	assertX500Encoded(t, assertion.AttributeStatements[0].Attributes, 10)
}

type attributeReleasePolicyFunc func(AttributeReleaseRequest, *saml.Session, []saml.Attribute) ([]saml.Attribute, error)

func (f attributeReleasePolicyFunc) ReleaseAttributes(_ context.Context, req AttributeReleaseRequest, session *saml.Session, candidates []saml.Attribute) ([]saml.Attribute, error) {
	return f(req, session, candidates)
}

func attributeReleaseSession() *saml.Session {
	return &saml.Session{
		ID:                     "f00df00df00d",
		NameID:                 "alice",
		NameIDFormat:           string(saml.EmailAddressNameIDFormat),
		UserName:               "alice",
		UserEmail:              "alice@example.com",
		UserCommonName:         "Alice Smith",
		UserSurname:            "Smith",
		UserGivenName:          "Alice",
		UserScopedAffiliation:  "member@example.com",
		EduPersonPrincipalName: "alice@example.com",
		SubjectID:              "alice@example.com",
		Groups:                 []string{"Users", "Administrators"},
		CustomAttributes: []saml.Attribute{{
			Name:   "employeeNumber",
			Values: []saml.AttributeValue{{Type: "xs:string", Value: "42"}},
		}, saml.NewX500Attribute("2.5.4.20", "telephoneNumber", "+1 555 0100")},
	}
}

func attributeReleaseRequest(t *testing.T, test *IdentityProviderTest, index string, services ...saml.AttributeConsumingService) *AuthnRequest {
	t.Helper()

	metadata := test.SP.Metadata(context.Background())
	metadata.SPSSODescriptors[0].AttributeConsumingServices = services
	req := &AuthnRequest{
		IDP:                     &test.IDP,
		Now:                     testNow(),
		serviceProviderMetadata: metadata,
		spSSODescriptor:         &metadata.SPSSODescriptors[0],
		acsEndpoint:             &metadata.SPSSODescriptors[0].AssertionConsumerServices[0],
		Request:                 saml.AuthnRequest{ID: "id-1", AttributeConsumingServiceIndex: index},
	}
	req.HTTPRequest, _ = http.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", nil)

	return req
}

func requested(name, nameFormat string, values ...string) saml.RequestedAttribute {
	attribute := saml.RequestedAttribute{Name: name, NameFormat: nameFormat}
	for _, value := range values {
		attribute.Values = append(attribute.Values, saml.AttributeValue{Type: "xs:string", Value: value})
	}

	return attribute
}

func service(index int, isDefault *bool, attributes ...saml.RequestedAttribute) saml.AttributeConsumingService {
	return saml.AttributeConsumingService{
		Index:               index,
		IsDefault:           isDefault,
		ServiceNames:        []saml.LocalizedName{{Lang: "en", Value: "service"}},
		RequestedAttributes: attributes,
	}
}

func releasedAttributes(t *testing.T, req *AuthnRequest, session *saml.Session) []saml.Attribute {
	t.Helper()
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(samlcore.RequestContext(req.HTTPRequest), req, session))

	switch len(req.Assertion.AttributeStatements) {
	case 0:
		return nil
	case 1:
		require.True(t, len(req.Assertion.AttributeStatements[0].Attributes) != 0, "empty AttributeStatement")
		return req.Assertion.AttributeStatements[0].Attributes
	default:
		require.Failf(t, "too many AttributeStatements", "expected at most one AttributeStatement, got %d", len(req.Assertion.AttributeStatements))
		return nil
	}
}

func attributeNames(attributes []saml.Attribute) []string {
	names := make([]string, 0, len(attributes))
	for _, attribute := range attributes {
		names = append(names, attribute.Name)
	}

	return names
}

func fullAttributeSession() *saml.Session {
	session := attributeReleaseSession()
	session.UserDisplayName = "Alice Smith"

	return session
}

func assertX500Encoded(t *testing.T, attributes []saml.Attribute, least int) {
	t.Helper()

	n := 0

	for _, attribute := range attributes {
		if strings.HasPrefix(attribute.Name, "urn:oid:") {
			n++

			assert.Equal(t, attribute.Attrs, []xml.Attr{x500EncodingAttr()}, "attribute %s", attribute.FriendlyName)
		}
	}

	assert.GreaterOrEqual(t, n, least)
}

func assertAttributeElementsBindX500(t *testing.T, el *etree.Element) {
	t.Helper()

	attributes := el.FindElements("//Attribute")
	require.NotEmpty(t, attributes)

	for _, attribute := range attributes {
		if !strings.HasPrefix(attribute.SelectAttrValue("Name", ""), "urn:oid:") {
			continue
		}

		encoding := attribute.SelectAttr("x500:Encoding")
		require.True(t, encoding != nil, "no x500:Encoding on %s", attribute.SelectAttrValue("Name", ""))
		assert.Equal(t, encoding.Value, saml.X500EncodingLDAP)
		assert.Equal(t, attribute.SelectAttrValue("xmlns:x500", ""), saml.X500AttributeNamespace)
	}
}
