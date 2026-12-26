// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/internal/xmlutil"
	"authelia.com/provider/saml/samlsp"
)

func TestServeQueryRejects(t *testing.T) {
	mutated := func(mutate func(*queryFixture, *etree.Element)) func(*testing.T, *queryFixture, queryService) *http.Request {
		return func(t *testing.T, f *queryFixture, service queryService) *http.Request {
			message := service.message(f)
			mutate(f, message)

			return queryPost(t, service.url, signQueryElement(t, &f.test.SP, message))
		}
	}

	testCases := []struct {
		name                        string
		have                        func(*testing.T, *queryFixture, queryService) *http.Request
		expectedTop, expectedSecond string
		expectedNoInResponseTo      bool
	}{
		{
			name: "Unsigned",
			have: func(t *testing.T, f *queryFixture, service queryService) *http.Request {
				return queryPost(t, service.url, service.message(f))
			},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name: "SignedByAnotherKey",
			have: func(t *testing.T, f *queryFixture, service queryService) *http.Request {
				other := *cloneSP(&f.test.SP)
				spConfig(&other).Key, spConfig(&other).Certificate = propagationServiceProviderKey(t)

				return queryPost(t, service.url, signQueryElement(t, &other, service.message(f)))
			},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name: "SignatureOverAlteredContent",
			have: func(t *testing.T, f *queryFixture, service queryService) *http.Request {
				signed := signQueryElement(t, &f.test.SP, service.message(f))
				signed.CreateAttr("Consent", "urn:oasis:names:tc:SAML:2.0:consent:obtained")

				return queryPost(t, service.url, signed)
			},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name: "UnknownServiceProvider",
			have: mutated(func(_ *queryFixture, message *etree.Element) {
				message.FindElement("./Issuer").SetText(queryTestUnknownIssuerID)
			}),
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name: "ServiceProviderLookupFails",
			have: func(t *testing.T, f *queryFixture, service queryService) *http.Request {
				f.providerErr = errors.New("storage unavailable")

				return queryPost(t, service.url, signQueryElement(t, &f.test.SP, service.message(f)))
			},
			expectedTop: saml.StatusResponder,
		},
		{
			name: "NoIssuer",
			have: mutated(func(_ *queryFixture, message *etree.Element) {
				message.RemoveChild(message.FindElement("./Issuer"))
			}),
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name: "InvalidID",
			have: mutated(func(_ *queryFixture, message *etree.Element) {
				message.CreateAttr("ID", "1 not an NCName")
			}),
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied, expectedNoInResponseTo: true,
		},
		{
			name: "AnotherDestination",
			have: mutated(func(_ *queryFixture, message *etree.Element) {
				message.CreateAttr("Destination", "https://idp.example.com/saml/sso")
			}),
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name: "VersionTooLow",
			have: mutated(func(_ *queryFixture, message *etree.Element) {
				message.CreateAttr("Version", "1.1")
			}),
			expectedTop: saml.StatusVersionMismatch, expectedSecond: saml.StatusRequestVersionTooLow,
		},
		{
			name: "VersionTooHigh",
			have: mutated(func(_ *queryFixture, message *etree.Element) {
				message.CreateAttr("Version", "3.0")
			}),
			expectedTop: saml.StatusVersionMismatch, expectedSecond: saml.StatusRequestVersionTooHigh,
		},
		{
			name: "Expired",
			have: mutated(func(_ *queryFixture, message *etree.Element) {
				message.CreateAttr("IssueInstant", testNow().Add(-saml.DefaultMaxIssueDelay-timeutil.DefaultMaxClockSkew).Format(timeutil.TimeFormat))
			}),
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name: "IssuedInTheFuture",
			have: mutated(func(_ *queryFixture, message *etree.Element) {
				message.CreateAttr("IssueInstant", testNow().Add(timeutil.DefaultMaxClockSkew+time.Second).Format(timeutil.TimeFormat))
			}),
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name: "AnotherMessage",
			have: func(t *testing.T, f *queryFixture, service queryService) *http.Request {
				request, err := f.test.SP.MakeLogoutRequest(context.Background(), service.url, "alice")
				require.NoError(t, err)

				el := request.Element()
				el.CreateAttr("ID", service.message(f).SelectAttrValue("ID", ""))

				return queryPost(t, service.url, el)
			},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestUnsupported,
		},
	}

	for _, service := range queryServices {
		for _, tc := range testCases {
			t.Run(service.name+"/"+tc.name, func(t *testing.T) {
				f := newQueryFixture(t)
				f.requestAttributes(requested(mailAttributeName, uriAttrNameFormat))
				f.store.assertions = map[string]*StoredAssertion{
					queryTestStoredAssertionID: {ServiceProvider: spConfig(&f.test.SP).MetadataURL.String(), Assertion: etree.NewElement("saml:Assertion")},
				}

				response := f.answer(t, f.serve(service, tc.have(t, f, service)))
				id := f.lastID

				assertQueryStatus(t, response, tc.expectedTop, tc.expectedSecond)
				assert.Equal(t, response.Response.Destination, "")
				require.NotNil(t, response.Response.Issuer)
				assert.Equal(t, response.Response.Issuer.Value, f.test.Config().MetadataURL.String())

				if tc.expectedNoInResponseTo {
					assert.Equal(t, response.Response.InResponseTo, "")
				} else {
					assert.Equal(t, response.Response.InResponseTo, id)
				}

				assert.Len(t, f.provider.nameIDs, 0, "the session provider must not be asked")
				assert.Len(t, f.store.gets, 0, "the assertion store must not be asked")
				assert.Len(t, f.store.saved, 0)
			})
		}
	}
}

func TestServeQuerySOAPErrors(t *testing.T) {
	for _, service := range queryServices {
		t.Run(service.name+"/NotAPOST", func(t *testing.T) {
			f := newQueryFixture(t)

			w := f.serve(service, httptest.NewRequest(http.MethodGet, service.url, nil))
			assert.Equal(t, w.Code, http.StatusMethodNotAllowed)
			assert.Equal(t, w.Header().Get("Allow"), http.MethodPost)
		})

		t.Run(service.name+"/NotTextXML", func(t *testing.T) {
			f := newQueryFixture(t)

			r := queryPost(t, service.url, signQueryElement(t, &f.test.SP, service.message(f)))
			r.Header.Set("Content-Type", "application/soap+xml")

			assert.Equal(t, soapFaultCode(t, f.serve(service, r)), "soapenv:Client")
		})

		t.Run(service.name+"/NotAnEnvelope", func(t *testing.T) {
			f := newQueryFixture(t)

			doc := etree.NewDocument()
			doc.SetRoot(signQueryElement(t, &f.test.SP, service.message(f)))
			body, err := doc.WriteToBytes()
			require.NoError(t, err)

			r := httptest.NewRequest(http.MethodPost, service.url, bytes.NewReader(body))
			r.Header.Set("Content-Type", "text/xml")

			assert.Equal(t, soapFaultCode(t, f.serve(service, r)), "soapenv:Client")
		})

		t.Run(service.name+"/TooLarge", func(t *testing.T) {
			f := newQueryFixture(t)

			message := service.message(f)
			message.CreateAttr("Consent", strings.Repeat("a", samlcore.SoapMaxMessageSize))

			r := queryPost(t, service.url, signQueryElement(t, &f.test.SP, message))

			assert.Equal(t, soapFaultCode(t, f.serve(service, r)), "soapenv:Client")
		})

		t.Run(service.name+"/HeaderThatMustBeUnderstood", func(t *testing.T) {
			f := newQueryFixture(t)

			doc, envelope := xmlutil.NewSOAPEnvelope()
			header := envelope.CreateElement("soapenv:Header").CreateElement("x:Unknown")
			header.CreateAttr("xmlns:x", "urn:example:unknown")
			header.CreateAttr("soapenv:mustUnderstand", "1")
			envelope.CreateElement("soapenv:Body").AddChild(signQueryElement(t, &f.test.SP, service.message(f)))

			body, err := doc.WriteToBytes()
			require.NoError(t, err)

			r := httptest.NewRequest(http.MethodPost, service.url, bytes.NewReader(body))
			r.Header.Set("Content-Type", "text/xml")

			assert.Equal(t, soapFaultCode(t, f.serve(service, r)), "soapenv:MustUnderstand")
		})

		t.Run(service.name+"/CannotSignTheResponse", func(t *testing.T) {
			f := newQueryFixture(t)
			f.test.Config().SigningKeys[0].Signer = nil

			r := queryPost(t, service.url, service.message(f))

			assert.Equal(t, soapFaultCode(t, f.serve(service, r)), "soapenv:Server")
		})
	}
}

func TestServeQueryLogsNoUnverifiedContent(t *testing.T) {
	const marker = "SECRET-MARKER"

	for _, service := range queryServices {
		t.Run(service.name, func(t *testing.T) {
			f := newQueryFixture(t)

			message := service.message(f)
			message.CreateAttr("ID", "id-"+marker)
			message.FindElement("./Issuer").SetText("https://" + marker + ".example.com")

			for _, el := range message.FindElements(".//NameID") {
				el.SetText(marker)
			}

			for _, el := range message.FindElements(".//AssertionIDRef") {
				el.SetText(marker)
			}

			observer := &saml.RecordingObserver{}
			f.test.Config().Observer = observer

			response := f.answer(t, f.serve(service, queryPost(t, service.url, message)))
			assertQueryStatus(t, response, saml.StatusRequester, saml.StatusRequestDenied)

			events := observer.Events()
			require.Len(t, events, 1)

			event := events[0]
			assert.Equal(t, event.Outcome, saml.OutcomeFailure)
			assert.False(t, event.Verified)
			assert.Equal(t, event.ServiceProvider, "https://"+marker+".example.com")
			assert.Equal(t, event.RequestID, "id-"+marker)
			assert.True(t, errors.Is(event.Err, saml.ErrUnknownServiceProvider))

			event.ServiceProvider, event.RequestID = "", ""
			assert.False(t, strings.Contains(fmt.Sprintf("%+v", event), marker), "event: %+v", event)
		})
	}
}

func TestServeQueryDestinationOptional(t *testing.T) {
	for _, service := range queryServices {
		t.Run(service.name, func(t *testing.T) {
			f := newQueryFixture(t)

			message := service.message(f)
			message.RemoveAttr("Destination")

			response := f.query(t, service, message)
			assertQueryStatus(t, response, saml.StatusSuccess, "")
			assert.Equal(t, response.Response.InResponseTo, message.SelectAttrValue("ID", ""))
		})
	}
}

func TestServeAttributeQuery(t *testing.T) {
	f := newQueryFixture(t)
	f.requestAttributes(requested(mailAttributeName, uriAttrNameFormat), requested(uidAttributeName, uriAttrNameFormat))

	query := f.attributeQuery()

	response := f.queryAttributes(t, query)
	assertQueryStatus(t, response, saml.StatusSuccess, "")
	assert.Equal(t, response.Response.InResponseTo, query.ID)
	assert.Equal(t, response.Response.Destination, "")
	assert.Equal(t, response.Response.Version, "2.0")
	require.NotNil(t, response.Response.Issuer)
	assert.Equal(t, response.Response.Issuer.Value, f.test.Config().MetadataURL.String())
	assert.Equal(t, response.Response.Issuer.Format, "urn:oasis:names:tc:SAML:2.0:nameid-format:entity")

	require.Len(t, response.Assertions, 1)
	assert.Equal(t, response.Encrypted, 1, "the service provider has an encryption key")

	assertion := response.Assertions[0]
	f.assertQueryAssertion(t, assertion, query.Subject)
	assert.Len(t, assertion.AuthnStatements, 0)
	require.Len(t, assertion.AttributeStatements, 1)
	assert.Equal(t, attributeNames(assertion.AttributeStatements[0].Attributes), []string{uidAttributeName, mailAttributeName})

	assert.Equal(t, f.provider.nameIDs, []saml.NameID{*query.Subject.NameID})
	assert.Equal(t, f.provider.serviceProviders, []string{spConfig(&f.test.SP).MetadataURL.String()})

	require.Equal(t, f.store.saved, []string{assertion.ID})

	saved := f.store.assertions[assertion.ID]
	assert.Equal(t, saved.ServiceProvider, spConfig(&f.test.SP).MetadataURL.String())
	assert.True(t, saved.NotOnOrAfter.Equal(assertion.Conditions.NotOnOrAfter.Time))
	assert.Equal(t, saved.Assertion.Tag, "Assertion")
	assert.True(t, saved.Encrypted, "it was sent encrypted")

	_, err := sigverify.VerifyEnveloped(saved.Assertion, sigverify.CertificateKeys([]*x509.Certificate{f.test.Certificate}), anySignaturePolicy)
	assert.NoError(t, err)
}

func TestServeAttributeQueryNarrows(t *testing.T) {
	everything := []saml.RequestedAttribute{
		requested(mailAttributeName, uriAttrNameFormat),
		requested(uidAttributeName, uriAttrNameFormat),
		requested(affiliationAttributeName, uriAttrNameFormat),
	}

	testCases := []struct {
		name        string
		haveCeiling []saml.RequestedAttribute
		haveQuery   []saml.Attribute
		expected    map[string][]string
	}{
		{
			name:        "NoAttributesNamedAsksForAllThatAreAllowed",
			haveCeiling: everything,
			expected:    map[string][]string{uidAttributeName: {"alice"}, mailAttributeName: {"alice@example.com"}, affiliationAttributeName: {"Users", "Administrators"}},
		},
		{
			name:        "ByName",
			haveCeiling: everything,
			haveQuery:   []saml.Attribute{{Name: mailAttributeName, NameFormat: uriAttrNameFormat}},
			expected:    map[string][]string{mailAttributeName: {"alice@example.com"}},
		},
		{
			name:        "AMissingNameFormatIsUnspecifiedWhichMatchesAny",
			haveCeiling: everything,
			haveQuery:   []saml.Attribute{{Name: mailAttributeName}},
			expected:    map[string][]string{mailAttributeName: {"alice@example.com"}},
		},
		{
			name:        "AnotherNameFormat",
			haveCeiling: everything,
			haveQuery:   []saml.Attribute{{Name: mailAttributeName, NameFormat: basicAttrNameFormat}},
		},
		{
			name:        "TheFriendlyNameDoesNotNameAnAttribute",
			haveCeiling: everything,
			haveQuery:   []saml.Attribute{{Name: "mail", FriendlyName: "mail"}},
		},
		{
			name:        "ByValue",
			haveCeiling: everything,
			haveQuery:   []saml.Attribute{{Name: affiliationAttributeName, NameFormat: uriAttrNameFormat, Values: []saml.AttributeValue{{Type: "xs:string", Value: "Administrators"}, {Type: "xs:string", Value: "Auditors"}}}},
			expected:    map[string][]string{affiliationAttributeName: {"Administrators"}},
		},
		{
			name:        "ByAValueThePrincipalDoesNotHave",
			haveCeiling: everything,
			haveQuery:   []saml.Attribute{{Name: affiliationAttributeName, NameFormat: uriAttrNameFormat, Values: []saml.AttributeValue{{Type: "xs:string", Value: "Auditors"}}}},
		},
		{
			name:        "AnAttributeThatSingleSignOnWouldNotState",
			haveCeiling: []saml.RequestedAttribute{requested(mailAttributeName, uriAttrNameFormat)},
			haveQuery:   []saml.Attribute{{Name: queryTestSurnameAttribute, NameFormat: uriAttrNameFormat}},
		},
		{
			name:        "OnlyThePartThatSingleSignOnWouldState",
			haveCeiling: []saml.RequestedAttribute{requested(mailAttributeName, uriAttrNameFormat), requested(affiliationAttributeName, uriAttrNameFormat, "Users")},
			haveQuery:   []saml.Attribute{{Name: affiliationAttributeName, NameFormat: uriAttrNameFormat}, {Name: queryTestSurnameAttribute, NameFormat: uriAttrNameFormat}},
			expected:    map[string][]string{affiliationAttributeName: {"Users"}},
		},
		{
			name:        "AValueThatSingleSignOnWouldNotState",
			haveCeiling: []saml.RequestedAttribute{requested(affiliationAttributeName, uriAttrNameFormat, "Users")},
			haveQuery:   []saml.Attribute{{Name: affiliationAttributeName, NameFormat: uriAttrNameFormat, Values: []saml.AttributeValue{{Type: "xs:string", Value: "Administrators"}}}},
		},
		{
			name:        "AnAttributeUnderTheNameTheServiceProviderChose",
			haveCeiling: []saml.RequestedAttribute{requested("email", basicAttrNameFormat)},
			haveQuery:   []saml.Attribute{{Name: "email", NameFormat: basicAttrNameFormat}},
			expected:    map[string][]string{"email": {"alice@example.com"}},
		},
		{
			name: "NothingWithoutAnAttributeConsumingService",
		},
		{
			name:      "NothingNamedWithoutAnAttributeConsumingService",
			haveQuery: []saml.Attribute{{Name: mailAttributeName, NameFormat: uriAttrNameFormat}},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newQueryFixture(t)

			if tc.haveCeiling != nil {
				f.requestAttributes(tc.haveCeiling...)
			}

			response := f.queryAttributes(t, f.attributeQuery(tc.haveQuery...))
			assertQueryStatus(t, response, saml.StatusSuccess, "")

			if len(tc.expected) == 0 {
				assert.Len(t, response.Assertions, 0)
				assert.Len(t, f.store.saved, 0)

				return
			}

			require.Len(t, response.Assertions, 1)
			require.Len(t, response.Assertions[0].AttributeStatements, 1)

			released := map[string][]string{}
			for _, attribute := range response.Assertions[0].AttributeStatements[0].Attributes {
				released[attribute.Name] = queryAttributeValues(attribute)
			}

			assert.Equal(t, released, tc.expected)
		})
	}
}

func TestServeAttributeQueryUsesDefaultAttributeConsumingService(t *testing.T) {
	yes := true

	f := newQueryFixture(t)
	f.metadata = func(metadata *saml.EntityDescriptor) {
		metadata.SPSSODescriptors[0].AttributeConsumingServices = []saml.AttributeConsumingService{
			service(1, nil, requested(mailAttributeName, uriAttrNameFormat)),
			service(2, &yes, requested(uidAttributeName, uriAttrNameFormat)),
		}
	}

	response := f.queryAttributes(t, f.attributeQuery())
	assertQueryStatus(t, response, saml.StatusSuccess, "")
	require.Len(t, response.Assertions, 1)
	assert.Equal(t, attributeNames(response.Assertions[0].AttributeStatements[0].Attributes), []string{uidAttributeName})
}

func TestServeAttributeQueryAttributeReleasePolicy(t *testing.T) {
	queried := saml.Attribute{Name: affiliationAttributeName, NameFormat: uriAttrNameFormat, Values: []saml.AttributeValue{{Type: "xs:string", Value: "Users"}}}

	t.Run("GetsTheQueryItsAttributesAndTheCeiling", func(t *testing.T) {
		f := newQueryFixture(t)
		f.requestAttributes(requested(mailAttributeName, uriAttrNameFormat))

		var (
			got        AttributeReleaseRequest
			candidates []saml.Attribute
		)

		f.test.Config().AttributeReleasePolicy = attributeReleasePolicyFunc(func(req AttributeReleaseRequest, session *saml.Session, c []saml.Attribute) ([]saml.Attribute, error) {
			got, candidates = req, c

			assert.True(t, session == f.provider.subject)

			return c, nil
		})

		response := f.queryAttributes(t, f.attributeQuery(queried))
		assertQueryStatus(t, response, saml.StatusSuccess, "")

		require.True(t, got.Query != nil && got.Query.AttributeQuery != nil)
		assert.Nil(t, got.AuthnRequest)
		assert.NotNil(t, got.HTTPRequest)
		assert.Equal(t, got.ServiceProviderMetadata.EntityID, spConfig(&f.test.SP).MetadataURL.String())
		require.NotNil(t, got.Ceiling)
		assert.Equal(t, got.Ceiling.RequestedAttributes[0].Name, mailAttributeName)
		require.Len(t, got.Requested, 1)
		assert.Equal(t, got.Requested[0].Name, affiliationAttributeName)

		assert.Contains(t, attributeNames(candidates), mailAttributeName)
		assert.Contains(t, attributeNames(candidates), saml.SubjectIDAttributeName)
		assert.Equal(t, queryAttributeValues(*attributeNamed(candidates, affiliationAttributeName)), []string{"Users", "Administrators"})
		require.Len(t, response.Assertions, 1)
		assert.Equal(t, queryAttributeValues(response.Assertions[0].AttributeStatements[0].Attributes[0]), []string{"Users"})
	})

	t.Run("CannotReleaseWhatTheQueryDoesNotName", func(t *testing.T) {
		f := newQueryFixture(t)
		f.test.Config().AttributeReleasePolicy = attributeReleasePolicyFunc(func(AttributeReleaseRequest, *saml.Session, []saml.Attribute) ([]saml.Attribute, error) {
			return []saml.Attribute{
				{Name: mailAttributeName, NameFormat: uriAttrNameFormat, Values: []saml.AttributeValue{{Type: "xs:string", Value: "alice@example.com"}}},
				{Name: affiliationAttributeName, NameFormat: uriAttrNameFormat, Values: []saml.AttributeValue{{Type: "xs:string", Value: "Users"}, {Type: "xs:string", Value: "Administrators"}}},
			}, nil
		})

		response := f.queryAttributes(t, f.attributeQuery(queried))
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		require.Len(t, response.Assertions, 1)

		attributes := response.Assertions[0].AttributeStatements[0].Attributes
		require.Len(t, attributes, 1)
		assert.Equal(t, attributes[0].Name, affiliationAttributeName)
		assert.Equal(t, queryAttributeValues(attributes[0]), []string{"Users"})
	})

	t.Run("Refuses", func(t *testing.T) {
		f := newQueryFixture(t)
		f.test.Config().AttributeReleasePolicy = attributeReleasePolicyFunc(func(AttributeReleaseRequest, *saml.Session, []saml.Attribute) ([]saml.Attribute, error) {
			return nil, errors.New("policy store unavailable")
		})

		assertQueryStatus(t, f.queryAttributes(t, f.attributeQuery()), saml.StatusResponder, "")
	})
}

func TestServeAttributeQueryPrincipal(t *testing.T) {
	t.Run("Unknown", func(t *testing.T) {
		f := newQueryFixture(t)
		f.requestAttributes(requested(mailAttributeName, uriAttrNameFormat))
		f.provider.subject = nil

		response := f.queryAttributes(t, f.attributeQuery())
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		assert.Len(t, response.Assertions, 0)
		assert.Equal(t, response.Encrypted, 0)
	})

	t.Run("LookupFails", func(t *testing.T) {
		f := newQueryFixture(t)
		f.requestAttributes(requested(mailAttributeName, uriAttrNameFormat))
		f.provider.subjectErr = errors.New("directory unavailable")

		response := f.queryAttributes(t, f.attributeQuery())
		assertQueryStatus(t, response, saml.StatusResponder, "")
		assert.Contains(t, f.log.String(), "directory unavailable")
	})

	t.Run("NoQuerySessionProvider", func(t *testing.T) {
		f := newQueryFixture(t)
		useSessionProvider(&f.test.IDP, &f.provider.mockSessionProvider)

		assertQueryStatus(t, f.queryAttributes(t, f.attributeQuery()), saml.StatusResponder, saml.StatusRequestUnsupported)
	})
}

func TestServeQuerySubject(t *testing.T) {
	for _, service := range queryServices[:2] {
		for _, tc := range querySubjectCases {
			t.Run(service.name+"/"+tc.name, func(t *testing.T) {
				f := newQueryFixture(t)
				f.requestAttributes(requested(mailAttributeName, uriAttrNameFormat))

				if tc.setup != nil {
					tc.setup(f)
				}

				message := service.message(f)
				tc.mutate(f, message)

				response := f.query(t, service, message)
				assertQueryStatus(t, response, tc.top, tc.second)

				if tc.top != saml.StatusSuccess {
					assert.Len(t, f.provider.nameIDs, 0, "the session provider must not be asked")

					return
				}

				queried := &saml.Subject{}
				require.NoError(t, samlcore.UnmarshalElement(message.FindElement("./Subject"), queried))

				require.Len(t, response.Assertions, 1)
				f.assertQueryAssertion(t, response.Assertions[0], queried)
				assert.Equal(t, f.provider.nameIDs, []saml.NameID{*queried.NameID})
			})
		}
	}
}

func TestServeQueryAffiliationLookupFails(t *testing.T) {
	f := newQueryFixture(t)

	lookup := f.test.Store().ServiceProviderProvider

	f.test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(ctx context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			if serviceProviderID == queryTestAffiliationID {
				return nil, errors.New("storage unavailable")
			}

			return lookup.GetServiceProvider(ctx, serviceProviderID)
		},
	}

	query := f.attributeQuery()
	query.Subject.NameID.SPNameQualifier = queryTestAffiliationID

	assertQueryStatus(t, f.queryAttributes(t, query), saml.StatusResponder, "")
	assert.Len(t, f.provider.nameIDs, 0)
}

func TestServeAttributeQueryInvalidAttributes(t *testing.T) {
	testCases := []struct {
		name string
		have []saml.Attribute
	}{
		{name: "NoName", have: []saml.Attribute{{NameFormat: uriAttrNameFormat}}},
		{name: "NamedTwice", have: []saml.Attribute{{Name: mailAttributeName, NameFormat: uriAttrNameFormat}, {Name: mailAttributeName, NameFormat: uriAttrNameFormat}}},
		{name: "TwiceWhereAMissingFormatIsUnspecified", have: []saml.Attribute{{Name: mailAttributeName}, {Name: mailAttributeName, NameFormat: unspecifiedAttrNameFormat}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newQueryFixture(t)
			f.requestAttributes(requested(mailAttributeName, uriAttrNameFormat))

			assertQueryStatus(t, f.queryAttributes(t, f.attributeQuery(tc.have...)), saml.StatusRequester, saml.StatusInvalidAttrNameOrValue)
			assert.Len(t, f.provider.nameIDs, 0)
		})
	}

	t.Run("TheSameNameInTwoFormatsIsTwoAttributes", func(t *testing.T) {
		f := newQueryFixture(t)
		f.requestAttributes(requested(mailAttributeName, uriAttrNameFormat))

		response := f.queryAttributes(t, f.attributeQuery(
			saml.Attribute{Name: mailAttributeName, NameFormat: uriAttrNameFormat},
			saml.Attribute{Name: mailAttributeName, NameFormat: basicAttrNameFormat},
		))
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		assert.Len(t, response.Assertions, 1)
	})
}

func TestServeQueryEncryption(t *testing.T) {
	t.Run("SignedAndNotEncryptedWithoutAnEncryptionKey", func(t *testing.T) {
		f := newQueryFixture(t)
		f.metadata = func(metadata *saml.EntityDescriptor) {
			descriptor := &metadata.SPSSODescriptors[0]
			descriptor.AttributeConsumingServices = []saml.AttributeConsumingService{service(1, nil, requested(mailAttributeName, uriAttrNameFormat))}

			signing := descriptor.KeyDescriptors[:0]
			for _, keyDescriptor := range descriptor.KeyDescriptors {
				if keyDescriptor.Use == "signing" {
					signing = append(signing, keyDescriptor)
				}
			}

			descriptor.KeyDescriptors = signing
		}

		response := f.queryAttributes(t, f.attributeQuery())
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		require.Len(t, response.Assertions, 1)
		assert.Equal(t, response.Encrypted, 0)
	})

	t.Run("NeverInPlaintextWhenTheEncryptionCertificateIsRefused", func(t *testing.T) {
		for _, service := range queryServices {
			t.Run(service.name, func(t *testing.T) {
				f := newQueryFixture(t)
				f.requestAttributes(requested(mailAttributeName, uriAttrNameFormat))
				f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())

				f.test.Config().EncryptionKeyEnforcer = nil

				response := f.query(t, service, service.message(f))
				assertQueryStatus(t, response, saml.StatusResponder, "")
			})
		}
	})

	t.Run("TheEnforcerGetsTheServiceProvider", func(t *testing.T) {
		f := newQueryFixture(t)
		f.requestAttributes(requested(mailAttributeName, uriAttrNameFormat))

		var entityID string

		f.test.Config().EncryptionKeyEnforcer = encryptionKeyEnforcerFunc(func(req *AuthnRequest, key ServiceProviderEncryptionKey) error {
			entityID = req.serviceProviderMetadata.EntityID

			assert.NotNil(t, req.HTTPRequest)
			assert.True(t, req.Now.Equal(testNow()))
			assert.True(t, key.Certificate.Equal(f.test.SPCertificate))

			return nil
		})

		assertQueryStatus(t, f.queryAttributes(t, f.attributeQuery()), saml.StatusSuccess, "")
		assert.Equal(t, entityID, spConfig(&f.test.SP).MetadataURL.String())
	})
}

func TestServeAuthnQuery(t *testing.T) {
	f := newQueryFixture(t)

	query := f.authnQuery()

	response := f.queryAuthn(t, query)
	assertQueryStatus(t, response, saml.StatusSuccess, "")
	assert.Equal(t, response.Response.InResponseTo, query.ID)
	assert.Equal(t, response.Response.Destination, "")
	require.Len(t, response.Assertions, 1)
	assert.Equal(t, response.Encrypted, 1)

	assertion := response.Assertions[0]
	f.assertQueryAssertion(t, assertion, query.Subject)
	assert.Len(t, assertion.AttributeStatements, 0)
	require.Len(t, assertion.AuthnStatements, 2)

	one, two := assertion.AuthnStatements[0], assertion.AuthnStatements[1]
	assert.Equal(t, one.SessionIndex, "index-one")
	assert.True(t, one.AuthnInstant.Equal(testNow().Add(-time.Hour)))
	require.NotNil(t, one.AuthnContext.AuthnContextClassRef)
	assert.Equal(t, one.AuthnContext.AuthnContextClassRef.Value, transportClass)
	assert.True(t, one.SubjectLocality == nil, "the address of the service provider is not that of the principal")

	assert.Equal(t, two.SessionIndex, "index-two")
	assert.True(t, two.AuthnInstant.Equal(testNow().Add(-time.Minute)))
	require.NotNil(t, two.AuthnContext.AuthnContextClassRef)
	assert.Equal(t, two.AuthnContext.AuthnContextClassRef.Value, strongClass)
	require.NotNil(t, two.SubjectLocality)
	assert.Equal(t, two.SubjectLocality.Address, "192.0.2.7")

	assert.Equal(t, f.provider.nameIDs, []saml.NameID{*query.Subject.NameID})
	assert.Equal(t, f.provider.serviceProviders, []string{spConfig(&f.test.SP).MetadataURL.String()})
	assert.Equal(t, f.store.saved, []string{assertion.ID})
}

func TestServeAuthnQueryFilters(t *testing.T) {
	ranked := saml.DefaultAuthnContextEnforcer{Strength: map[string]int{weakClass: 1, transportClass: 2, strongClass: 3}}

	testCases := []struct {
		name             string
		haveSessionIndex string
		haveRequested    *saml.RequestedAuthnContext
		haveEnforcer     saml.AuthnContextEnforcer
		expected         []string
	}{
		{name: "SessionIndex", haveSessionIndex: "index-two", expected: []string{"index-two"}},
		{name: "UnknownSessionIndex", haveSessionIndex: "index-three"},
		{name: "ExactClass", haveRequested: &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}}, expected: []string{"index-two"}},
		{name: "TheDefaultClass", haveRequested: &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{transportClass}}, expected: []string{"index-one"}},
		{name: "EitherClassInAnyOrder", haveRequested: &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass, transportClass}}, expected: []string{"index-one", "index-two"}},
		{name: "NoSessionOfTheClass", haveRequested: &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{weakClass}}},
		{name: "Declaration", haveRequested: &saml.RequestedAuthnContext{AuthnContextDeclRefs: []string{testDeclRef}}},
		{
			name:          "MinimumWithTheConfiguredEnforcer",
			haveRequested: &saml.RequestedAuthnContext{Comparison: saml.AuthnContextComparisonMinimum, AuthnContextClassRefs: []string{weakClass}},
			haveEnforcer:  ranked,
			expected:      []string{"index-one", "index-two"},
		},
		{
			name:          "BetterWithTheConfiguredEnforcer",
			haveRequested: &saml.RequestedAuthnContext{Comparison: saml.AuthnContextComparisonBetter, AuthnContextClassRefs: []string{transportClass}},
			haveEnforcer:  ranked,
			expected:      []string{"index-two"},
		},
		{
			name:             "SessionIndexAndClassOfDifferentSessions",
			haveSessionIndex: "index-one",
			haveRequested:    &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newQueryFixture(t)
			f.test.Config().AuthnContextEnforcer = tc.haveEnforcer

			query := f.authnQuery()
			query.SessionIndex = tc.haveSessionIndex
			query.RequestedAuthnContext = tc.haveRequested

			response := f.queryAuthn(t, query)
			assertQueryStatus(t, response, saml.StatusSuccess, "")

			if len(tc.expected) == 0 {
				assert.Len(t, response.Assertions, 0)

				return
			}

			require.Len(t, response.Assertions, 1)

			var indexes []string
			for _, statement := range response.Assertions[0].AuthnStatements {
				indexes = append(indexes, statement.SessionIndex)
			}

			assert.Equal(t, indexes, tc.expected)
		})
	}
}

func TestServeAuthnQueryDeclRef(t *testing.T) {
	f := newQueryFixture(t)
	f.provider.sessions[1].AuthnContextDeclRef = testDeclRef
	f.provider.sessions[1].AuthenticatingAuthorities = []string{upstreamAuthority}

	query := f.authnQuery()
	query.RequestedAuthnContext = &saml.RequestedAuthnContext{AuthnContextDeclRefs: []string{testDeclRef}}

	response := f.queryAuthn(t, query)
	assertQueryStatus(t, response, saml.StatusSuccess, "")
	require.Len(t, response.Assertions, 1)
	require.Len(t, response.Assertions[0].AuthnStatements, 1)

	statement := response.Assertions[0].AuthnStatements[0]
	assert.Equal(t, statement.SessionIndex, "index-two")
	assert.Equal(t, statement.AuthnContext, saml.AuthnContext{
		AuthnContextClassRef:      &saml.AuthnContextClassRef{Value: strongClass},
		AuthnContextDeclRef:       &saml.AuthnContextDeclRef{Value: testDeclRef},
		AuthenticatingAuthorities: []string{upstreamAuthority},
	})
}

func TestServeAuthnQueryPrincipal(t *testing.T) {
	t.Run("NoSession", func(t *testing.T) {
		f := newQueryFixture(t)
		f.provider.sessions = nil

		response := f.queryAuthn(t, f.authnQuery())
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		assert.Len(t, response.Assertions, 0)
		assert.Len(t, f.store.saved, 0)
	})

	t.Run("LookupFails", func(t *testing.T) {
		f := newQueryFixture(t)
		f.provider.sessionsErr = errors.New("session store unavailable")

		assertQueryStatus(t, f.queryAuthn(t, f.authnQuery()), saml.StatusResponder, "")
	})

	t.Run("NoQuerySessionProvider", func(t *testing.T) {
		f := newQueryFixture(t)
		useSessionProvider(&f.test.IDP, &f.provider.mockSessionProvider)

		assertQueryStatus(t, f.queryAuthn(t, f.authnQuery()), saml.StatusResponder, saml.StatusRequestUnsupported)
	})
}

func TestServeAssertionIDRequest(t *testing.T) {
	f := newQueryFixture(t)
	stored := f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())

	before := elementString(t, stored)

	request := f.assertionIDRequest(queryTestStoredAssertionID)

	response := f.requestAssertions(t, request)
	assertQueryStatus(t, response, saml.StatusSuccess, "")
	assert.Equal(t, response.Response.InResponseTo, request.ID)
	assert.Equal(t, response.Response.Destination, "")
	require.Len(t, response.Assertions, 1)
	assert.Equal(t, response.Encrypted, 1, "it is encrypted again for the service provider")
	assert.Equal(t, response.Assertions[0].ID, queryTestStoredAssertionID)
	assert.Equal(t, elementString(t, response.AssertionEls[0]), before, "it is returned as it was signed")

	assert.Equal(t, f.store.gets, []string{queryTestStoredAssertionID})
	assert.Len(t, f.store.saved, 0, "an assertion that is fetched is not issued again")
	assert.Equal(t, elementString(t, stored), before, "the stored assertion is not modified")
	assert.Nil(t, stored.Parent())
	assert.Len(t, f.provider.nameIDs, 0)
}

func TestServeAssertionIDRequestSelects(t *testing.T) {
	testCases := []struct {
		name           string
		haveRefs       []string
		haveSetup      func(*queryFixture)
		expectedFound  []string
		expectedTop    string
		expectedSecond string
	}{
		{name: "Unknown", haveRefs: []string{"id-unknown"}, expectedTop: saml.StatusSuccess},
		{name: "IssuedToAnotherServiceProvider", haveRefs: []string{"id-other"}, expectedTop: saml.StatusSuccess},
		{name: "KnownAndUnknown", haveRefs: []string{"id-unknown", queryTestStoredAssertionID, "id-other"}, expectedFound: []string{queryTestStoredAssertionID}, expectedTop: saml.StatusSuccess},
		{name: "Several", haveRefs: []string{"id-second", queryTestStoredAssertionID}, expectedFound: []string{"id-second", queryTestStoredAssertionID}, expectedTop: saml.StatusSuccess},
		{name: "NamedTwice", haveRefs: []string{queryTestStoredAssertionID, queryTestStoredAssertionID}, expectedFound: []string{queryTestStoredAssertionID}, expectedTop: saml.StatusSuccess},
		{name: "WhitespaceAroundTheReference", haveRefs: []string{"\n  " + queryTestStoredAssertionID + "\n"}, expectedFound: []string{queryTestStoredAssertionID}, expectedTop: saml.StatusSuccess},
		{name: "EmptyReference", haveRefs: []string{""}, expectedTop: saml.StatusSuccess},
		{name: "NoReference", expectedTop: saml.StatusRequester},
		{
			name:     "TheStoreReturnsAnotherAssertion",
			haveRefs: []string{"id-alias"},
			haveSetup: func(f *queryFixture) {
				f.store.assertions["id-alias"] = f.store.assertions[queryTestStoredAssertionID]
			},
			expectedTop: saml.StatusSuccess,
		},
		{
			name:     "TheStoreReturnsSomethingThatIsNotAnAssertion",
			haveRefs: []string{"id-response"},
			haveSetup: func(f *queryFixture) {
				el := etree.NewElement("samlp:Response")
				el.CreateAttr("xmlns:samlp", xmlutil.SAMLProtocolNS)
				el.CreateAttr("ID", "id-response")
				f.store.assertions["id-response"] = &StoredAssertion{ServiceProvider: spConfig(&f.test.SP).MetadataURL.String(), Assertion: el}
			},
			expectedTop: saml.StatusSuccess,
		},
		{
			name:        "TheStoreFails",
			haveRefs:    []string{queryTestStoredAssertionID},
			haveSetup:   func(f *queryFixture) { f.store.getErr = errors.New("storage unavailable") },
			expectedTop: saml.StatusResponder,
		},
		{
			name:        "NoAssertionStore",
			haveRefs:    []string{queryTestStoredAssertionID},
			haveSetup:   func(f *queryFixture) { f.test.Store().AssertionStore = nil },
			expectedTop: saml.StatusResponder, expectedSecond: saml.StatusRequestUnsupported,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newQueryFixture(t)
			f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())
			f.storeAssertion(t, "id-second", spConfig(&f.test.SP).MetadataURL.String())
			f.storeAssertion(t, "id-other", queryTestOtherProviderID)

			if tc.haveSetup != nil {
				tc.haveSetup(f)
			}

			response := f.requestAssertions(t, f.assertionIDRequest(tc.haveRefs...))
			assertQueryStatus(t, response, tc.expectedTop, tc.expectedSecond)

			var found []string
			for _, assertion := range response.Assertions {
				found = append(found, assertion.ID)
			}

			assert.Equal(t, found, tc.expectedFound)
		})
	}
}

func TestServeAssertionIDRequestKeepsEncryption(t *testing.T) {
	noEncryption := func(f *queryFixture) {
		encryption := saml.NoAssertionEncryption
		f.test.Config().IssuancePolicy = DefaultIssuancePolicy{ServiceProviders: map[string]ServiceProviderIssuance{
			spConfig(&f.test.SP).MetadataURL.String(): {AssertionEncryption: &encryption},
		}}
	}

	noKey := func(f *queryFixture) {
		f.metadata = func(metadata *saml.EntityDescriptor) {
			descriptor := &metadata.SPSSODescriptors[0]

			signing := descriptor.KeyDescriptors[:0]
			for _, keyDescriptor := range descriptor.KeyDescriptors {
				if keyDescriptor.Use == "signing" {
					signing = append(signing, keyDescriptor)
				}
			}

			descriptor.KeyDescriptors = signing
		}
	}

	testCases := []struct {
		name              string
		haveSent          bool
		haveSetup         []func(*queryFixture)
		expectedTop       string
		expectedEncrypted int
	}{
		{name: "SentInPlaintextNowNoAssertionEncryption", haveSetup: []func(*queryFixture){noEncryption}, expectedTop: saml.StatusSuccess},
		{name: "SentEncryptedNowNoAssertionEncryption", haveSent: true, haveSetup: []func(*queryFixture){noEncryption}, expectedTop: saml.StatusSuccess, expectedEncrypted: 1},
		{name: "SentInPlaintextNowWithoutAKey", haveSetup: []func(*queryFixture){noKey}, expectedTop: saml.StatusSuccess},
		{name: "SentEncryptedNowWithoutAKey", haveSent: true, haveSetup: []func(*queryFixture){noKey}, expectedTop: saml.StatusResponder},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newQueryFixture(t)
			f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())
			f.store.assertions[queryTestStoredAssertionID].Encrypted = tc.haveSent

			for _, setup := range tc.haveSetup {
				setup(f)
			}

			response := f.requestAssertions(t, f.assertionIDRequest(queryTestStoredAssertionID))
			assertQueryStatus(t, response, tc.expectedTop, "")

			if tc.expectedTop == saml.StatusSuccess {
				require.Len(t, response.Assertions, 1)
				assert.Equal(t, tc.expectedEncrypted, response.Encrypted)
			}
		})
	}
}

func TestServeAssertionIDRequestTooMany(t *testing.T) {
	refs := make([]string, 0, maxAssertionIDRefs+1)
	for i := range maxAssertionIDRefs + 1 {
		refs = append(refs, "id-"+strings.Repeat("a", i+1))
	}

	f := newQueryFixture(t)

	assertQueryStatus(t, f.requestAssertions(t, f.assertionIDRequest(refs...)), saml.StatusResponder, saml.StatusTooManyResponses)
	assert.Len(t, f.store.gets, 0)

	f = newQueryFixture(t)

	assertQueryStatus(t, f.requestAssertions(t, f.assertionIDRequest(refs[:maxAssertionIDRefs]...)), saml.StatusSuccess, "")
	assert.Len(t, f.store.gets, maxAssertionIDRefs)
}

func TestServeAssertionIDRequestReturnsQueryAssertion(t *testing.T) {
	f := newQueryFixture(t)
	f.requestAttributes(requested(mailAttributeName, uriAttrNameFormat))

	issued := f.queryAttributes(t, f.attributeQuery())
	require.Len(t, issued.Assertions, 1)

	fetched := f.requestAssertions(t, f.assertionIDRequest(issued.Assertions[0].ID))
	assertQueryStatus(t, fetched, saml.StatusSuccess, "")
	require.Len(t, fetched.Assertions, 1)
	assert.Equal(t, elementString(t, fetched.AssertionEls[0]), elementString(t, issued.AssertionEls[0]))
}

func TestAssertionStoreSaveFailureDoesNotFailTheRequest(t *testing.T) {
	f := newQueryFixture(t)
	f.requestAttributes(requested(mailAttributeName, uriAttrNameFormat))
	f.store.saveErr = errors.New("storage unavailable")

	response := f.queryAttributes(t, f.attributeQuery())
	assertQueryStatus(t, response, saml.StatusSuccess, "")
	assert.Len(t, response.Assertions, 1)
	assert.Contains(t, f.log.String(), "failed to save assertion: storage unavailable")
}

func TestServeSSOSavesAssertion(t *testing.T) {
	f := newQueryFixture(t)
	f.provider.GetSessionFunc = func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session {
		return &saml.Session{ID: "session-one", Index: "index-one", NameID: "alice", UserName: "alice"}
	}

	request, err := f.test.SP.MakeAuthenticationRequest(context.Background(), f.test.Config().SSOURL.String(), saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
	r := httptest.NewRequest(http.MethodPost, f.test.Config().SSOURL.String(), strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	f.test.IDP.ServeSSO(w, r)
	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	posted, response := postedResponse(t, w.Body.String())
	require.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)

	assertionEl, err := spDecryptElement(context.Background(), &f.test.SP, posted.FindElement("//EncryptedAssertion"))
	require.NoError(t, err)

	id := assertionEl.SelectAttrValue("ID", "")
	require.Equal(t, f.store.saved, []string{id})

	saved := f.store.assertions[id]
	assert.Equal(t, saved.ServiceProvider, spConfig(&f.test.SP).MetadataURL.String())
	assert.True(t, saved.NotOnOrAfter.Equal(testNow().Add(saml.DefaultMaxIssueDelay)))
	assert.Equal(t, elementString(t, saved.Assertion), elementString(t, assertionEl))
	assert.True(t, saved.Encrypted, "it was sent encrypted")

	fetched := f.requestAssertions(t, f.assertionIDRequest(id))
	assertQueryStatus(t, fetched, saml.StatusSuccess, "")
	require.Len(t, fetched.Assertions, 1)
	assert.Equal(t, elementString(t, fetched.AssertionEls[0]), elementString(t, assertionEl))
}

func TestQueryMetadata(t *testing.T) {
	soap := func(location string) []saml.Endpoint {
		return []saml.Endpoint{{Binding: saml.SOAPBinding, Location: location}}
	}

	t.Run("NothingWithoutTheURLs", func(t *testing.T) {
		f := newQueryFixture(t)
		f.test.Config().AttributeServiceURL, f.test.Config().AuthnQueryServiceURL, f.test.Config().AssertionIDRequestServiceURL = url.URL{}, url.URL{}, url.URL{}

		metadata := f.test.IDP.Metadata(context.Background())
		assert.Len(t, metadata.AttributeAuthorityDescriptors, 0)
		assert.Len(t, metadata.AuthnAuthorityDescriptors, 0)
		assert.Len(t, metadata.IDPSSODescriptors[0].AssertionIDRequestServices, 0)
	})

	t.Run("NothingWithoutTheInterfaces", func(t *testing.T) {
		f := newQueryFixture(t)
		useSessionProvider(&f.test.IDP, &f.provider.mockSessionProvider)
		f.test.Store().AssertionStore = nil

		metadata := f.test.IDP.Metadata(context.Background())
		assert.Len(t, metadata.AttributeAuthorityDescriptors, 0)
		assert.Len(t, metadata.AuthnAuthorityDescriptors, 0)
		assert.Len(t, metadata.IDPSSODescriptors[0].AssertionIDRequestServices, 0)
	})

	t.Run("Everything", func(t *testing.T) {
		f := newQueryFixture(t)
		f.test.Config().NameIDProvider = DefaultNameIDProvider{Formats: []string{string(saml.PersistentNameIDFormat), string(saml.TransientNameIDFormat)}}

		metadata := f.test.IDP.Metadata(context.Background())
		formats := []saml.NameIDFormat{saml.PersistentNameIDFormat, saml.TransientNameIDFormat}

		assert.Equal(t, metadata.IDPSSODescriptors[0].AssertionIDRequestServices, soap(assertionIDRequestTestURL))

		require.Len(t, metadata.AttributeAuthorityDescriptors, 1)

		attributes := metadata.AttributeAuthorityDescriptors[0]
		assert.Equal(t, attributes.ProtocolSupportEnumeration, "urn:oasis:names:tc:SAML:2.0:protocol")
		assert.Equal(t, attributes.AttributeServices, soap(attributeServiceTestURL))
		assert.Equal(t, attributes.AssertionIDRequestServices, soap(assertionIDRequestTestURL))
		assert.Equal(t, attributes.NameIDFormats, formats)
		assert.Equal(t, []string{"signing", "encryption"}, keyDescriptorUses(attributes.KeyDescriptors))
		assert.Equal(t, metadata.IDPSSODescriptors[0].KeyDescriptors, attributes.KeyDescriptors)

		require.Len(t, metadata.AuthnAuthorityDescriptors, 1)

		authn := metadata.AuthnAuthorityDescriptors[0]
		assert.Equal(t, authn.ProtocolSupportEnumeration, "urn:oasis:names:tc:SAML:2.0:protocol")
		assert.Equal(t, authn.AuthnQueryServices, soap(authnQueryServiceTestURL))
		assert.Equal(t, authn.AssertionIDRequestServices, soap(assertionIDRequestTestURL))
		assert.Equal(t, authn.NameIDFormats, formats)
		assert.Equal(t, metadata.IDPSSODescriptors[0].KeyDescriptors, authn.KeyDescriptors)
	})

	t.Run("QueriesWithoutAnAssertionStore", func(t *testing.T) {
		f := newQueryFixture(t)
		f.test.Store().AssertionStore = nil

		metadata := f.test.IDP.Metadata(context.Background())
		require.Len(t, metadata.AttributeAuthorityDescriptors, 1)
		require.Len(t, metadata.AuthnAuthorityDescriptors, 1)
		assert.Len(t, metadata.AttributeAuthorityDescriptors[0].AssertionIDRequestServices, 0)
		assert.Len(t, metadata.AuthnAuthorityDescriptors[0].AssertionIDRequestServices, 0)
		assert.Len(t, metadata.IDPSSODescriptors[0].AssertionIDRequestServices, 0)
	})

	t.Run("AnAssertionStoreWithoutQueries", func(t *testing.T) {
		f := newQueryFixture(t)
		useSessionProvider(&f.test.IDP, &f.provider.mockSessionProvider)

		metadata := f.test.IDP.Metadata(context.Background())
		assert.Len(t, metadata.AttributeAuthorityDescriptors, 0)
		assert.Len(t, metadata.AuthnAuthorityDescriptors, 0)
		assert.Equal(t, metadata.IDPSSODescriptors[0].AssertionIDRequestServices, soap(assertionIDRequestTestURL))
	})

	t.Run("OneQueryService", func(t *testing.T) {
		f := newQueryFixture(t)
		f.test.Config().AuthnQueryServiceURL = url.URL{}

		metadata := f.test.IDP.Metadata(context.Background())
		assert.Len(t, metadata.AttributeAuthorityDescriptors, 1)
		assert.Len(t, metadata.AuthnAuthorityDescriptors, 0)
	})

	t.Run("ItIsValidMetadataThatParsesBack", func(t *testing.T) {
		f := newQueryFixture(t)

		w := httptest.NewRecorder()
		f.test.IDP.ServeMetadata(w, httptest.NewRequest(http.MethodGet, f.test.Config().MetadataURL.String(), nil))

		require.NoError(t, xmlrv.Validate(w.Body.Bytes()))

		parsed := &saml.EntityDescriptor{}
		require.NoError(t, xml.Unmarshal(w.Body.Bytes(), parsed))
		require.Len(t, parsed.AttributeAuthorityDescriptors, 1)
		assert.Equal(t, parsed.AttributeAuthorityDescriptors[0].AttributeServices, soap(attributeServiceTestURL))
		require.Len(t, parsed.AuthnAuthorityDescriptors, 1)
		assert.Equal(t, parsed.AuthnAuthorityDescriptors[0].AuthnQueryServices, soap(authnQueryServiceTestURL))
		assert.Equal(t, parsed.IDPSSODescriptors[0].AssertionIDRequestServices, soap(assertionIDRequestTestURL))
	})
}

func TestHandlerServesQueries(t *testing.T) {
	f := newQueryFixture(t)
	f.requestAttributes(requested(mailAttributeName, uriAttrNameFormat))
	f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())

	handler := f.test.IDP.Handler(context.Background())

	for _, service := range queryServices {
		t.Run(service.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, queryPost(t, service.url, signQueryElement(t, &f.test.SP, service.message(f))))

			response := f.answer(t, w)
			assertQueryStatus(t, response, saml.StatusSuccess, "")
			assert.Len(t, response.Assertions, 1)
		})

		for _, other := range queryServices {
			if other.name == service.name {
				continue
			}

			t.Run(service.name+"/Refuses/"+other.name, func(t *testing.T) {
				message := other.message(f)
				message.CreateAttr("Destination", service.url)

				w := httptest.NewRecorder()
				handler.ServeHTTP(w, queryPost(t, service.url, signQueryElement(t, &f.test.SP, message)))

				assertQueryStatus(t, f.answer(t, w), saml.StatusRequester, saml.StatusRequestUnsupported)
			})
		}
	}

	t.Run("NotServedWithoutTheURLs", func(t *testing.T) {
		f := newQueryFixture(t)
		f.test.Config().AttributeServiceURL, f.test.Config().AuthnQueryServiceURL, f.test.Config().AssertionIDRequestServiceURL = url.URL{}, url.URL{}, url.URL{}

		handler := f.test.IDP.Handler(context.Background())

		for _, service := range queryServices {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, queryPost(t, service.url, service.message(f)))
			assert.Equal(t, w.Code, http.StatusNotFound)
		}
	})
}

func TestServeQueryRefusesReplay(t *testing.T) {
	for i, service := range queryServices {
		t.Run(service.name, func(t *testing.T) {
			f := newQueryFixture(t)

			store := newRecordingReplayStore()
			f.test.Store().ReplayStore = store

			issued := testNow().Add(-10 * time.Second)
			message := service.message(f)
			message.CreateAttr("IssueInstant", issued.Format(timeutil.TimeFormat))

			assertQueryStatus(t, f.answer(t, f.serve(service, queryPost(t, service.url, message))), saml.StatusRequester, saml.StatusRequestDenied)
			assert.Equal(t, store.calls(), 0)

			assertQueryStatus(t, f.query(t, service, message), saml.StatusSuccess, "")
			require.Equal(t, store.calls(), 1)
			assert.True(t, store.expiries[0].Equal(issued.Add(saml.DefaultMaxIssueDelay+2*timeutil.DefaultMaxClockSkew)))

			assertQueryStatus(t, f.query(t, service, message), saml.StatusRequester, saml.StatusRequestDenied)
			assert.Contains(t, f.log.String(), "is a replay")

			assertQueryStatus(t, f.query(t, service, service.message(f)), saml.StatusSuccess, "")

			other := (i + 1) % len(queryServices)
			reused := queryServices[other].message(f)
			reused.CreateAttr("ID", message.SelectAttrValue("ID", ""))
			assertQueryStatus(t, f.query(t, queryServices[other], reused), saml.StatusSuccess, "")

			store.err = errors.New("store down")
			response := f.query(t, service, service.message(f))
			assertQueryStatus(t, response, saml.StatusResponder, "")
			assert.Len(t, response.Assertions, 0)
		})
	}
}

func TestEncryptedAssertionKeepsX500Encoding(t *testing.T) {
	f := newQueryFixture(t)
	f.provider.subject = fullAttributeSession()
	f.test.Config().AttributeReleasePolicy = releaseEveryAttribute

	response := f.queryAttributes(t, f.attributeQuery())
	assertQueryStatus(t, response, saml.StatusSuccess, "")
	require.Len(t, response.Assertions, 1)
	assert.Equal(t, response.Encrypted, 1)

	require.Len(t, response.Assertions[0].AttributeStatements, 1)
	assertX500Encoded(t, response.Assertions[0].AttributeStatements[0].Attributes, 10)
	assertAttributeElementsBindX500(t, response.AssertionEls[0])
}

type querySessionProvider struct {
	mockSessionProvider

	subject     *saml.Session
	subjectErr  error
	sessions    []*saml.Session
	sessionsErr error

	nameIDs          []saml.NameID
	serviceProviders []string
}

func (p *querySessionProvider) GetQuerySubject(_ context.Context, r *http.Request, req *QueryRequest, nameID *saml.NameID) (*saml.Session, error) {
	p.record(r, req, nameID)

	return p.subject, p.subjectErr
}

func (p *querySessionProvider) GetAuthnSessions(_ context.Context, r *http.Request, req *QueryRequest, nameID *saml.NameID) ([]*saml.Session, error) {
	p.record(r, req, nameID)

	return p.sessions, p.sessionsErr
}

func (p *querySessionProvider) record(r *http.Request, req *QueryRequest, nameID *saml.NameID) {
	if r == nil || req == nil || req.serviceProviderMetadata == nil {
		panic("the provider must get the HTTP request and the verified service provider")
	}

	p.nameIDs = append(p.nameIDs, *nameID)
	p.serviceProviders = append(p.serviceProviders, req.serviceProviderMetadata.EntityID)
}

type testAssertionStore struct {
	assertions map[string]*StoredAssertion
	saved      []string
	gets       []string
	saveErr    error
	getErr     error
}

func (s *testAssertionStore) SaveAssertion(ctx context.Context, assertion *StoredAssertion) error {
	if ctx == nil {
		panic("the store must get a context")
	}

	if s.saveErr != nil {
		return s.saveErr
	}

	if s.assertions == nil {
		s.assertions = map[string]*StoredAssertion{}
	}

	id := assertion.Assertion.SelectAttrValue("ID", "")
	s.assertions[id] = assertion
	s.saved = append(s.saved, id)

	return nil
}

func (s *testAssertionStore) GetAssertion(_ context.Context, id string) (*StoredAssertion, error) {
	s.gets = append(s.gets, id)

	if s.getErr != nil {
		return nil, s.getErr
	}

	if stored, ok := s.assertions[id]; ok {
		return stored, nil
	}

	return nil, os.ErrNotExist
}

type queryFixture struct {
	test     *IdentityProviderTest
	provider *querySessionProvider
	store    *testAssertionStore
	log      *bytes.Buffer

	metadata func(*saml.EntityDescriptor)

	entities map[string]*saml.EntityDescriptor

	providerErr error

	requests int

	lastID string
}

func (f *queryFixture) nextID(prefix string) string {
	f.requests++
	f.lastID = prefix + "-" + strconv.Itoa(f.requests)

	return f.lastID
}

func newQueryFixture(t *testing.T) *queryFixture {
	t.Helper()

	f := &queryFixture{
		test:     signatureTestIDP(t),
		provider: &querySessionProvider{},
		store:    &testAssertionStore{},
		log:      &bytes.Buffer{},
		entities: map[string]*saml.EntityDescriptor{},
	}

	f.provider.subject = attributeReleaseSession()
	f.provider.sessions = []*saml.Session{
		{ID: "session-one", Index: "index-one", CreateTime: testNow().Add(-time.Hour)},
		{ID: "session-two", Index: "index-two", CreateTime: testNow().Add(-time.Minute), AuthnContextClassRef: strongClass, ClientAddress: "192.0.2.7"},
	}

	idp := &f.test.IDP
	idpConfig(idp).AttributeServiceURL = mustParseURL(attributeServiceTestURL)
	idpConfig(idp).AuthnQueryServiceURL = mustParseURL(authnQueryServiceTestURL)
	idpConfig(idp).AssertionIDRequestServiceURL = mustParseURL(assertionIDRequestTestURL)
	useSessionProvider(idp, f.provider)
	idpStore(idp).AssertionStore = f.store
	idpConfig(idp).Observer = logObserver(f.log)
	idpStore(idp).ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			if f.providerErr != nil {
				return nil, f.providerErr
			}

			if entity, ok := f.entities[serviceProviderID]; ok {
				return entity, nil
			}

			if serviceProviderID != spConfig(&f.test.SP).MetadataURL.String() {
				return nil, os.ErrNotExist
			}

			metadata := f.test.SP.Metadata(context.Background())
			if f.metadata != nil {
				f.metadata(metadata)
			}

			return metadata, nil
		},
	}

	return f
}

func (f *queryFixture) requestAttributes(attributes ...saml.RequestedAttribute) {
	f.metadata = func(metadata *saml.EntityDescriptor) {
		metadata.SPSSODescriptors[0].AttributeConsumingServices = []saml.AttributeConsumingService{service(1, nil, attributes...)}
	}
}

func (f *queryFixture) subject() *saml.Subject {
	return &saml.Subject{NameID: &saml.NameID{
		Format:          string(saml.PersistentNameIDFormat),
		NameQualifier:   f.test.Config().MetadataURL.String(),
		SPNameQualifier: spConfig(&f.test.SP).MetadataURL.String(),
		Value:           queryTestPersistentNameID,
	}}
}

func (f *queryFixture) issuer() *saml.Issuer {
	return &saml.Issuer{Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity", Value: spConfig(&f.test.SP).MetadataURL.String()}
}

func (f *queryFixture) attributeQuery(attributes ...saml.Attribute) *saml.AttributeQuery {
	return &saml.AttributeQuery{
		ID:           f.nextID("id-attribute-query"),
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: testNow()},
		Destination:  attributeServiceTestURL,
		Issuer:       f.issuer(),
		Subject:      f.subject(),
		Attributes:   attributes,
	}
}

func (f *queryFixture) authnQuery() *saml.AuthnQuery {
	return &saml.AuthnQuery{
		ID:           f.nextID("id-authn-query"),
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: testNow()},
		Destination:  authnQueryServiceTestURL,
		Issuer:       f.issuer(),
		Subject:      f.subject(),
	}
}

func (f *queryFixture) assertionIDRequest(ids ...string) *saml.AssertionIDRequest {
	request := &saml.AssertionIDRequest{
		ID:           f.nextID("id-assertion-id-request"),
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: testNow()},
		Destination:  assertionIDRequestTestURL,
		Issuer:       f.issuer(),
	}

	for _, id := range ids {
		request.AssertionIDRefs = append(request.AssertionIDRefs, saml.AssertionIDRef{Value: id})
	}

	return request
}

type queryService struct {
	name    string
	url     string
	serve   func(*Provider) http.HandlerFunc
	message func(*queryFixture) *etree.Element
}

func signQueryElement(t *testing.T, sp *samlsp.Provider, el *etree.Element) *etree.Element {
	t.Helper()

	signingContext, err := samlsp.GetSigningContext(context.Background(), sp)
	require.NoError(t, err)

	signed, err := signingContext.SignEnveloped(el)
	require.NoError(t, err)

	signature := signed.Child[len(signed.Child)-1]
	signed.Child = signed.Child[:len(signed.Child)-1]

	if issuer := signed.FindElement("./Issuer"); issuer != nil {
		signed.InsertChildAt(issuer.Index()+1, signature)
	} else {
		signed.AddChild(signature)
	}

	return signed
}

func queryPost(t *testing.T, location string, message *etree.Element) *http.Request {
	t.Helper()

	r := httptest.NewRequest(http.MethodPost, location, bytes.NewReader(soapLogoutEnvelope(t, message)))
	r.Header.Set("Content-Type", "text/xml; charset=utf-8")

	return r
}

type queryResponse struct {
	Response saml.Response

	Assertions []*saml.Assertion

	AssertionEls []*etree.Element

	Encrypted int
}

func parseQueryResponse(t *testing.T, sp *samlsp.Provider, code int, header http.Header, body []byte) *queryResponse {
	t.Helper()

	require.Equal(t, code, http.StatusOK, "body: %s", body)
	assert.Equal(t, header.Get("Content-Type"), "text/xml; charset=utf-8")
	// SAMLBind §3.2.3.2.
	assert.Equal(t, "no-cache, no-store, must-revalidate, private", header.Get("Cache-Control"))
	assert.Equal(t, header.Get("Pragma"), "no-cache")

	_, headers, message, err := samlcore.ParseSOAPEnvelope(body)
	require.NoError(t, err)
	assert.Len(t, headers, 0)
	require.Equal(t, message.Tag, "Response")
	require.Equal(t, message.NamespaceURI(), xmlutil.SAMLProtocolNS)

	certificates := []*x509.Certificate{mustParseCertificate(golden.Get(t, "keys/idp_cert.pem"))}

	verified, err := sigverify.VerifyEnveloped(message, sigverify.CertificateKeys(certificates), anySignaturePolicy)
	require.NoError(t, err)

	children := message.ChildElements()
	require.True(t, len(children) >= 3)
	assert.Equal(t, children[0].Tag, "Issuer")
	assert.Equal(t, children[1].Tag, "Signature")
	assert.Equal(t, children[2].Tag, "Status")

	out := &queryResponse{}
	require.NoError(t, samlcore.UnmarshalElement(verified, &out.Response))

	children = verified.ChildElements()
	require.True(t, len(children) >= 2)
	assert.Equal(t, children[1].Tag, "Status")

	for _, child := range children[2:] {
		assertionEl := child

		switch child.Tag {
		case "Assertion":
		case "EncryptedAssertion":
			out.Encrypted++

			assertionEl, err = spDecryptElement(context.Background(), sp, child)
			require.NoError(t, err)
		default:
			require.Failf(t, "unexpected element", "unexpected %s in the response", child.Tag)
		}

		require.Equal(t, assertionEl.Tag, "Assertion")

		verifiedAssertion, err := sigverify.VerifyEnveloped(assertionEl, sigverify.CertificateKeys(certificates), anySignaturePolicy)
		require.NoError(t, err)

		assertion := &saml.Assertion{}
		require.NoError(t, samlcore.UnmarshalElement(verifiedAssertion, assertion))

		out.Assertions = append(out.Assertions, assertion)
		out.AssertionEls = append(out.AssertionEls, assertionEl)
	}

	return out
}

func (f *queryFixture) serve(service queryService, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	service.serve(&f.test.IDP)(w, r)

	return w
}

func (f *queryFixture) query(t *testing.T, service queryService, message *etree.Element) *queryResponse {
	t.Helper()

	return f.answer(t, f.serve(service, queryPost(t, service.url, signQueryElement(t, &f.test.SP, message))))
}

func (f *queryFixture) answer(t *testing.T, w *httptest.ResponseRecorder) *queryResponse {
	t.Helper()

	return parseQueryResponse(t, &f.test.SP, w.Code, w.Header(), w.Body.Bytes())
}

func (f *queryFixture) queryAttributes(t *testing.T, query *saml.AttributeQuery) *queryResponse {
	t.Helper()

	return f.query(t, queryServices[0], query.Element())
}

func (f *queryFixture) queryAuthn(t *testing.T, query *saml.AuthnQuery) *queryResponse {
	t.Helper()

	return f.query(t, queryServices[1], query.Element())
}

func (f *queryFixture) requestAssertions(t *testing.T, request *saml.AssertionIDRequest) *queryResponse {
	t.Helper()

	return f.query(t, queryServices[2], request.Element())
}

func assertQueryStatus(t *testing.T, response *queryResponse, top, second string) {
	t.Helper()

	status := response.Response.Status

	assert.Equal(t, status.StatusCode.Value, top)
	assert.True(t, statusSaysNothingOfTheRequest(status), "a StatusMessage is never sent")

	if second == "" {
		assert.Nil(t, status.StatusCode.StatusCode)
	} else {
		require.NotNil(t, status.StatusCode.StatusCode)
		assert.Equal(t, status.StatusCode.StatusCode.Value, second)
	}

	if top != saml.StatusSuccess {
		assert.Len(t, response.Assertions, 0)
	}
}

func (f *queryFixture) assertQueryAssertion(t *testing.T, assertion *saml.Assertion, subject *saml.Subject) {
	t.Helper()

	assert.Equal(t, assertion.Version, "2.0")
	assert.Equal(t, assertion.Issuer.Value, f.test.Config().MetadataURL.String())
	require.True(t, assertion.Subject != nil && assertion.Subject.NameID != nil)
	assert.Equal(t, *assertion.Subject.NameID, *subject.NameID)
	assert.Len(t, assertion.Subject.SubjectConfirmations, 0)
	require.NotNil(t, assertion.Conditions)
	assert.True(t, assertion.Conditions.NotBefore.Equal(testNow().Add(-timeutil.DefaultMaxClockSkew)))
	assert.True(t, assertion.Conditions.NotOnOrAfter.Equal(testNow().Add(saml.DefaultMaxIssueDelay)))
	require.Len(t, assertion.Conditions.AudienceRestrictions, 1)
	assert.Equal(t, assertion.Conditions.AudienceRestrictions[0].Audiences, []saml.Audience{{Value: spConfig(&f.test.SP).MetadataURL.String()}})
}

func queryAttributeValues(attribute saml.Attribute) []string {
	values := make([]string, 0, len(attribute.Values))
	for _, value := range attribute.Values {
		values = append(values, value.Value)
	}

	return values
}

type querySubjectCase struct {
	name        string
	setup       func(*queryFixture)
	mutate      func(*queryFixture, *etree.Element)
	top, second string
}

func (f *queryFixture) storeAssertion(t *testing.T, id, serviceProviderID string) *etree.Element {
	t.Helper()

	assertion := &saml.Assertion{
		ID:           id,
		IssueInstant: saml.RelaxedTime{Time: testNow()},
		Version:      "2.0",
		Issuer:       saml.Issuer{Value: f.test.Config().MetadataURL.String()},
		Subject:      &saml.Subject{NameID: &saml.NameID{Value: "alice"}},
	}

	signingContext, err := f.test.IDP.defaultSigningContext(context.Background(), &signingExchange{})
	require.NoError(t, err)

	assertionEl, err := assertion.Element()
	require.NoError(t, err)

	signed, err := signingContext.SignEnveloped(assertionEl)
	require.NoError(t, err)

	if f.store.assertions == nil {
		f.store.assertions = map[string]*StoredAssertion{}
	}

	f.store.assertions[id] = &StoredAssertion{ServiceProvider: serviceProviderID, Assertion: signed, NotOnOrAfter: testNow().Add(saml.DefaultMaxIssueDelay)}

	return signed
}

func elementString(t *testing.T, el *etree.Element) string {
	t.Helper()

	doc := etree.NewDocument()
	doc.SetRoot(el.Copy())

	s, err := doc.WriteToString()
	require.NoError(t, err)

	return s
}
