// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestSPRequestsAssertions(t *testing.T) {
	f := newAttributeQueryFixture(t)

	queried, err := f.sp.QueryAttributes(context.Background(), f.nameID)
	require.NoError(t, err)
	require.Len(t, queried.Assertions, 1)

	id := queried.Assertions[0].ID

	testCases := []struct {
		name     string
		ids      []string
		expected []string
	}{
		{name: "AnAssertionOfAQuery", ids: []string{id}, expected: []string{id}},
		{name: "AnUnknownAssertion", ids: []string{"id-unknown"}},
		{name: "KnownAndUnknown", ids: []string{"id-unknown", id}, expected: []string{id}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f.requests, f.bodies = nil, nil
			f.answer = f.serveAssertionIDRequest

			result, err := f.sp.RequestAssertions(context.Background(), tc.ids...)
			require.NoError(t, err)
			require.Len(t, f.requests, 1)
			assert.Equal(t, assertionIDRequestTestURL, f.requests[0].URL.String())

			var ids []string
			for _, assertion := range result.Assertions {
				ids = append(ids, assertion.ID)
				assert.Equal(t, queried.Assertions[0].AttributeStatements, assertion.AttributeStatements)
				assert.Equal(t, f.nameID, *assertion.Subject.NameID)
			}

			assert.Equal(t, tc.expected, ids)
		})
	}
}

func TestSPSendsAssertionIDRequestOnSOAP(t *testing.T) {
	f := newAssertionIDRequestFixture(t)

	_, err := f.sp.RequestAssertions(context.Background(), "id-one", "id-two")
	require.NoError(t, err)
	require.Len(t, f.requests, 1)

	request := f.requests[0]
	assert.Equal(t, http.MethodPost, request.Method)
	assert.Equal(t, assertionIDRequestTestURL, request.URL.String())
	assert.Equal(t, `"http://www.oasis-open.org/committees/security"`, request.Header.Get("SOAPAction"))

	_, _, message, err := samlcore.ParseSOAPEnvelope(f.bodies[0])
	require.NoError(t, err)
	assert.Equal(t, xmlutil.SAMLProtocolNS, message.NamespaceURI())
	assert.Equal(t, "AssertionIDRequest", message.Tag)
	assert.Equal(t, assertionIDRequestTestURL, message.SelectAttrValue("Destination", ""))
	assert.Equal(t, []string{"Issuer", "Signature", "AssertionIDRef", "AssertionIDRef"}, childTags(message))
	assert.Equal(t, samlcore.SamlAssertionNS, message.ChildElements()[2].NamespaceURI())
	assert.Equal(t, "id-two", message.ChildElements()[3].Text())
}

func TestSPMakesAssertionIDRequest(t *testing.T) {
	f := newAssertionIDRequestFixture(t)

	request, err := f.sp.MakeAssertionIDRequest(context.Background(), "id-one")
	require.NoError(t, err)
	assert.Equal(t, []saml.AssertionIDRef{{Value: "id-one"}}, request.AssertionIDRefs)
	assert.Equal(t, assertionIDRequestTestURL, request.Destination)
	assert.Equal(t, spConfig(f.sp).MetadataURL.String(), request.Issuer.Value)
	assert.NotNil(t, request.Signature)

	spConfig(f.sp).Key, spConfig(f.sp).SignatureMethod = nil, ""

	request, err = f.sp.MakeAssertionIDRequest(context.Background(), "id-one")
	require.NoError(t, err)
	assert.Nil(t, request.Signature)
}

func TestSPSignsAssertionIDRequest(t *testing.T) {
	f := newAssertionIDRequestFixture(t)
	key := spConfig(f.sp).Key
	spConfig(f.sp).Key, spConfig(f.sp).SignatureMethod = nil, ""

	request, err := f.sp.MakeAssertionIDRequest(context.Background(), "id-one")
	require.NoError(t, err)
	require.Nil(t, request.Signature)

	spConfig(f.sp).Key = key
	require.NoError(t, f.sp.SignAssertionIDRequest(context.Background(), request))
	require.NoError(t, f.sp.SignAssertionIDRequest(context.Background(), request))
	assert.Len(t, request.Element().FindElements("./Signature"), 1)

	answer, err := spPostSOAP(context.Background(), f.sp, request.Destination, request.SoapRequest(), saml.ErrAssertionIDRequest)
	require.NoError(t, err)

	result, err := f.sp.ParseXMLAssertionIDRequestResponse(context.Background(), answer, request)
	require.NoError(t, err)
	assert.Empty(t, result.Assertions)
}

func TestSPSendsAssertionIDRequestToTheFirstRoleWithTheService(t *testing.T) {
	f := newAssertionIDRequestFixture(t)
	spStore(f.sp).IDPMetadata.IDPSSODescriptors[0].AssertionIDRequestServices = []saml.Endpoint{{Binding: saml.URIBinding, Location: "https://idp.example.com/saml/assertion"}}
	f.authnAuthority().AssertionIDRequestServices = []saml.Endpoint{{Binding: saml.SOAPBinding, Location: "https://idp.example.com/saml/authn-assertion-id"}}

	request, err := f.sp.MakeAssertionIDRequest(context.Background(), "id-one")
	require.NoError(t, err)
	assert.Equal(t, "https://idp.example.com/saml/authn-assertion-id", request.Destination)

	f.authnAuthority().AssertionIDRequestServices = nil

	request, err = f.sp.MakeAssertionIDRequest(context.Background(), "id-one")
	require.NoError(t, err)
	assert.Equal(t, assertionIDRequestTestURL, request.Destination)
}

func TestSPRefusesToSendAssertionIDRequest(t *testing.T) {
	testCases := []struct {
		name           string
		haveConfigure  func(f *attributeQueryFixture)
		haveIDs        []string
		expectedErr    error
		expectedReason string
	}{
		{
			name:           "NoID",
			expectedReason: "no assertion ID",
		},
		{
			name:           "AnEmptyID",
			haveIDs:        []string{""},
			expectedReason: "not an NCName",
		},
		{
			name:           "AnIDThatIsNotAnNCName",
			haveIDs:        []string{"id one"},
			expectedReason: "not an NCName",
		},
		{
			name:           "AnIDTwice",
			haveIDs:        []string{"id-one", "id-two", "id-one"},
			expectedReason: "twice",
		},
		{
			name: "NoService",
			haveConfigure: func(f *attributeQueryFixture) {
				spStore(f.sp).IDPMetadata.IDPSSODescriptors[0].AssertionIDRequestServices = nil
				f.authnAuthority().AssertionIDRequestServices = nil
				f.authority().AssertionIDRequestServices = nil
			},
			haveIDs:        []string{"id-one"},
			expectedErr:    saml.ErrAssertionIDRequest,
			expectedReason: "no AssertionIDRequestService",
		},
		{
			name: "OnlyTheURIBinding",
			haveConfigure: func(f *attributeQueryFixture) {
				uri := []saml.Endpoint{{Binding: saml.URIBinding, Location: "https://idp.example.com/saml/assertion"}}
				spStore(f.sp).IDPMetadata.IDPSSODescriptors[0].AssertionIDRequestServices = uri
				f.authnAuthority().AssertionIDRequestServices = uri
				f.authority().AssertionIDRequestServices = uri
			},
			haveIDs:        []string{"id-one"},
			expectedErr:    saml.ErrAssertionIDRequest,
			expectedReason: "no AssertionIDRequestService",
		},
		{
			name: "PlainHTTPEndpoint",
			haveConfigure: func(f *attributeQueryFixture) {
				spStore(f.sp).IDPMetadata.IDPSSODescriptors[0].AssertionIDRequestServices[0].Location = "http://idp.example.com/saml/assertion-id"
			},
			haveIDs:        []string{"id-one"},
			expectedErr:    saml.ErrInsecureEndpoint,
			expectedReason: "not https",
		},
		{
			name: "ExpiredMetadata",
			haveConfigure: func(f *attributeQueryFixture) {
				spStore(f.sp).IDPMetadata.ValidUntil = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
			},
			haveIDs:        []string{"id-one"},
			expectedErr:    saml.ErrIDPMetadataExpired,
			expectedReason: "expired",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAssertionIDRequestFixture(t)
			if tc.haveConfigure != nil {
				tc.haveConfigure(f)
			}

			result, err := f.sp.RequestAssertions(context.Background(), tc.haveIDs...)
			require.ErrorContains(t, err, tc.expectedReason)
			assert.Nil(t, result)
			assert.Empty(t, f.requests)

			if tc.expectedErr != nil {
				assert.ErrorIs(t, err, tc.expectedErr)
			}
		})
	}
}

func TestSPAllowsInsecureQuery(t *testing.T) {
	f := newAssertionIDRequestFixture(t)
	spStore(f.sp).IDPMetadata.IDPSSODescriptors[0].AssertionIDRequestServices[0].Location = "http://idp.example.com/saml/assertion-id"
	f.authnAuthority().AuthnQueryServices[0].Location = "http://idp.example.com/saml/authn-query"
	spConfig(f.sp).AllowInsecureQuery = true

	request, err := f.sp.MakeAssertionIDRequest(context.Background(), "id-one")
	require.NoError(t, err)
	assert.Equal(t, "http://idp.example.com/saml/assertion-id", request.Destination)

	query, err := f.sp.MakeAuthnQuery(context.Background(), f.nameID, "", nil)
	require.NoError(t, err)
	assert.Equal(t, "http://idp.example.com/saml/authn-query", query.Destination)
}

func TestSPAssertionIDRequestTransport(t *testing.T) {
	f := newAssertionIDRequestFixture(t)
	f.answer = func(*http.Request) (*http.Response, error) {
		return httpAnswer(http.StatusInternalServerError, "<fault/>"), nil
	}

	_, err := f.sp.RequestAssertions(context.Background(), "id-one")
	require.ErrorContains(t, err, "HTTP status 500")
	assert.ErrorIs(t, err, saml.ErrAssertionIDRequest)
}

func TestSPAcceptsAssertionIDRequestAnswer(t *testing.T) {
	testCases := []struct {
		name string
		have func(f *attributeQueryFixture, a *attributeAnswer, r *saml.AssertionIDRequest)
	}{
		{name: "SignedResponse", have: func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) { a.assertionKey = nil }},
		{name: "SignedAssertion", have: func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) { a.responseKey = nil }},
		{name: "EncryptedSignedAssertion", have: func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
			a.responseKey, a.encrypt = nil, true
		}},
		{name: "AnOldAssertionThatIsStillValid", have: func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
			a.assertion.IssueInstant = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
		}},
		{name: "AnAssertionOfAnyPrincipal", have: func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
			a.assertion.Subject.NameID.Value = "mallory"
		}},
		{name: "AnAssertionOfNoPrincipal", have: func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
			a.assertion.Subject = nil
		}},
		{name: "ABearerConfirmationForAnotherRecipient", have: func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
			a.assertion.Subject.SubjectConfirmations = []saml.SubjectConfirmation{{
				Method:                  samlcore.BearerSubjectConfirmationMethod,
				SubjectConfirmationData: &saml.SubjectConfirmationData{Recipient: "https://other.example.com/acs"},
			}}
		}},
		{name: "AnIDWithWhitespaceInTheRequest", have: func(_ *attributeQueryFixture, _ *attributeAnswer, r *saml.AssertionIDRequest) {
			r.AssertionIDRefs[0].Value = " id-assertion\n"
		}},
		{name: "TwoAssertions", have: func(_ *attributeQueryFixture, a *attributeAnswer, r *saml.AssertionIDRequest) {
			a.copies = 2

			r.AssertionIDRefs = append(r.AssertionIDRefs, saml.AssertionIDRef{Value: "id-assertion-again"})
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAssertionIDRequestFixture(t)
			a := f.newAnswer(t)
			request := f.assertionIDRequest()
			tc.have(f, a, request)

			result, err := f.sp.ParseXMLAssertionIDRequestResponse(context.Background(), a.bytes(t, f), request)
			require.NoError(t, err)
			require.Len(t, result.Assertions, a.copies)
			assert.Equal(t, "id-assertion", result.Assertions[0].ID)

			if result.Assertions[0].Subject != nil {
				assert.Empty(t, result.Assertions[0].Subject.SubjectConfirmations)
			}
		})
	}
}

func TestSPRefusesAssertionIDRequestAnswer(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(f *attributeQueryFixture, a *attributeAnswer, r *saml.AssertionIDRequest)
		expected error
	}{
		{
			"NothingSigned",
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
				a.responseKey, a.assertionKey = nil, nil
			}, saml.ErrSignatureRequired,
		},
		{
			"UnsignedWithoutAnAssertion",
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
				a.responseKey, a.copies = nil, 0
			}, saml.ErrSignatureRequired,
		},
		{
			"AnswerToAnotherRequest",
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
				a.response.InResponseTo = "id-other"
			}, saml.ErrInResponseToMismatch,
		},
		{
			"AnotherIssuer",
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
				a.response.Issuer.Value = "https://other.example.com"
			}, saml.ErrIssuerMismatch,
		},
		{
			"OldResponse",
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
				a.response.IssueInstant = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
			}, saml.ErrResponseExpired,
		},
		{
			"DestinationOfAnotherServiceProvider",
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
				a.response.Destination = "https://other.example.com/acs"
			}, saml.ErrDestinationMismatch,
		},
		{
			"ErrorStatus",
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
				a.response.Status.StatusCode = saml.StatusCode{Value: saml.StatusResponder, StatusCode: &saml.StatusCode{Value: saml.StatusTooManyResponses}}
			}, saml.ErrReceivedStatus,
		},
		{
			"ResponseSignedWithAKeyOfOnlyAnotherRole",
			func(f *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
				spStore(f.sp).IDPMetadata.IDPSSODescriptors[0].KeyDescriptors, a.assertionKey = nil, nil
			}, saml.ErrServerError,
		},
		{
			"AssertionSignedWithAnotherKey",
			func(f *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
				a.responseKey, a.assertionKey = nil, f.otherKey
			}, saml.ErrInvalidSignature,
		},
		{
			"AnAssertionThatWasNotRequested",
			func(_ *attributeQueryFixture, _ *attributeAnswer, r *saml.AssertionIDRequest) {
				r.AssertionIDRefs[0].Value = "id-other"
			}, saml.ErrInvalidResponse,
		},
		{
			"AnAssertionOfTwoThatWasNotRequested",
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) { a.copies = 2 }, saml.ErrInvalidResponse,
		},
		{
			"TheSameAssertionTwice",
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
				a.copies = 2
				a.last = func(assertion *saml.Assertion) { assertion.ID = "id-assertion" }
			}, saml.ErrInvalidResponse,
		},
		{
			"AssertionOfAnotherVersion",
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
				a.assertion.Version = "1.1"
			}, saml.ErrVersionMismatch,
		},
		{
			"AssertionOfAnotherIssuer",
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
				a.assertion.Issuer.Value = "https://other.example.com"
			}, saml.ErrIssuerMismatch,
		},
		{
			"AssertionFromTheFuture",
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
				a.assertion.IssueInstant = saml.RelaxedTime{Time: testNow().Add(time.Hour)}
			}, saml.ErrResponseNotYetValid,
		},
		{
			"ExpiredConditions",
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
				a.assertion.Conditions.NotOnOrAfter = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
			}, saml.ErrResponseExpired,
		},
		{
			"ConditionsOfTheFuture",
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
				a.assertion.Conditions.NotBefore = saml.RelaxedTime{Time: testNow().Add(time.Hour)}
			}, saml.ErrResponseNotYetValid,
		},
		{
			"AnotherAudience",
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
				a.assertion.Conditions.AudienceRestrictions[0].Audiences[0].Value = "https://other.example.com"
			}, saml.ErrAudienceMismatch,
		},
		{
			"NoConditions",
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *saml.AssertionIDRequest) {
				a.assertion.Conditions = nil
			}, saml.ErrAudienceMismatch,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAssertionIDRequestFixture(t)
			a := f.newAnswer(t)
			request := f.assertionIDRequest()
			tc.have(f, a, request)

			result, err := f.sp.ParseXMLAssertionIDRequestResponse(context.Background(), a.bytes(t, f), request)
			require.ErrorIs(t, err, tc.expected)
			assert.Nil(t, result)
		})
	}
}

func TestSPRefusesAssertionIDRequestAnswerWithoutARequest(t *testing.T) {
	f := newAssertionIDRequestFixture(t)
	a := f.newAnswer(t)
	a.response.InResponseTo = ""
	answer := a.bytes(t, f)

	for _, request := range []*saml.AssertionIDRequest{nil, {Destination: assertionIDRequestTestURL}} {
		_, err := f.sp.ParseXMLAssertionIDRequestResponse(context.Background(), answer, request)
		assert.ErrorIs(t, err, saml.ErrInResponseToMismatch)
	}
}

func newAssertionIDRequestFixture(t *testing.T) *attributeQueryFixture {
	t.Helper()

	f := newAttributeQueryFixture(t)
	f.answer = f.serveAssertionIDRequest

	return f
}

func (f *attributeQueryFixture) serveAssertionIDRequest(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	f.idp.test.IDP.ServeAssertionIDRequest(w, r)

	return w.Result(), nil
}

func (f *attributeQueryFixture) assertionIDRequest() *saml.AssertionIDRequest {
	return &saml.AssertionIDRequest{
		ID:              attributeQueryTestID,
		Destination:     assertionIDRequestTestURL,
		AssertionIDRefs: []saml.AssertionIDRef{{Value: "id-assertion"}},
	}
}
