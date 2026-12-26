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
	"authelia.com/provider/saml/samlsp"
)

func TestSPQueriesAuthentications(t *testing.T) {
	testCases := []struct {
		name             string
		haveConfigure    func(f *attributeQueryFixture)
		haveSessionIndex string
		haveRequested    *saml.RequestedAuthnContext
		expected         []string
	}{
		{name: "EverySession", expected: []string{"index-one", "index-two"}},
		{name: "OneSession", haveSessionIndex: "index-two", expected: []string{"index-two"}},
		{name: "AContext", haveRequested: &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}}, expected: []string{"index-two"}},
		{name: "NoSuchSession", haveSessionIndex: "index-none"},
		{name: "NoSuchContext", haveRequested: &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{weakClass}}},
		{name: "NoSignatureMethod", haveConfigure: func(f *attributeQueryFixture) { spConfig(f.sp).SignatureMethod = "" }, expected: []string{"index-one", "index-two"}},
		{name: "EncryptedIdentifier", haveConfigure: func(f *attributeQueryFixture) { spConfig(f.sp).EncryptNameID = true }, expected: []string{"index-one", "index-two"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAuthnQueryFixture(t)
			if tc.haveConfigure != nil {
				tc.haveConfigure(f)
			}

			result, err := f.sp.QueryAuthentications(context.Background(), f.nameID, tc.haveSessionIndex, tc.haveRequested)
			require.NoError(t, err)
			assert.Equal(t, []saml.NameID{f.nameID}, f.idp.provider.nameIDs)

			var indexes []string
			for _, statement := range result.AuthnStatements {
				indexes = append(indexes, statement.SessionIndex)
			}

			assert.Equal(t, tc.expected, indexes)

			if len(tc.expected) == 0 {
				assert.Empty(t, result.Assertions)

				return
			}

			require.Len(t, result.Assertions, 1)
			assert.Equal(t, f.nameID, *result.Assertions[0].Subject.NameID)
		})
	}
}

func TestSPSendsAuthnQueryOnSOAP(t *testing.T) {
	f := newAuthnQueryFixture(t)

	_, err := f.sp.QueryAuthentications(context.Background(), f.nameID, "index-two", &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}})
	require.NoError(t, err)
	require.Len(t, f.requests, 1)

	request := f.requests[0]
	assert.Equal(t, http.MethodPost, request.Method)
	assert.Equal(t, authnQueryServiceTestURL, request.URL.String())
	assert.Equal(t, `"http://www.oasis-open.org/committees/security"`, request.Header.Get("SOAPAction"))

	_, _, message, err := samlcore.ParseSOAPEnvelope(f.bodies[0])
	require.NoError(t, err)
	assert.Equal(t, xmlutil.SAMLProtocolNS, message.NamespaceURI())
	assert.Equal(t, "AuthnQuery", message.Tag)
	assert.Equal(t, authnQueryServiceTestURL, message.SelectAttrValue("Destination", ""))
	assert.Equal(t, "index-two", message.SelectAttrValue("SessionIndex", ""))
	assert.Equal(t, []string{"Issuer", "Signature", "Subject", "RequestedAuthnContext"}, childTags(message))
}

func TestSPMakesAuthnQuery(t *testing.T) {
	f := newAuthnQueryFixture(t)
	requested := &saml.RequestedAuthnContext{Comparison: saml.AuthnContextComparisonMinimum, AuthnContextClassRefs: []string{weakClass}}

	query, err := f.sp.MakeAuthnQuery(context.Background(), saml.NameID{Format: string(saml.PersistentNameIDFormat), Value: "p"}, "index-one", requested)
	require.NoError(t, err)

	requested.AuthnContextClassRefs[0] = strongClass

	assert.Equal(t, saml.NameID{Format: string(saml.PersistentNameIDFormat), Value: "p", NameQualifier: spStore(f.sp).IDPMetadata.EntityID, SPNameQualifier: spConfig(f.sp).MetadataURL.String()}, *query.Subject.NameID)
	assert.Equal(t, "index-one", query.SessionIndex)
	assert.Equal(t, &saml.RequestedAuthnContext{Comparison: saml.AuthnContextComparisonMinimum, AuthnContextClassRefs: []string{weakClass}}, query.RequestedAuthnContext)
	assert.Equal(t, authnQueryServiceTestURL, query.Destination)
	assert.NotNil(t, query.Signature)

	spConfig(f.sp).Key, spConfig(f.sp).SignatureMethod = nil, ""
	spConfig(f.sp).SendUnsignedAuthnRequests = true

	query, err = f.sp.MakeAuthnQuery(context.Background(), f.nameID, "", nil)
	require.NoError(t, err)
	assert.Nil(t, query.Signature)
	assert.Nil(t, query.RequestedAuthnContext)
}

func TestSPSignsAuthnQuery(t *testing.T) {
	f := newAuthnQueryFixture(t)
	key := spConfig(f.sp).Key
	spConfig(f.sp).Key, spConfig(f.sp).SignatureMethod = nil, ""
	spConfig(f.sp).SendUnsignedAuthnRequests = true

	query, err := f.sp.MakeAuthnQuery(context.Background(), f.nameID, "", nil)
	require.NoError(t, err)
	require.Nil(t, query.Signature)

	spConfig(f.sp).Key = key
	require.NoError(t, f.sp.SignAuthnQuery(context.Background(), query))
	require.NoError(t, f.sp.SignAuthnQuery(context.Background(), query))
	assert.Len(t, query.Element().FindElements("./Signature"), 1)

	answer, err := spPostSOAP(context.Background(), f.sp, query.Destination, query.SoapRequest(), saml.ErrAuthnQuery)
	require.NoError(t, err)

	result, err := f.sp.ParseXMLAuthnQueryResponse(context.Background(), answer, query, f.nameID)
	require.NoError(t, err)
	assert.Len(t, result.AuthnStatements, 2)
}

func TestSPRefusesToSendAuthnQuery(t *testing.T) {
	testCases := []struct {
		name           string
		haveConfigure  func(f *attributeQueryFixture)
		haveRequested  *saml.RequestedAuthnContext
		expectedErr    error
		expectedReason string
	}{
		{
			name:           "NoNameID",
			haveConfigure:  func(f *attributeQueryFixture) { f.nameID.Value = "" },
			expectedReason: "NameID is empty",
		},
		{
			name:           "NoAuthenticationAuthority",
			haveConfigure:  func(f *attributeQueryFixture) { spStore(f.sp).IDPMetadata.AuthnAuthorityDescriptors = nil },
			expectedErr:    saml.ErrAuthnQuery,
			expectedReason: "no AuthnQueryService",
		},
		{
			name: "NoSOAPEndpoint",
			haveConfigure: func(f *attributeQueryFixture) {
				f.authnAuthority().AuthnQueryServices[0].Binding = saml.HTTPPostBinding
			},
			expectedErr:    saml.ErrAuthnQuery,
			expectedReason: "no AuthnQueryService",
		},
		{
			name: "PlainHTTPEndpoint",
			haveConfigure: func(f *attributeQueryFixture) {
				f.authnAuthority().AuthnQueryServices[0].Location = "http://idp.example.com/saml/authn-query"
			},
			expectedErr:    saml.ErrInsecureEndpoint,
			expectedReason: "not https",
		},
		{
			name: "ExpiredAuthenticationAuthority",
			haveConfigure: func(f *attributeQueryFixture) {
				f.authnAuthority().ValidUntil = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
			},
			expectedErr:    saml.ErrAuthnQuery,
			expectedReason: "no AuthnQueryService",
		},
		{
			name: "NothingToEncryptTheNameIDTo",
			haveConfigure: func(f *attributeQueryFixture) {
				spConfig(f.sp).EncryptNameID = true
				f.authnAuthority().KeyDescriptors = nil
			},
			expectedReason: "no encryption key",
		},
		{
			name:           "AContextOfNoReference",
			haveRequested:  &saml.RequestedAuthnContext{},
			expectedReason: "lists no AuthnContextClassRef or AuthnContextDeclRef",
		},
		{
			name:           "AContextOfBothKindsOfReference",
			haveRequested:  &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}, AuthnContextDeclRefs: []string{"urn:decl"}},
			expectedReason: "both",
		},
		{
			name:           "AContextOfAnUnknownComparison",
			haveRequested:  &saml.RequestedAuthnContext{Comparison: "stronger", AuthnContextClassRefs: []string{strongClass}},
			expectedReason: `comparison "stronger"`,
		},
		{
			name:           "AContextOfAnEmptyReference",
			haveRequested:  &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{" "}},
			expectedReason: "empty",
		},
		{
			name: "ExpiredMetadata",
			haveConfigure: func(f *attributeQueryFixture) {
				spStore(f.sp).IDPMetadata.ValidUntil = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
			},
			expectedErr:    saml.ErrIDPMetadataExpired,
			expectedReason: "expired",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAuthnQueryFixture(t)
			if tc.haveConfigure != nil {
				tc.haveConfigure(f)
			}

			result, err := f.sp.QueryAuthentications(context.Background(), f.nameID, "", tc.haveRequested)
			require.ErrorContains(t, err, tc.expectedReason)
			assert.Nil(t, result)
			assert.Empty(t, f.requests)

			if tc.expectedErr != nil {
				assert.ErrorIs(t, err, tc.expectedErr)
			}
		})
	}
}

func TestSPQueriesTheAuthenticationAuthorityThatHasNotExpired(t *testing.T) {
	f := newAuthnQueryFixture(t)
	expired := *f.authnAuthority()
	expired.ValidUntil = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
	expired.AuthnQueryServices = []saml.Endpoint{{Binding: saml.SOAPBinding, Location: "https://old.example.com/saml/authn-query"}}
	spStore(f.sp).IDPMetadata.AuthnAuthorityDescriptors = []saml.AuthnAuthorityDescriptor{expired, *f.authnAuthority()}

	result, err := f.sp.QueryAuthentications(context.Background(), f.nameID, "", nil)
	require.NoError(t, err)
	assert.Len(t, result.AuthnStatements, 2)
	assert.Equal(t, authnQueryServiceTestURL, f.requests[0].URL.String())
}

func TestSPAuthnQueryTransport(t *testing.T) {
	f := newAuthnQueryFixture(t)
	f.answer = func(*http.Request) (*http.Response, error) {
		return httpAnswer(http.StatusInternalServerError, "<fault/>"), nil
	}

	_, err := f.sp.QueryAuthentications(context.Background(), f.nameID, "", nil)
	require.ErrorContains(t, err, "HTTP status 500")
	assert.ErrorIs(t, err, saml.ErrAuthnQuery)
}

func TestSPAcceptsAuthnQueryAnswer(t *testing.T) {
	testCases := []struct {
		name             string
		haveSessionIndex string
		haveRequested    *saml.RequestedAuthnContext
		haveChange       func(f *attributeQueryFixture, a *attributeAnswer)
	}{
		{name: "SignedResponse", haveChange: func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertionKey = nil }},
		{name: "SignedAssertion", haveChange: func(_ *attributeQueryFixture, a *attributeAnswer) { a.responseKey = nil }},
		{name: "EncryptedSignedAssertion", haveChange: func(_ *attributeQueryFixture, a *attributeAnswer) {
			a.responseKey, a.encrypt = nil, true
		}},
		{name: "TheSessionOfTheQuery", haveSessionIndex: "index-two"},
		{name: "OneStatementOfTheSessionAmongOthers", haveSessionIndex: "index-one", haveChange: func(_ *attributeQueryFixture, a *attributeAnswer) {
			a.assertion.AuthnStatements = append(a.assertion.AuthnStatements, saml.AuthnStatement{AuthnInstant: saml.RelaxedTime{Time: testNow()}, SessionIndex: "index-one"})
		}},
		{name: "TheSessionOfTheQueryInTheSecondAssertion", haveSessionIndex: "index-one", haveChange: func(_ *attributeQueryFixture, a *attributeAnswer) {
			a.copies = 2
			a.last = func(assertion *saml.Assertion) { assertion.AuthnStatements[0].SessionIndex = "index-one" }
		}},
		{name: "TheClassOfTheQuery", haveRequested: &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{weakClass, strongClass}}},
		{name: "TheDeclarationOfTheQuery", haveRequested: &saml.RequestedAuthnContext{Comparison: saml.AuthnContextComparisonExact, AuthnContextDeclRefs: []string{"urn:decl"}}, haveChange: func(_ *attributeQueryFixture, a *attributeAnswer) {
			a.assertion.AuthnStatements[0].AuthnContext.AuthnContextDeclRef = &saml.AuthnContextDeclRef{Value: "urn:decl"}
		}},
		{name: "AComparisonThatTheAuthorityDecides", haveRequested: &saml.RequestedAuthnContext{Comparison: saml.AuthnContextComparisonMinimum, AuthnContextClassRefs: []string{"urn:other"}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAuthnQueryFixture(t)
			a := f.newAuthnAnswer(t)

			if tc.haveChange != nil {
				tc.haveChange(f, a)
			}

			result, err := f.parseAuthn(t, a.bytes(t, f), tc.haveSessionIndex, tc.haveRequested)
			require.NoError(t, err)
			require.NotEmpty(t, result.Assertions)
			assert.Equal(t, "index-two", result.AuthnStatements[0].SessionIndex)
		})
	}
}

func TestSPRefusesAuthnQueryAnswer(t *testing.T) {
	testCases := []struct {
		name             string
		haveSessionIndex string
		haveRequested    *saml.RequestedAuthnContext
		haveChange       func(f *attributeQueryFixture, a *attributeAnswer)
		expected         error
	}{
		{
			name:       "NothingSigned",
			haveChange: func(_ *attributeQueryFixture, a *attributeAnswer) { a.responseKey, a.assertionKey = nil, nil }, expected: saml.ErrSignatureRequired,
		},
		{
			name:       "AnswerToAnotherQuery",
			haveChange: func(_ *attributeQueryFixture, a *attributeAnswer) { a.response.InResponseTo = "id-other" }, expected: saml.ErrInResponseToMismatch,
		},
		{
			name: "AnotherIssuer",
			haveChange: func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.response.Issuer.Value = "https://other.example.com"
			}, expected: saml.ErrIssuerMismatch,
		},
		{
			name: "DestinationOfAnotherServiceProvider",
			haveChange: func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.response.Destination = "https://other.example.com/acs"
			}, expected: saml.ErrDestinationMismatch,
		},
		{
			name: "ResponseSignedWithAKeyOfOnlyAnotherRole",
			haveChange: func(f *attributeQueryFixture, a *attributeAnswer) {
				f.authnAuthority().KeyDescriptors, a.assertionKey = nil, nil
			}, expected: saml.ErrServerError,
		},
		{
			name:       "ResponseSignedWithAnotherKey",
			haveChange: func(f *attributeQueryFixture, a *attributeAnswer) { a.responseKey = f.otherKey }, expected: saml.ErrInvalidSignature,
		},
		{
			name:       "AnotherPrincipal",
			haveChange: func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertion.Subject.NameID.Value = "mallory" }, expected: saml.ErrInvalidResponse,
		},
		{
			name: "OldAssertion",
			haveChange: func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.assertion.IssueInstant = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
			}, expected: saml.ErrResponseExpired,
		},
		{
			name: "AnotherAudience",
			haveChange: func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.assertion.Conditions.AudienceRestrictions[0].Audiences[0].Value = "https://other.example.com"
			}, expected: saml.ErrAudienceMismatch,
		},
		{
			name:       "AssertionWithoutAnAuthnStatement",
			haveChange: func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertion.AuthnStatements = nil }, expected: saml.ErrInvalidResponse,
		},
		{
			name: "OneAssertionOfTwoWithoutAnAuthnStatement",
			haveChange: func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.copies = 2
				a.last = func(assertion *saml.Assertion) { assertion.AuthnStatements = nil }
			}, expected: saml.ErrInvalidResponse,
		},
		{
			name:             "AnotherSession",
			haveSessionIndex: "index-one", expected: saml.ErrInvalidResponse,
		},
		{
			name:          "AnotherClass",
			haveRequested: &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{weakClass}}, expected: saml.ErrInvalidResponse,
		},
		{
			name:          "AClassForADeclaration",
			haveRequested: &saml.RequestedAuthnContext{AuthnContextDeclRefs: []string{strongClass}}, expected: saml.ErrInvalidResponse,
		},
		{
			name: "ErrorStatus",
			haveChange: func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.response.Status.StatusCode = saml.StatusCode{Value: saml.StatusResponder, StatusCode: &saml.StatusCode{Value: saml.StatusNoAuthnContext}}
			}, expected: saml.ErrReceivedStatus,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAuthnQueryFixture(t)
			a := f.newAuthnAnswer(t)

			if tc.haveChange != nil {
				tc.haveChange(f, a)
			}

			result, err := f.parseAuthn(t, a.bytes(t, f), tc.haveSessionIndex, tc.haveRequested)
			require.ErrorIs(t, err, tc.expected)
			assert.Nil(t, result)
			assert.NotContains(t, err.Error(), f.nameID.Value)
		})
	}
}

func TestSPRefusesAuthnQueryAnswerWithoutAQuery(t *testing.T) {
	f := newAuthnQueryFixture(t)
	a := f.newAuthnAnswer(t)
	a.response.InResponseTo = ""
	answer := a.bytes(t, f)

	for _, query := range []*saml.AuthnQuery{nil, {Destination: authnQueryServiceTestURL}} {
		_, err := f.sp.ParseXMLAuthnQueryResponse(context.Background(), answer, query, f.nameID)
		assert.ErrorIs(t, err, saml.ErrInResponseToMismatch)
	}
}

func newAuthnQueryFixture(t *testing.T) *attributeQueryFixture {
	t.Helper()

	f := newAttributeQueryFixture(t)
	f.answer = func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		f.idp.test.IDP.ServeAuthnQuery(w, r)

		return w.Result(), nil
	}

	return f
}

func (f *attributeQueryFixture) authnAuthority() *saml.AuthnAuthorityDescriptor {
	return &spStore(f.sp).IDPMetadata.AuthnAuthorityDescriptors[0]
}

func (f *attributeQueryFixture) newAuthnAnswer(t *testing.T) *attributeAnswer {
	t.Helper()

	a := f.newAnswer(t)
	a.assertion.AttributeStatements = nil
	a.assertion.AuthnStatements = []saml.AuthnStatement{{
		AuthnInstant: saml.RelaxedTime{Time: testNow().Add(-time.Minute)},
		SessionIndex: "index-two",
		AuthnContext: saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{Value: strongClass}},
	}}

	return a
}

func (f *attributeQueryFixture) parseAuthn(t *testing.T, answer []byte, sessionIndex string, requested *saml.RequestedAuthnContext) (*samlsp.AuthnQueryResult, error) {
	t.Helper()

	query := &saml.AuthnQuery{ID: attributeQueryTestID, Destination: authnQueryServiceTestURL, SessionIndex: sessionIndex, RequestedAuthnContext: requested}

	return f.sp.ParseXMLAuthnQueryResponse(context.Background(), answer, query, f.nameID)
}
