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
	for name, tc := range map[string]struct {
		configure    func(f *attributeQueryFixture)
		sessionIndex string
		requested    *saml.RequestedAuthnContext
		indexes      []string
	}{
		"every session":        {indexes: []string{"index-one", "index-two"}},
		"one session":          {sessionIndex: "index-two", indexes: []string{"index-two"}},
		"a context":            {requested: &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}}, indexes: []string{"index-two"}},
		"no such session":      {sessionIndex: "index-none"},
		"no such context":      {requested: &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{weakClass}}},
		"no signature method":  {configure: func(f *attributeQueryFixture) { spConfig(f.sp).SignatureMethod = "" }, indexes: []string{"index-one", "index-two"}},
		"encrypted identifier": {configure: func(f *attributeQueryFixture) { spConfig(f.sp).EncryptNameID = true }, indexes: []string{"index-one", "index-two"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAuthnQueryFixture(t)
			if tc.configure != nil {
				tc.configure(f)
			}

			result, err := f.sp.QueryAuthentications(context.Background(), f.nameID, tc.sessionIndex, tc.requested)
			require.NoError(t, err)
			assert.Equal(t, []saml.NameID{f.nameID}, f.idp.provider.nameIDs)

			var indexes []string
			for _, statement := range result.AuthnStatements {
				indexes = append(indexes, statement.SessionIndex)
			}

			assert.Equal(t, tc.indexes, indexes)

			if len(tc.indexes) == 0 {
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
	for name, tc := range map[string]struct {
		configure func(f *attributeQueryFixture)
		requested *saml.RequestedAuthnContext
		err       error
		reason    string
	}{
		"no NameID": {
			configure: func(f *attributeQueryFixture) { f.nameID.Value = "" },
			reason:    "NameID is empty",
		},
		"no authentication authority": {
			configure: func(f *attributeQueryFixture) { spStore(f.sp).IDPMetadata.AuthnAuthorityDescriptors = nil },
			err:       saml.ErrAuthnQuery,
			reason:    "no AuthnQueryService",
		},
		"no SOAP endpoint": {
			configure: func(f *attributeQueryFixture) {
				f.authnAuthority().AuthnQueryServices[0].Binding = saml.HTTPPostBinding
			},
			err:    saml.ErrAuthnQuery,
			reason: "no AuthnQueryService",
		},
		"plain http endpoint": {
			configure: func(f *attributeQueryFixture) {
				f.authnAuthority().AuthnQueryServices[0].Location = "http://idp.example.com/saml/authn-query"
			},
			err:    saml.ErrInsecureEndpoint,
			reason: "not https",
		},
		"expired authentication authority": {
			configure: func(f *attributeQueryFixture) {
				f.authnAuthority().ValidUntil = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
			},
			err:    saml.ErrAuthnQuery,
			reason: "no AuthnQueryService",
		},
		"nothing to encrypt the NameID to": {
			configure: func(f *attributeQueryFixture) {
				spConfig(f.sp).EncryptNameID = true
				f.authnAuthority().KeyDescriptors = nil
			},
			reason: "no encryption key",
		},
		"a context of no reference": {
			requested: &saml.RequestedAuthnContext{},
			reason:    "lists no AuthnContextClassRef or AuthnContextDeclRef",
		},
		"a context of both kinds of reference": {
			requested: &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{strongClass}, AuthnContextDeclRefs: []string{"urn:decl"}},
			reason:    "both",
		},
		"a context of an unknown comparison": {
			requested: &saml.RequestedAuthnContext{Comparison: "stronger", AuthnContextClassRefs: []string{strongClass}},
			reason:    `comparison "stronger"`,
		},
		"a context of an empty reference": {
			requested: &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{" "}},
			reason:    "empty",
		},
		"expired metadata": {
			configure: func(f *attributeQueryFixture) {
				spStore(f.sp).IDPMetadata.ValidUntil = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
			},
			err:    saml.ErrIDPMetadataExpired,
			reason: "expired",
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAuthnQueryFixture(t)
			if tc.configure != nil {
				tc.configure(f)
			}

			result, err := f.sp.QueryAuthentications(context.Background(), f.nameID, "", tc.requested)
			require.ErrorContains(t, err, tc.reason)
			assert.Nil(t, result)
			assert.Empty(t, f.requests)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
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
	for name, tc := range map[string]struct {
		sessionIndex string
		requested    *saml.RequestedAuthnContext
		change       func(f *attributeQueryFixture, a *attributeAnswer)
	}{
		"signed Response":  {change: func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertionKey = nil }},
		"signed Assertion": {change: func(_ *attributeQueryFixture, a *attributeAnswer) { a.responseKey = nil }},
		"encrypted, signed Assertion": {change: func(_ *attributeQueryFixture, a *attributeAnswer) {
			a.responseKey, a.encrypt = nil, true
		}},
		"the session of the query": {sessionIndex: "index-two"},
		"one statement of the session among others": {sessionIndex: "index-one", change: func(_ *attributeQueryFixture, a *attributeAnswer) {
			a.assertion.AuthnStatements = append(a.assertion.AuthnStatements, saml.AuthnStatement{AuthnInstant: saml.RelaxedTime{Time: testNow()}, SessionIndex: "index-one"})
		}},
		"the session of the query in the second assertion": {sessionIndex: "index-one", change: func(_ *attributeQueryFixture, a *attributeAnswer) {
			a.copies = 2
			a.last = func(assertion *saml.Assertion) { assertion.AuthnStatements[0].SessionIndex = "index-one" }
		}},
		"the class of the query": {requested: &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{weakClass, strongClass}}},
		"the declaration of the query": {requested: &saml.RequestedAuthnContext{Comparison: saml.AuthnContextComparisonExact, AuthnContextDeclRefs: []string{"urn:decl"}}, change: func(_ *attributeQueryFixture, a *attributeAnswer) {
			a.assertion.AuthnStatements[0].AuthnContext.AuthnContextDeclRef = &saml.AuthnContextDeclRef{Value: "urn:decl"}
		}},
		"a comparison that the authority decides": {requested: &saml.RequestedAuthnContext{Comparison: saml.AuthnContextComparisonMinimum, AuthnContextClassRefs: []string{"urn:other"}}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAuthnQueryFixture(t)
			a := f.newAuthnAnswer(t)

			if tc.change != nil {
				tc.change(f, a)
			}

			result, err := f.parseAuthn(t, a.bytes(t, f), tc.sessionIndex, tc.requested)
			require.NoError(t, err)
			require.NotEmpty(t, result.Assertions)
			assert.Equal(t, "index-two", result.AuthnStatements[0].SessionIndex)
		})
	}
}

func TestSPRefusesAuthnQueryAnswer(t *testing.T) {
	for name, tc := range map[string]struct {
		sessionIndex string
		requested    *saml.RequestedAuthnContext
		change       func(f *attributeQueryFixture, a *attributeAnswer)
		err          error
	}{
		"nothing signed": {
			change: func(_ *attributeQueryFixture, a *attributeAnswer) { a.responseKey, a.assertionKey = nil, nil }, err: saml.ErrSignatureRequired,
		},
		"answer to another query": {
			change: func(_ *attributeQueryFixture, a *attributeAnswer) { a.response.InResponseTo = "id-other" }, err: saml.ErrInResponseToMismatch,
		},
		"another Issuer": {
			change: func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.response.Issuer.Value = "https://other.example.com"
			}, err: saml.ErrIssuerMismatch,
		},
		"Destination of another service provider": {
			change: func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.response.Destination = "https://other.example.com/acs"
			}, err: saml.ErrDestinationMismatch,
		},
		"Response signed with a key of only another role": {
			change: func(f *attributeQueryFixture, a *attributeAnswer) {
				f.authnAuthority().KeyDescriptors, a.assertionKey = nil, nil
			}, err: saml.ErrServerError,
		},
		"Response signed with another key": {
			change: func(f *attributeQueryFixture, a *attributeAnswer) { a.responseKey = f.otherKey }, err: saml.ErrInvalidSignature,
		},
		"another principal": {
			change: func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertion.Subject.NameID.Value = "mallory" }, err: saml.ErrInvalidResponse,
		},
		"old Assertion": {
			change: func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.assertion.IssueInstant = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
			}, err: saml.ErrResponseExpired,
		},
		"another audience": {
			change: func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.assertion.Conditions.AudienceRestrictions[0].Audiences[0].Value = "https://other.example.com"
			}, err: saml.ErrAudienceMismatch,
		},
		"Assertion without an AuthnStatement": {
			change: func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertion.AuthnStatements = nil }, err: saml.ErrInvalidResponse,
		},
		"one Assertion of two without an AuthnStatement": {
			change: func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.copies = 2
				a.last = func(assertion *saml.Assertion) { assertion.AuthnStatements = nil }
			}, err: saml.ErrInvalidResponse,
		},
		"another session": {
			sessionIndex: "index-one", err: saml.ErrInvalidResponse,
		},
		"another class": {
			requested: &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{weakClass}}, err: saml.ErrInvalidResponse,
		},
		"a class for a declaration": {
			requested: &saml.RequestedAuthnContext{AuthnContextDeclRefs: []string{strongClass}}, err: saml.ErrInvalidResponse,
		},
		"error status": {
			change: func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.response.Status.StatusCode = saml.StatusCode{Value: saml.StatusResponder, StatusCode: &saml.StatusCode{Value: saml.StatusNoAuthnContext}}
			}, err: saml.ErrReceivedStatus,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAuthnQueryFixture(t)
			a := f.newAuthnAnswer(t)

			if tc.change != nil {
				tc.change(f, a)
			}

			result, err := f.parseAuthn(t, a.bytes(t, f), tc.sessionIndex, tc.requested)
			require.ErrorIs(t, err, tc.err)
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
