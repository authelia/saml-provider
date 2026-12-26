// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/xmlutil"
)

func TestSPRequestsAssertions(t *testing.T) {
	f := newAttributeQueryFixture(t)

	queried, err := f.sp.QueryAttributes(context.Background(), f.nameID)
	require.NoError(t, err)
	require.Len(t, queried.Assertions, 1)

	id := queried.Assertions[0].ID

	for name, tc := range map[string]struct {
		ids      []string
		expected []string
	}{
		"an assertion of a query": {ids: []string{id}, expected: []string{id}},
		"an unknown assertion":    {ids: []string{"id-unknown"}},
		"known and unknown":       {ids: []string{"id-unknown", id}, expected: []string{id}},
	} {
		t.Run(name, func(t *testing.T) {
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

	_, _, message, err := parseSOAPEnvelope(f.bodies[0])
	require.NoError(t, err)
	assert.Equal(t, xmlutil.SAMLProtocolNS, message.NamespaceURI())
	assert.Equal(t, "AssertionIDRequest", message.Tag)
	assert.Equal(t, assertionIDRequestTestURL, message.SelectAttrValue("Destination", ""))
	assert.Equal(t, []string{"Issuer", "Signature", "AssertionIDRef", "AssertionIDRef"}, childTags(message))
	assert.Equal(t, samlAssertionNS, message.ChildElements()[2].NamespaceURI())
	assert.Equal(t, "id-two", message.ChildElements()[3].Text())
}

func TestSPMakesAssertionIDRequest(t *testing.T) {
	f := newAssertionIDRequestFixture(t)

	request, err := f.sp.MakeAssertionIDRequest(context.Background(), "id-one")
	require.NoError(t, err)
	assert.Equal(t, []AssertionIDRef{{Value: "id-one"}}, request.AssertionIDRefs)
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

	answer, err := spPostSOAP(context.Background(), f.sp, request.Destination, request.SoapRequest(), ErrAssertionIDRequest)
	require.NoError(t, err)

	result, err := f.sp.ParseXMLAssertionIDRequestResponse(context.Background(), answer, request)
	require.NoError(t, err)
	assert.Empty(t, result.Assertions)
}

func TestSPSendsAssertionIDRequestToTheFirstRoleWithTheService(t *testing.T) {
	f := newAssertionIDRequestFixture(t)
	spStore(f.sp).IDPMetadata.IDPSSODescriptors[0].AssertionIDRequestServices = []Endpoint{{Binding: URIBinding, Location: "https://idp.example.com/saml/assertion"}}
	f.authnAuthority().AssertionIDRequestServices = []Endpoint{{Binding: SOAPBinding, Location: "https://idp.example.com/saml/authn-assertion-id"}}

	request, err := f.sp.MakeAssertionIDRequest(context.Background(), "id-one")
	require.NoError(t, err)
	assert.Equal(t, "https://idp.example.com/saml/authn-assertion-id", request.Destination)

	f.authnAuthority().AssertionIDRequestServices = nil

	request, err = f.sp.MakeAssertionIDRequest(context.Background(), "id-one")
	require.NoError(t, err)
	assert.Equal(t, assertionIDRequestTestURL, request.Destination)
}

func TestSPRefusesToSendAssertionIDRequest(t *testing.T) {
	for name, tc := range map[string]struct {
		configure func(f *attributeQueryFixture)
		ids       []string
		err       error
		reason    string
	}{
		"no ID": {
			reason: "no assertion ID",
		},
		"an empty ID": {
			ids:    []string{""},
			reason: "not an NCName",
		},
		"an ID that is not an NCName": {
			ids:    []string{"id one"},
			reason: "not an NCName",
		},
		"an ID twice": {
			ids:    []string{"id-one", "id-two", "id-one"},
			reason: "twice",
		},
		"no service": {
			configure: func(f *attributeQueryFixture) {
				spStore(f.sp).IDPMetadata.IDPSSODescriptors[0].AssertionIDRequestServices = nil
				f.authnAuthority().AssertionIDRequestServices = nil
				f.authority().AssertionIDRequestServices = nil
			},
			ids:    []string{"id-one"},
			err:    ErrAssertionIDRequest,
			reason: "no AssertionIDRequestService",
		},
		"only the URI binding": {
			configure: func(f *attributeQueryFixture) {
				uri := []Endpoint{{Binding: URIBinding, Location: "https://idp.example.com/saml/assertion"}}
				spStore(f.sp).IDPMetadata.IDPSSODescriptors[0].AssertionIDRequestServices = uri
				f.authnAuthority().AssertionIDRequestServices = uri
				f.authority().AssertionIDRequestServices = uri
			},
			ids:    []string{"id-one"},
			err:    ErrAssertionIDRequest,
			reason: "no AssertionIDRequestService",
		},
		"plain http endpoint": {
			configure: func(f *attributeQueryFixture) {
				spStore(f.sp).IDPMetadata.IDPSSODescriptors[0].AssertionIDRequestServices[0].Location = "http://idp.example.com/saml/assertion-id"
			},
			ids:    []string{"id-one"},
			err:    ErrInsecureEndpoint,
			reason: "not https",
		},
		"expired metadata": {
			configure: func(f *attributeQueryFixture) {
				spStore(f.sp).IDPMetadata.ValidUntil = RelaxedTime{Time: testNow().Add(-time.Hour)}
			},
			ids:    []string{"id-one"},
			err:    ErrIDPMetadataExpired,
			reason: "expired",
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAssertionIDRequestFixture(t)
			if tc.configure != nil {
				tc.configure(f)
			}

			result, err := f.sp.RequestAssertions(context.Background(), tc.ids...)
			require.ErrorContains(t, err, tc.reason)
			assert.Nil(t, result)
			assert.Empty(t, f.requests)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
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
	assert.ErrorIs(t, err, ErrAssertionIDRequest)
}

func TestSPAcceptsAssertionIDRequestAnswer(t *testing.T) {
	for name, change := range map[string]func(f *attributeQueryFixture, a *attributeAnswer, r *AssertionIDRequest){
		"signed Response":  func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) { a.assertionKey = nil },
		"signed Assertion": func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) { a.responseKey = nil },
		"encrypted, signed Assertion": func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
			a.responseKey, a.encrypt = nil, true
		},
		"an old Assertion that is still valid": func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
			a.assertion.IssueInstant = RelaxedTime{Time: testNow().Add(-time.Hour)}
		},
		"an Assertion of any principal": func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
			a.assertion.Subject.NameID.Value = "mallory"
		},
		"an Assertion of no principal": func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
			a.assertion.Subject = nil
		},
		"a bearer confirmation for another Recipient": func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
			a.assertion.Subject.SubjectConfirmations = []SubjectConfirmation{{
				Method:                  bearerSubjectConfirmationMethod,
				SubjectConfirmationData: &SubjectConfirmationData{Recipient: "https://other.example.com/acs"},
			}}
		},
		"an ID with whitespace in the request": func(_ *attributeQueryFixture, _ *attributeAnswer, r *AssertionIDRequest) {
			r.AssertionIDRefs[0].Value = " id-assertion\n"
		},
		"two Assertions": func(_ *attributeQueryFixture, a *attributeAnswer, r *AssertionIDRequest) {
			a.copies = 2

			r.AssertionIDRefs = append(r.AssertionIDRefs, AssertionIDRef{Value: "id-assertion-again"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAssertionIDRequestFixture(t)
			a := f.newAnswer(t)
			request := f.assertionIDRequest()
			change(f, a, request)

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
	for name, tc := range map[string]struct {
		change func(f *attributeQueryFixture, a *attributeAnswer, r *AssertionIDRequest)
		err    error
	}{
		"nothing signed": {
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
				a.responseKey, a.assertionKey = nil, nil
			}, ErrSignatureRequired,
		},
		"unsigned without an Assertion": {
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
				a.responseKey, a.copies = nil, 0
			}, ErrSignatureRequired,
		},
		"answer to another request": {
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
				a.response.InResponseTo = "id-other"
			}, ErrInResponseToMismatch,
		},
		"another Issuer": {
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
				a.response.Issuer.Value = "https://other.example.com"
			}, ErrIssuerMismatch,
		},
		"old Response": {
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
				a.response.IssueInstant = RelaxedTime{Time: testNow().Add(-time.Hour)}
			}, ErrResponseExpired,
		},
		"Destination of another service provider": {
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
				a.response.Destination = "https://other.example.com/acs"
			}, ErrDestinationMismatch,
		},
		"error status": {
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
				a.response.Status.StatusCode = StatusCode{Value: StatusResponder, StatusCode: &StatusCode{Value: StatusTooManyResponses}}
			}, ErrReceivedStatus,
		},
		"Response signed with a key of only another role": {
			func(f *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
				spStore(f.sp).IDPMetadata.IDPSSODescriptors[0].KeyDescriptors, a.assertionKey = nil, nil
			}, ErrServerError,
		},
		"Assertion signed with another key": {
			func(f *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
				a.responseKey, a.assertionKey = nil, f.otherKey
			}, ErrInvalidSignature,
		},
		"an Assertion that was not requested": {
			func(_ *attributeQueryFixture, _ *attributeAnswer, r *AssertionIDRequest) {
				r.AssertionIDRefs[0].Value = "id-other"
			}, ErrInvalidResponse,
		},
		"an Assertion of two that was not requested": {
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) { a.copies = 2 }, ErrInvalidResponse,
		},
		"the same Assertion twice": {
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
				a.copies = 2
				a.last = func(assertion *Assertion) { assertion.ID = "id-assertion" }
			}, ErrInvalidResponse,
		},
		"Assertion of another version": {
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) { a.assertion.Version = "1.1" }, ErrVersionMismatch,
		},
		"Assertion of another issuer": {
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
				a.assertion.Issuer.Value = "https://other.example.com"
			}, ErrIssuerMismatch,
		},
		"Assertion from the future": {
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
				a.assertion.IssueInstant = RelaxedTime{Time: testNow().Add(time.Hour)}
			}, ErrResponseNotYetValid,
		},
		"expired Conditions": {
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
				a.assertion.Conditions.NotOnOrAfter = RelaxedTime{Time: testNow().Add(-time.Hour)}
			}, ErrResponseExpired,
		},
		"Conditions of the future": {
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
				a.assertion.Conditions.NotBefore = RelaxedTime{Time: testNow().Add(time.Hour)}
			}, ErrResponseNotYetValid,
		},
		"another audience": {
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
				a.assertion.Conditions.AudienceRestrictions[0].Audiences[0].Value = "https://other.example.com"
			}, ErrAudienceMismatch,
		},
		"no Conditions": {
			func(_ *attributeQueryFixture, a *attributeAnswer, _ *AssertionIDRequest) {
				a.assertion.Conditions = nil
			}, ErrAudienceMismatch,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAssertionIDRequestFixture(t)
			a := f.newAnswer(t)
			request := f.assertionIDRequest()
			tc.change(f, a, request)

			result, err := f.sp.ParseXMLAssertionIDRequestResponse(context.Background(), a.bytes(t, f), request)
			require.ErrorIs(t, err, tc.err)
			assert.Nil(t, result)
		})
	}
}

func TestSPRefusesAssertionIDRequestAnswerWithoutARequest(t *testing.T) {
	f := newAssertionIDRequestFixture(t)
	a := f.newAnswer(t)
	a.response.InResponseTo = ""
	answer := a.bytes(t, f)

	for _, request := range []*AssertionIDRequest{nil, {Destination: assertionIDRequestTestURL}} {
		_, err := f.sp.ParseXMLAssertionIDRequestResponse(context.Background(), answer, request)
		assert.ErrorIs(t, err, ErrInResponseToMismatch)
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

func (f *attributeQueryFixture) assertionIDRequest() *AssertionIDRequest {
	return &AssertionIDRequest{
		ID:              attributeQueryTestID,
		Destination:     assertionIDRequestTestURL,
		AssertionIDRefs: []AssertionIDRef{{Value: "id-assertion"}},
	}
}
