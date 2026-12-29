// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlutil"
	"authelia.com/provider/saml/samlsp"
)

func TestSPQueriesAttributes(t *testing.T) {
	testCases := []struct {
		name           string
		haveConfigure  func(f *attributeQueryFixture)
		haveAttributes []saml.Attribute
		expected       []string
	}{
		{name: "EveryAttribute", expected: []string{"alice@example.com", "Smith"}},
		{name: "OneAttribute", haveAttributes: []saml.Attribute{{Name: mailAttributeName, NameFormat: uriAttrNameFormat}}, expected: []string{"alice@example.com"}},
		{name: "NothingToState", haveAttributes: []saml.Attribute{{Name: "unknown"}}},
		{name: "NoSignatureMethod", haveConfigure: func(f *attributeQueryFixture) { spConfig(f.sp).SignatureMethod = "" }, expected: []string{"alice@example.com", "Smith"}},
		{name: "EncryptedIdentifier", haveConfigure: func(f *attributeQueryFixture) { spConfig(f.sp).EncryptNameID = true }, expected: []string{"alice@example.com", "Smith"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAttributeQueryFixture(t)
			if tc.haveConfigure != nil {
				tc.haveConfigure(f)
			}

			result, err := f.sp.QueryAttributes(context.Background(), f.nameID, tc.haveAttributes...)
			require.NoError(t, err)

			var values []string
			for _, attribute := range result.Attributes {
				values = append(values, queryAttributeValues(attribute)...)
			}

			assert.ElementsMatch(t, tc.expected, values)
			assert.Equal(t, []saml.NameID{f.nameID}, f.idp.provider.nameIDs)

			if len(tc.expected) == 0 {
				assert.Empty(t, result.Assertions)

				return
			}

			require.Len(t, result.Assertions, 1)
			assert.Equal(t, f.nameID, *result.Assertions[0].Subject.NameID)
		})
	}
}

func TestSPSendsAttributeQueryOnSOAP(t *testing.T) {
	f := newAttributeQueryFixture(t)

	_, err := f.sp.QueryAttributes(context.Background(), f.nameID, saml.Attribute{Name: mailAttributeName, NameFormat: uriAttrNameFormat})
	require.NoError(t, err)
	require.Len(t, f.requests, 1)

	request := f.requests[0]
	assert.Equal(t, http.MethodPost, request.Method)
	assert.Equal(t, attributeServiceTestURL, request.URL.String())
	assert.Equal(t, "text/xml; charset=utf-8", request.Header.Get("Content-Type"))
	assert.Equal(t, `"http://www.oasis-open.org/committees/security"`, request.Header.Get("SOAPAction"))
	assert.Equal(t, "no-cache, no-store", request.Header.Get("Cache-Control"))
	assert.Equal(t, "no-cache", request.Header.Get("Pragma"))

	_, _, message, err := samlcore.ParseSOAPEnvelope(f.bodies[0])
	require.NoError(t, err)
	assert.Equal(t, xmlutil.SAMLProtocolNS, message.NamespaceURI())
	assert.Equal(t, "AttributeQuery", message.Tag)
	assert.Equal(t, attributeServiceTestURL, message.SelectAttrValue("Destination", ""))

	children := message.ChildElements()

	tags := make([]string, len(children))
	for i, child := range children {
		tags[i] = child.Tag
	}

	assert.Equal(t, []string{"Issuer", "Signature", "Subject", "Attribute"}, tags)
	assert.Equal(t, spConfig(f.sp).MetadataURL.String(), message.FindElement("./Issuer").Text())
}

func TestSPMakesAttributeQuery(t *testing.T) {
	persistent := string(saml.PersistentNameIDFormat)

	testCases := []struct {
		name     string
		nameID   func(idp, sp string) saml.NameID
		expected func(idp, sp string) saml.NameID
	}{
		{
			"PersistentWithoutQualifiers",
			func(_, _ string) saml.NameID { return saml.NameID{Format: persistent, Value: "p"} },
			func(idp, sp string) saml.NameID {
				return saml.NameID{Format: persistent, Value: "p", NameQualifier: idp, SPNameQualifier: sp}
			},
		},
		{
			"PersistentOfAnAffiliation",
			func(_, _ string) saml.NameID {
				return saml.NameID{Format: persistent, Value: "p", SPNameQualifier: "affiliation"}
			},
			func(idp, _ string) saml.NameID {
				return saml.NameID{Format: persistent, Value: "p", NameQualifier: idp, SPNameQualifier: "affiliation"}
			},
		},
		{
			"AnotherFormat",
			func(_, _ string) saml.NameID {
				return saml.NameID{Format: string(saml.EmailAddressNameIDFormat), Value: "a"}
			},
			func(_, _ string) saml.NameID {
				return saml.NameID{Format: string(saml.EmailAddressNameIDFormat), Value: "a"}
			},
		},
		{
			"NoFormat",
			func(_, _ string) saml.NameID { return saml.NameID{Value: "a"} },
			func(_, _ string) saml.NameID { return saml.NameID{Value: "a"} },
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAttributeQueryFixture(t)
			idp, sp := spStore(f.sp).IDPMetadata.EntityID, spConfig(f.sp).MetadataURL.String()

			query, err := f.sp.MakeAttributeQuery(context.Background(), tc.nameID(idp, sp))
			require.NoError(t, err)
			assert.Equal(t, tc.expected(idp, sp), *query.Subject.NameID)
			assert.NotNil(t, query.Signature)
		})
	}
}

func TestSPAttributeQueryHidesAnEncryptedNameID(t *testing.T) {
	f := newAttributeQueryFixture(t)
	spConfig(f.sp).EncryptNameID = true
	spStore(f.sp).IDPMetadata.IDPSSODescriptors[0].KeyDescriptors = nil

	query, err := f.sp.MakeAttributeQuery(context.Background(), f.nameID)
	require.NoError(t, err)
	assert.Nil(t, query.Subject.NameID)
	assert.NotNil(t, query.Subject.EncryptedID)
	assert.NotContains(t, samlcore.ElementToString(query.Element()), f.nameID.Value)
}

func TestSPWithoutAKeySendsAnUnsignedAttributeQuery(t *testing.T) {
	f := newAttributeQueryFixture(t)
	spConfig(f.sp).Key, spConfig(f.sp).SignatureMethod = nil, ""
	spConfig(f.sp).SendUnsignedAuthnRequests = true

	query, err := f.sp.MakeAttributeQuery(context.Background(), f.nameID)
	require.NoError(t, err)
	assert.Nil(t, query.Signature)
}

func TestSPRefusesToSendAttributeQuery(t *testing.T) {
	testCases := []struct {
		name           string
		haveConfigure  func(f *attributeQueryFixture)
		haveAttributes []saml.Attribute
		expectedErr    error
		expectedReason string
	}{
		{
			name:           "NoNameID",
			haveConfigure:  func(f *attributeQueryFixture) { f.nameID.Value = "" },
			expectedReason: "NameID is empty",
		},
		{
			name:           "AttributeWithoutAName",
			haveAttributes: []saml.Attribute{{NameFormat: uriAttrNameFormat}},
			expectedErr:    saml.ErrInvalidAttribute,
			expectedReason: "no Name",
		},
		{
			name:           "AttributeNamedTwice",
			haveAttributes: []saml.Attribute{{Name: "a"}, {Name: "a", NameFormat: saml.AttributeNameFormatUnspecified}},
			expectedErr:    saml.ErrInvalidAttribute,
			expectedReason: "twice",
		},
		{
			name:           "NoAttributeAuthority",
			haveConfigure:  func(f *attributeQueryFixture) { spStore(f.sp).IDPMetadata.AttributeAuthorityDescriptors = nil },
			expectedErr:    saml.ErrAttributeQuery,
			expectedReason: "no AttributeService",
		},
		{
			name:           "NoSOAPEndpoint",
			haveConfigure:  func(f *attributeQueryFixture) { f.authority().AttributeServices[0].Binding = saml.HTTPPostBinding },
			expectedErr:    saml.ErrAttributeQuery,
			expectedReason: "no AttributeService",
		},
		{
			name: "PlainHTTPEndpoint",
			haveConfigure: func(f *attributeQueryFixture) {
				f.authority().AttributeServices[0].Location = "http://idp.example.com/saml/attributes"
			},
			expectedErr:    saml.ErrInsecureEndpoint,
			expectedReason: "not https",
		},
		{
			name: "ExpiredAttributeAuthority",
			haveConfigure: func(f *attributeQueryFixture) {
				f.authority().ValidUntil = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
			},
			expectedErr:    saml.ErrAttributeQuery,
			expectedReason: "no AttributeService",
		},
		{
			name: "NothingToEncryptTheNameIDTo",
			haveConfigure: func(f *attributeQueryFixture) {
				spConfig(f.sp).EncryptNameID = true
				f.authority().KeyDescriptors = nil
			},
			expectedReason: "no encryption key",
		},
		{
			name:           "ASignatureMethodWithoutAKey",
			haveConfigure:  func(f *attributeQueryFixture) { spConfig(f.sp).Key = nil },
			expectedReason: "Key is not set",
		},
		{
			name:           "ASignatureMethodOfAnotherKey",
			haveConfigure:  func(f *attributeQueryFixture) { spConfig(f.sp).SignatureMethod = dsig.ECDSASHA256SignatureMethod },
			expectedReason: "requires an ECDSA key",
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
			f := newAttributeQueryFixture(t)
			if tc.haveConfigure != nil {
				tc.haveConfigure(f)
			}

			result, err := f.sp.QueryAttributes(context.Background(), f.nameID, tc.haveAttributes...)
			require.ErrorContains(t, err, tc.expectedReason)
			assert.Nil(t, result)
			assert.Empty(t, f.requests)

			if tc.expectedErr != nil {
				assert.ErrorIs(t, err, tc.expectedErr)
			}
		})
	}
}

func TestSPQueriesTheAttributeAuthorityThatHasNotExpired(t *testing.T) {
	f := newAttributeQueryFixture(t)
	expired := *f.authority()
	expired.ValidUntil = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
	expired.AttributeServices = []saml.Endpoint{{Binding: saml.SOAPBinding, Location: "https://old.example.com/saml/attributes"}}
	spStore(f.sp).IDPMetadata.AttributeAuthorityDescriptors = []saml.AttributeAuthorityDescriptor{expired, *f.authority()}
	spStore(f.sp).IDPMetadata.IDPSSODescriptors = nil

	result, err := f.sp.QueryAttributes(context.Background(), f.nameID)
	require.NoError(t, err)
	assert.Len(t, result.Attributes, 2)
	assert.Equal(t, attributeServiceTestURL, f.requests[0].URL.String())
}

func TestSPRefusesAnAttributeQueryAnswerReceivedAfterTheMetadataExpired(t *testing.T) {
	f := newAttributeQueryFixture(t)
	clock := newFakeClockAt(testNow())
	spConfig(f.sp).Clock = clock
	spConfig(f.sp).MaxClockSkew = time.Second
	spStore(f.sp).IDPMetadata.ValidUntil = saml.RelaxedTime{Time: testNow().Add(time.Second)}

	answer := f.answer
	f.answer = func(r *http.Request) (*http.Response, error) {
		clock.Advance(3 * time.Second)

		return answer(r)
	}

	result, err := f.sp.QueryAttributes(context.Background(), f.nameID)
	assert.ErrorIs(t, err, saml.ErrIDPMetadataExpired)
	assert.Nil(t, result)
	assert.Len(t, f.requests, 1)
}

func TestSPAllowsInsecureAttributeQuery(t *testing.T) {
	f := newAttributeQueryFixture(t)
	f.authority().AttributeServices[0].Location = "http://idp.example.com/saml/attributes"
	spConfig(f.sp).AllowInsecureQuery = true

	query, err := f.sp.MakeAttributeQuery(context.Background(), f.nameID)
	require.NoError(t, err)
	assert.Equal(t, "http://idp.example.com/saml/attributes", query.Destination)

	f.authority().AttributeServices[0].Location = "/saml/attributes"
	_, err = f.sp.MakeAttributeQuery(context.Background(), f.nameID)
	assert.ErrorIs(t, err, saml.ErrInsecureEndpoint)
}

func TestSPAttributeQueryTransport(t *testing.T) {
	failure := errors.New("no route")

	testCases := []struct {
		name           string
		have           func(*http.Request) (*http.Response, error)
		expectedErr    error
		expectedReason string
	}{
		{
			"NotReached",
			func(*http.Request) (*http.Response, error) { return nil, failure }, failure, "no route",
		},
		{
			"SOAPFault",
			func(*http.Request) (*http.Response, error) {
				return httpAnswer(http.StatusInternalServerError, "<fault/>"), nil
			},
			saml.ErrAttributeQuery, "HTTP status 500",
		},
		{
			"Redirect",
			func(*http.Request) (*http.Response, error) {
				response := httpAnswer(http.StatusTemporaryRedirect, "")
				response.Header.Set("Location", "https://other.example.com/")

				return response, nil
			},
			saml.ErrAttributeQuery, "HTTP status 307",
		},
		{
			"NotXML",
			func(*http.Request) (*http.Response, error) { return httpAnswer(http.StatusOK, "no"), nil },
			saml.ErrMalformedRequest, "not a SOAP 1.1 Envelope",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAttributeQueryFixture(t)
			f.answer = tc.have

			_, err := f.sp.QueryAttributes(context.Background(), f.nameID)
			require.ErrorContains(t, err, tc.expectedReason)
			assert.ErrorIs(t, err, tc.expectedErr)
			assert.Len(t, f.requests, 1)
		})
	}
}

func TestSPAttributeQueryLimitsResponseSize(t *testing.T) {
	previous := samlcore.MaxSOAPResponseSize
	samlcore.MaxSOAPResponseSize = 1024

	t.Cleanup(func() { samlcore.MaxSOAPResponseSize = previous })

	f := newAttributeQueryFixture(t)
	f.answer = func(*http.Request) (*http.Response, error) {
		return httpAnswer(http.StatusOK, strings.Repeat(" ", 1025)), nil
	}

	_, err := f.sp.QueryAttributes(context.Background(), f.nameID)
	assert.ErrorIs(t, err, saml.ErrAttributeQuery)
	assert.ErrorContains(t, err, "larger than 1024 bytes")
}

func TestSPAttributeQueryUsesTheContext(t *testing.T) {
	f := newAttributeQueryFixture(t)
	f.answer = func(r *http.Request) (*http.Response, error) { return nil, r.Context().Err() }

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := f.sp.QueryAttributes(ctx, f.nameID)
	assert.ErrorIs(t, err, context.Canceled)
}

func TestSPAcceptsAttributeQueryAnswer(t *testing.T) {
	testCases := []struct {
		name string
		have func(f *attributeQueryFixture, a *attributeAnswer)
	}{
		{name: "SignedResponse", have: func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertionKey = nil }},
		{name: "SignedAssertion", have: func(_ *attributeQueryFixture, a *attributeAnswer) { a.responseKey = nil }},
		{name: "BothSigned", have: func(*attributeQueryFixture, *attributeAnswer) {}},
		{name: "EncryptedSignedAssertion", have: func(_ *attributeQueryFixture, a *attributeAnswer) { a.responseKey, a.encrypt = nil, true }},
		{name: "DestinationOfTheEntityID", have: func(f *attributeQueryFixture, a *attributeAnswer) {
			a.response.Destination = spConfig(f.sp).MetadataURL.String()
		}},
		{name: "DestinationOfTheACS", have: func(f *attributeQueryFixture, a *attributeAnswer) {
			a.response.Destination = spConfig(f.sp).AcsURL.String()
		}},
		{name: "IssuerWithoutAFormat", have: func(_ *attributeQueryFixture, a *attributeAnswer) { a.response.Issuer.Format = "" }},
		{name: "PersistentWithoutQualifiers", have: func(_ *attributeQueryFixture, a *attributeAnswer) {
			a.assertion.Subject.NameID.NameQualifier, a.assertion.Subject.NameID.SPNameQualifier = "", ""
		}},
		{name: "UnspecifiedWrittenOut", have: func(f *attributeQueryFixture, a *attributeAnswer) {
			f.nameID = saml.NameID{Value: "alice"}
			a.assertion.Subject.NameID = &saml.NameID{Value: "alice", Format: string(saml.UnspecifiedNameIDFormat)}
		}},
		{name: "SenderVouchesConfirmation", have: func(_ *attributeQueryFixture, a *attributeAnswer) {
			a.assertion.Subject.SubjectConfirmations = []saml.SubjectConfirmation{{Method: "urn:oasis:names:tc:SAML:2.0:cm:sender-vouches"}}
		}},
		{name: "CertificateThatIsConfigured", have: func(f *attributeQueryFixture, _ *attributeAnswer) {
			f.authority().KeyDescriptors = nil
			spConfig(f.sp).IDPCertificate = new(base64.StdEncoding.EncodeToString(f.idpCertificate().Raw))
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAttributeQueryFixture(t)
			a := f.newAnswer(t)
			tc.have(f, a)

			result, err := f.parse(t, a.bytes(t, f))
			require.NoError(t, err)
			require.Len(t, result.Assertions, 1)
			require.Len(t, result.Attributes, 1)
			assert.Equal(t, []string{"alice@example.com"}, queryAttributeValues(result.Attributes[0]))
		})
	}
}

func TestSPAcceptsTheSameAssertionInTwoAnswers(t *testing.T) {
	f := newAttributeQueryFixture(t)

	for _, id := range []string{"id-one", "id-two"} {
		a := f.newAnswer(t)
		a.response.ID, a.response.InResponseTo = id+"-response", id

		result, err := f.sp.ParseXMLAttributeQueryResponse(context.Background(), a.bytes(t, f), &saml.AttributeQuery{ID: id, Destination: attributeServiceTestURL}, f.nameID)
		require.NoError(t, err)
		require.Len(t, result.Assertions, 1)
		assert.Equal(t, "id-assertion", result.Assertions[0].ID)
	}
}

func TestSPVerifiesAnAnswerWithTheKeysOfTheQueriedAuthority(t *testing.T) {
	f := newAttributeQueryFixture(t)
	_, certificate := propagationServiceProviderKey(t)
	other := *f.authority()
	other.KeyDescriptors = []saml.KeyDescriptor{signingKeyDescriptor(encodeCertificate(certificate))}
	other.AttributeServices = []saml.Endpoint{{Binding: saml.SOAPBinding, Location: "https://other.example.com/saml/attributes"}}
	spStore(f.sp).IDPMetadata.AttributeAuthorityDescriptors = []saml.AttributeAuthorityDescriptor{other, *f.authority()}

	_, err := f.parse(t, f.newAnswer(t).bytes(t, f))
	require.NoError(t, err)

	a := f.newAnswer(t)
	a.responseKey, a.assertionKey = f.otherKey, f.otherKey
	_, err = f.parse(t, a.bytes(t, f))
	require.ErrorIs(t, err, saml.ErrInvalidSignature)

	spStore(f.sp).IDPMetadata.AttributeAuthorityDescriptors = []saml.AttributeAuthorityDescriptor{other}
	_, err = f.parse(t, f.newAnswer(t).bytes(t, f))
	assert.ErrorIs(t, err, saml.ErrServerError)
}

func TestSPKeepsTheOrderOfQueriedAssertions(t *testing.T) {
	f := newAttributeQueryFixture(t)
	a := f.newAnswer(t)
	a.responseKey, a.copies, a.encrypt = nil, 2, true
	a.last = func(assertion *saml.Assertion) {
		a.encrypt = false
		assertion.AttributeStatements[0].Attributes[0].Name = "last"
	}

	result, err := f.parse(t, a.bytes(t, f))
	require.NoError(t, err)
	require.Len(t, result.Attributes, 2)
	assert.Equal(t, mailAttributeName, result.Attributes[0].Name)
	assert.Equal(t, "last", result.Attributes[1].Name)
}

func TestSPIgnoresTheConfirmationsOfAQueriedAssertion(t *testing.T) {
	f := newAttributeQueryFixture(t)
	encryptedID, err := otherKeyEncrypter(t, f.idp.test).EncryptNameID(&f.nameID)
	require.NoError(t, err)

	a := f.newAnswer(t)
	a.assertion.Subject.SubjectConfirmations = []saml.SubjectConfirmation{{Method: "urn:oasis:names:tc:SAML:2.0:cm:sender-vouches", EncryptedID: encryptedID}}

	result, err := f.parse(t, a.bytes(t, f))
	require.NoError(t, err)
	require.Len(t, result.Assertions, 1)
	assert.Empty(t, result.Assertions[0].Subject.SubjectConfirmations)

	a = f.newAnswer(t)
	a.assertion.Subject.EncryptedID = encryptedID
	_, err = f.parse(t, a.bytes(t, f))
	assert.ErrorIs(t, err, saml.ErrDecryptionFailed)
}

func TestSPReturnsTheAttributesOfEveryAssertion(t *testing.T) {
	f := newAttributeQueryFixture(t)
	a := f.newAnswer(t)
	a.responseKey, a.copies = nil, 2

	result, err := f.parse(t, a.bytes(t, f))
	require.NoError(t, err)
	require.Len(t, result.Assertions, 2)
	assert.Equal(t, "id-assertion", result.Assertions[0].ID)
	assert.Equal(t, "id-assertion-again", result.Assertions[1].ID)
	assert.Len(t, result.Attributes, 2)
}

func TestSPLimitsTheAssertionsOfAnUnsignedAnswer(t *testing.T) {
	attributes := func(t *testing.T, change func(a *attributeAnswer)) (int, error) {
		t.Helper()

		f := newAttributeQueryFixture(t)
		a := f.newAnswer(t)
		change(a)

		result, err := f.parse(t, a.bytes(t, f))
		if err != nil {
			return 0, err
		}

		return len(result.Assertions), nil
	}

	authentications := func(t *testing.T, change func(a *attributeAnswer)) (int, error) {
		t.Helper()

		f := newAuthnQueryFixture(t)
		a := f.newAuthnAnswer(t)
		change(a)

		result, err := f.parseAuthn(t, a.bytes(t, f), "", nil)
		if err != nil {
			return 0, err
		}

		return len(result.Assertions), nil
	}

	assertions := func(t *testing.T, change func(a *attributeAnswer)) (int, error) {
		t.Helper()

		f := newAssertionIDRequestFixture(t)
		a := f.newAnswer(t)
		change(a)

		request := f.assertionIDRequest()
		request.AssertionIDRefs = append(request.AssertionIDRefs, saml.AssertionIDRef{Value: "id-assertion-again"})

		result, err := f.sp.ParseXMLAssertionIDRequestResponse(context.Background(), a.bytes(t, f), request)
		if err != nil {
			return 0, err
		}

		return len(result.Assertions), nil
	}

	testCases := []struct {
		name     string
		ask      func(t *testing.T, change func(a *attributeAnswer)) (int, error)
		have     func(a *attributeAnswer)
		expected string
		count    int
	}{
		{name: "AttributesAtTheLimit", ask: attributes, have: func(a *attributeAnswer) { a.responseKey, a.copies = nil, 32 }, count: 32},
		{
			name: "AttributesOverTheLimit", ask: attributes, have: func(a *attributeAnswer) { a.responseKey, a.copies = nil, 33 },
			expected: "has 33 assertions, more than the 32 that are accepted",
		},
		{
			name: "EncryptedAttributesOverTheLimit", ask: attributes, have: func(a *attributeAnswer) { a.responseKey, a.copies, a.encrypt = nil, 33, true },
			expected: "has 33 assertions, more than the 32 that are accepted",
		},
		{
			name: "OverTheLimitWithNothingSigned", ask: attributes, have: func(a *attributeAnswer) { a.responseKey, a.assertionKey, a.copies = nil, nil, 33 },
			expected: "has 33 assertions, more than the 32 that are accepted",
		},
		{name: "SignedAttributesOverTheLimit", ask: attributes, have: func(a *attributeAnswer) { a.copies = 33 }, count: 33},
		{name: "AuthenticationsAtTheLimit", ask: authentications, have: func(a *attributeAnswer) { a.responseKey, a.copies = nil, 32 }, count: 32},
		{
			name: "AuthenticationsOverTheLimit", ask: authentications, have: func(a *attributeAnswer) { a.responseKey, a.copies = nil, 33 },
			expected: "has 33 assertions, more than the 32 that are accepted",
		},
		{name: "AsManyAssertionsAsRequested", ask: assertions, have: func(a *attributeAnswer) { a.responseKey, a.copies = nil, 2 }, count: 2},
		{
			name: "MoreAssertionsThanRequested", ask: assertions, have: func(a *attributeAnswer) { a.responseKey, a.copies = nil, 3 },
			expected: "has 3 assertions, more than the 2 that are accepted",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			count, err := tc.ask(t, tc.have)
			if tc.expected != "" {
				require.ErrorIs(t, err, saml.ErrInvalidResponse)
				assert.ErrorContains(t, err, tc.expected)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.count, count)
		})
	}
}

func TestSPRefusesAttributeQueryAnswer(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(f *attributeQueryFixture, a *attributeAnswer)
		expected error
	}{
		{
			"NothingSigned",
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.responseKey, a.assertionKey = nil, nil }, saml.ErrSignatureRequired,
		},
		{
			"UnsignedWithoutAnAssertion",
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.responseKey, a.copies = nil, 0 }, saml.ErrSignatureRequired,
		},
		{
			"ResponseSignedWithAnotherKey",
			func(f *attributeQueryFixture, a *attributeAnswer) { a.responseKey = f.otherKey }, saml.ErrInvalidSignature,
		},
		{
			"AssertionSignedWithAnotherKey",
			func(f *attributeQueryFixture, a *attributeAnswer) { a.responseKey, a.assertionKey = nil, f.otherKey }, saml.ErrInvalidSignature,
		},
		{
			"InvalidSignatureInASignedResponse",
			func(f *attributeQueryFixture, a *attributeAnswer) { a.assertionKey = f.otherKey }, saml.ErrInvalidSignature,
		},
		{
			"OneInvalidAssertionOfTwo",
			func(f *attributeQueryFixture, a *attributeAnswer) {
				a.copies = 2
				a.last = func(assertion *saml.Assertion) { assertion.Subject.NameID.Value = "mallory" }
			}, saml.ErrInvalidResponse,
		},
		{
			"ResponseSignedWithAKeyOfOnlyTheSingleSignOnRole",
			func(f *attributeQueryFixture, a *attributeAnswer) {
				f.authority().KeyDescriptors, a.assertionKey = nil, nil
			}, saml.ErrServerError,
		},
		{
			"AssertionSignedWithAKeyOfOnlyTheSingleSignOnRole",
			func(f *attributeQueryFixture, a *attributeAnswer) {
				f.authority().KeyDescriptors, a.responseKey = nil, nil
			}, saml.ErrServerError,
		},
		{
			"CBCInAnUnsignedResponse",
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.responseKey, a.encrypt, a.cbc = nil, true, true }, saml.ErrDecryptionFailed,
		},
		{
			"ResponseOfAnotherVersion",
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.response.Version = "1.1" }, saml.ErrVersionMismatch,
		},
		{
			"AssertionOfAnotherVersion",
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertion.Version = "1.1" }, saml.ErrVersionMismatch,
		},
		{
			"AnswerToAnotherQuery",
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.response.InResponseTo = "id-other" }, saml.ErrInResponseToMismatch,
		},
		{
			"AnswerToNoQuery",
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.response.InResponseTo = "" }, saml.ErrInResponseToMismatch,
		},
		{
			"OldResponse",
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.response.IssueInstant = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
			}, saml.ErrResponseExpired,
		},
		{
			"ResponseFromTheFuture",
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.response.IssueInstant = saml.RelaxedTime{Time: testNow().Add(time.Hour)}
			}, saml.ErrResponseNotYetValid,
		},
		{
			"NoIssuer",
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.response.Issuer = nil }, saml.ErrIssuerMismatch,
		},
		{
			"AnotherIssuer",
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.response.Issuer.Value = "https://other.example.com"
			}, saml.ErrIssuerMismatch,
		},
		{
			"IssuerOfAnotherFormat",
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.response.Issuer.Format = string(saml.EmailAddressNameIDFormat)
			}, saml.ErrIssuerMismatch,
		},
		{
			"DestinationOfAnotherServiceProvider",
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.response.Destination = "https://other.example.com/acs"
			}, saml.ErrDestinationMismatch,
		},
		{
			"ErrorStatus",
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.response.Status.StatusCode = saml.StatusCode{Value: saml.StatusRequester, StatusCode: &saml.StatusCode{Value: saml.StatusRequestDenied}}
			}, saml.ErrReceivedStatus,
		},
		{
			"AssertionOfAnotherIssuer",
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.assertion.Issuer.Value = "https://other.example.com"
			}, saml.ErrIssuerMismatch,
		},
		{
			"OldAssertion",
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.assertion.IssueInstant = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
			}, saml.ErrResponseExpired,
		},
		{
			"ExpiredConditions",
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.assertion.Conditions.NotOnOrAfter = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
			}, saml.ErrResponseExpired,
		},
		{
			"ConditionsOfTheFuture",
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.assertion.Conditions.NotBefore = saml.RelaxedTime{Time: testNow().Add(time.Hour)}
			}, saml.ErrResponseNotYetValid,
		},
		{
			"AnotherAudience",
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.assertion.Conditions.AudienceRestrictions[0].Audiences[0].Value = "https://other.example.com"
			}, saml.ErrAudienceMismatch,
		},
		{
			"NoSubject",
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertion.Subject = nil }, saml.ErrInvalidResponse,
		},
		{
			"NoNameID",
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertion.Subject.NameID = nil }, saml.ErrInvalidResponse,
		},
		{
			"AnotherPrincipal",
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertion.Subject.NameID.Value = "mallory" }, saml.ErrInvalidResponse,
		},
		{
			"AnotherFormat",
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.assertion.Subject.NameID.Format = string(saml.TransientNameIDFormat)
			}, saml.ErrInvalidResponse,
		},
		{
			"AnotherNameQualifier",
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertion.Subject.NameID.NameQualifier = "other" }, saml.ErrInvalidResponse,
		},
		{
			"AnotherSPNameQualifier",
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.assertion.Subject.NameID.SPNameQualifier = "other"
			}, saml.ErrInvalidResponse,
		},
		{
			"AnotherSPProvidedID",
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertion.Subject.NameID.SPProvidedID = "other" }, saml.ErrInvalidResponse,
		},
		{
			"QualifierLeftOutOfAnotherFormat",
			func(f *attributeQueryFixture, a *attributeAnswer) {
				f.nameID.Format = string(saml.TransientNameIDFormat)
				a.assertion.Subject.NameID.Format = string(saml.TransientNameIDFormat)
				a.assertion.Subject.NameID.NameQualifier = ""
			}, saml.ErrInvalidResponse,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAttributeQueryFixture(t)
			a := f.newAnswer(t)
			tc.have(f, a)

			result, err := f.parse(t, a.bytes(t, f))
			require.ErrorIs(t, err, tc.expected)
			assert.Nil(t, result)
			assert.NotContains(t, err.Error(), f.nameID.Value)
		})
	}
}

func TestSPRefusesAttributeQueryAnswerEnvelope(t *testing.T) {
	testCases := []struct {
		name string
		have func(envelope string) string
	}{
		{name: "NoEnvelope", have: func(envelope string) string {
			return envelope[strings.Index(envelope, "<samlp:Response"):strings.Index(envelope, "</soapenv:Body>")]
		}},
		{name: "AnotherEnvelopeNamespace", have: func(envelope string) string {
			return strings.ReplaceAll(envelope, xmlutil.SOAPEnvelopeNS, "http://www.w3.org/2003/05/soap-envelope")
		}},
		{name: "AnotherElementBesideIt", have: func(envelope string) string {
			return strings.Replace(envelope, "</soapenv:Body>", "<other/></soapenv:Body>", 1)
		}},
		{name: "AnotherMessage", have: func(string) string {
			return `<soapenv:Envelope xmlns:soapenv="` + xmlutil.SOAPEnvelopeNS + `"><soapenv:Body><soapenv:Fault/></soapenv:Body></soapenv:Envelope>`
		}},
		{name: "TwoHeaders", have: func(envelope string) string {
			return strings.Replace(envelope, "<soapenv:Body>", "<soapenv:Header/><soapenv:Header/><soapenv:Body>", 1)
		}},
		{name: "HeaderAfterTheBody", have: func(envelope string) string {
			return strings.Replace(envelope, "</soapenv:Body>", "</soapenv:Body><soapenv:Header/>", 1)
		}},
		{name: "HeaderThatMustBeUnderstood", have: func(envelope string) string {
			return strings.Replace(envelope, "<soapenv:Body>", `<soapenv:Header><a:b xmlns:a="urn:a" soapenv:mustUnderstand="1"/></soapenv:Header><soapenv:Body>`, 1)
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAttributeQueryFixture(t)
			envelope := string(f.newAnswer(t).bytes(t, f))
			changed := tc.have(envelope)
			require.NotEqual(t, envelope, changed)

			_, err := f.parse(t, []byte(changed))
			assert.ErrorIs(t, err, saml.ErrMalformedRequest)
		})
	}
}

func TestSPAcceptsAttributeQueryAnswerWithAHeader(t *testing.T) {
	f := newAttributeQueryFixture(t)
	envelope := string(f.newAnswer(t).bytes(t, f))
	envelope = strings.Replace(envelope, "<soapenv:Body>", `<soapenv:Header><a:b xmlns:a="urn:a"/></soapenv:Header><soapenv:Body>`, 1)
	envelope = strings.Replace(envelope, "</soapenv:Body>", `</soapenv:Body><a:b xmlns:a="urn:a"/>`, 1)

	_, err := f.parse(t, []byte(envelope))
	assert.NoError(t, err)
}

func TestSPRefusesAttributeQueryAnswerWithoutAQuery(t *testing.T) {
	f := newAttributeQueryFixture(t)
	a := f.newAnswer(t)
	a.response.InResponseTo = ""
	answer := a.bytes(t, f)

	for _, query := range []*saml.AttributeQuery{nil, {Destination: attributeServiceTestURL}} {
		_, err := f.sp.ParseXMLAttributeQueryResponse(context.Background(), answer, query, f.nameID)
		assert.ErrorIs(t, err, saml.ErrInResponseToMismatch)
	}
}

func TestSPSingleSignOnDoesNotUseTheAttributeAuthority(t *testing.T) {
	f := newAttributeQueryFixture(t)
	a := f.newAnswer(t)
	a.assertion.Subject.SubjectConfirmations = []saml.SubjectConfirmation{{
		Method: samlcore.BearerSubjectConfirmationMethod,
		SubjectConfirmationData: &saml.SubjectConfirmationData{
			InResponseTo: attributeQueryTestID,
			Recipient:    spConfig(f.sp).AcsURL.String(),
			NotOnOrAfter: saml.RelaxedTime{Time: testNow().Add(time.Minute)},
		},
	}}
	a.assertion.AuthnStatements = []saml.AuthnStatement{{AuthnInstant: saml.RelaxedTime{Time: testNow()}}}
	a.response.Destination = spConfig(f.sp).AcsURL.String()
	response := samlcore.ElementToString(a.element(t, f))

	_, err := f.sp.ParseXMLResponse(context.Background(), []byte(response), []string{attributeQueryTestID}, spConfig(f.sp).AcsURL)
	require.NoError(t, privateError(err))

	spStore(f.sp).ReplayStore = saml.NewMemoryReplayStore(8)
	spStore(f.sp).IDPMetadata.IDPSSODescriptors[0].KeyDescriptors = nil
	_, err = f.sp.ParseXMLResponse(context.Background(), []byte(response), []string{attributeQueryTestID}, spConfig(f.sp).AcsURL)
	assert.ErrorIs(t, err, saml.ErrServerError)
}

func TestSPSingleSignOnRefusesAttributeQueryAnswer(t *testing.T) {
	f := newAttributeQueryFixture(t)
	a := f.newAnswer(t)
	a.response.Destination = spConfig(f.sp).AcsURL.String()

	_, err := f.sp.ParseXMLResponse(context.Background(), []byte(samlcore.ElementToString(a.element(t, f))), []string{attributeQueryTestID}, spConfig(f.sp).AcsURL)
	assert.ErrorContains(t, privateError(err), "bearer SubjectConfirmation")
}

type attributeQueryFixture struct {
	idp      *queryFixture
	sp       *samlsp.Provider
	nameID   saml.NameID
	otherKey *rsa.PrivateKey

	answer   func(*http.Request) (*http.Response, error)
	requests []*http.Request
	bodies   [][]byte
}

func newAttributeQueryFixture(t *testing.T) *attributeQueryFixture {
	t.Helper()

	idp := newQueryFixture(t)
	idp.requestAttributes(requested(mailAttributeName, uriAttrNameFormat), requested("urn:oid:2.5.4.4", uriAttrNameFormat))

	f := &attributeQueryFixture{idp: idp, sp: &idp.test.SP, nameID: *idp.subject().NameID}
	f.otherKey, _ = propagationServiceProviderKey(t)
	spStore(f.sp).IDPMetadata = idp.test.IDP.Metadata(context.Background())
	f.answer = func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		idp.test.IDP.ServeAttributeQuery(w, r)

		return w.Result(), nil
	}
	spConfig(f.sp).HTTPClient = &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}

		f.requests, f.bodies = append(f.requests, r), append(f.bodies, body)

		received := r.Clone(r.Context())
		received.Body = io.NopCloser(bytes.NewReader(body))

		return f.answer(received)
	})}

	return f
}

func (f *attributeQueryFixture) authority() *saml.AttributeAuthorityDescriptor {
	return &spStore(f.sp).IDPMetadata.AttributeAuthorityDescriptors[0]
}

func (f *attributeQueryFixture) idpCertificate() *x509.Certificate {
	return f.idp.test.Config().SigningKeys[0].Certificate
}

func (f *attributeQueryFixture) parse(t *testing.T, answer []byte) (*samlsp.AttributeQueryResult, error) {
	t.Helper()

	return f.sp.ParseXMLAttributeQueryResponse(context.Background(), answer, &saml.AttributeQuery{ID: attributeQueryTestID, Destination: attributeServiceTestURL}, f.nameID)
}

type attributeAnswer struct {
	response  *saml.Response
	assertion *saml.Assertion

	responseKey, assertionKey *rsa.PrivateKey

	copies       int
	last         func(*saml.Assertion)
	encrypt, cbc bool
}

func (f *attributeQueryFixture) newAnswer(t *testing.T) *attributeAnswer {
	t.Helper()

	key := mustParsePrivateKey(golden.Get(t, "keys/idp_key.pem")).(*rsa.PrivateKey)
	issuer := saml.Issuer{Format: string(saml.EntityNameIDFormat), Value: spStore(f.sp).IDPMetadata.EntityID}
	nameID := f.nameID

	return &attributeAnswer{
		response: &saml.Response{
			ID: "id-response", InResponseTo: attributeQueryTestID, Version: "2.0", IssueInstant: saml.RelaxedTime{Time: testNow()}, Issuer: &issuer,
			Status: saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}},
		},
		assertion: &saml.Assertion{
			ID: "id-assertion", Version: "2.0", IssueInstant: saml.RelaxedTime{Time: testNow()}, Issuer: issuer, Subject: &saml.Subject{NameID: &nameID},
			Conditions: &saml.Conditions{
				NotBefore: saml.RelaxedTime{Time: testNow()}, NotOnOrAfter: saml.RelaxedTime{Time: testNow().Add(time.Minute)},
				AudienceRestrictions: []saml.AudienceRestriction{{Audiences: []saml.Audience{{Value: spConfig(f.sp).MetadataURL.String()}}}},
			},
			AttributeStatements: []saml.AttributeStatement{{Attributes: []saml.Attribute{{
				Name: mailAttributeName, NameFormat: uriAttrNameFormat, Values: []saml.AttributeValue{{Type: "xs:string", Value: "alice@example.com"}},
			}}}},
		},
		responseKey: key, assertionKey: key, copies: 1,
	}
}

func (a *attributeAnswer) element(t *testing.T, f *attributeQueryFixture) *etree.Element {
	t.Helper()

	responseEl, err := a.response.Element()
	require.NoError(t, err)

	for i := range a.copies {
		if i > 0 {
			a.assertion.ID += "-again"

			if a.last != nil {
				a.last(a.assertion)
			}
		}

		assertionEl, err := a.assertion.Element()
		require.NoError(t, err)

		assertionEl.CreateAttr("Version", a.assertion.Version)
		assertionEl = signAnswer(t, f, assertionEl, a.assertionKey)

		if a.encrypt {
			assertionEl = f.encryptAssertion(t, assertionEl, a.cbc)
		}

		responseEl.AddChild(assertionEl)
	}

	return signAnswer(t, f, responseEl, a.responseKey)
}

func (a *attributeAnswer) bytes(t *testing.T, f *attributeQueryFixture) []byte {
	t.Helper()

	buf, err := xmlutil.NewSOAPMessage(nil, a.element(t, f)).WriteToBytes()
	require.NoError(t, err)

	return buf
}

func (f *attributeQueryFixture) encryptAssertion(t *testing.T, assertionEl *etree.Element, cbc bool) *etree.Element {
	t.Helper()

	method := "http://www.w3.org/2009/xmlenc11#aes128-gcm"
	if cbc {
		method = "http://www.w3.org/2001/04/xmlenc#aes128-cbc"
	}

	policy, err := samlcore.NewEncryptionPolicy("samlidp.Config", false, nil, nil, nil, nil)
	require.NoError(t, err)

	encrypter, err := policy.EncrypterFor([]saml.EncryptionMethod{{Algorithm: method}}, samlcore.EncryptionChoice{}, spConfig(f.sp).Certificate.PublicKey)
	require.NoError(t, err)

	encryptedEl, err := (&samlcore.ElementEncrypter{Certificate: spConfig(f.sp).Certificate, Encrypter: encrypter, Recipient: spConfig(f.sp).MetadataURL.String()}).EncryptAssertion(assertionEl)
	require.NoError(t, err)

	return encryptedEl
}

func signAnswer(t *testing.T, f *attributeQueryFixture, el *etree.Element, key *rsa.PrivateKey) *etree.Element {
	t.Helper()

	if key == nil {
		return el
	}

	signer := samlsp.Provider{Store: &samlsp.Store{}, Config: &samlsp.Config{Key: key, Certificate: f.idpCertificate(), SignatureMethod: dsig.RSASHA256SignatureMethod}}

	return signQueryElement(t, &signer, el)
}

func httpAnswer(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}
