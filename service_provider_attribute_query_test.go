// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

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

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestSPQueriesAttributes(t *testing.T) {
	for name, tc := range map[string]struct {
		configure  func(f *attributeQueryFixture)
		attributes []Attribute
		values     []string
	}{
		"every attribute":      {values: []string{"alice@example.com", "Smith"}},
		"one attribute":        {attributes: []Attribute{{Name: mailAttributeName, NameFormat: uriAttrNameFormat}}, values: []string{"alice@example.com"}},
		"nothing to state":     {attributes: []Attribute{{Name: "unknown"}}},
		"no signature method":  {configure: func(f *attributeQueryFixture) { spConfig(f.sp).SignatureMethod = "" }, values: []string{"alice@example.com", "Smith"}},
		"encrypted identifier": {configure: func(f *attributeQueryFixture) { spConfig(f.sp).EncryptNameID = true }, values: []string{"alice@example.com", "Smith"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAttributeQueryFixture(t)
			if tc.configure != nil {
				tc.configure(f)
			}

			result, err := f.sp.QueryAttributes(context.Background(), f.nameID, tc.attributes...)
			require.NoError(t, err)

			var values []string
			for _, attribute := range result.Attributes {
				values = append(values, queryAttributeValues(attribute)...)
			}

			assert.ElementsMatch(t, tc.values, values)
			assert.Equal(t, []NameID{f.nameID}, f.idp.provider.nameIDs)

			if len(tc.values) == 0 {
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

	_, err := f.sp.QueryAttributes(context.Background(), f.nameID, Attribute{Name: mailAttributeName, NameFormat: uriAttrNameFormat})
	require.NoError(t, err)
	require.Len(t, f.requests, 1)

	request := f.requests[0]
	assert.Equal(t, http.MethodPost, request.Method)
	assert.Equal(t, attributeServiceTestURL, request.URL.String())
	assert.Equal(t, "text/xml; charset=utf-8", request.Header.Get("Content-Type"))
	assert.Equal(t, `"http://www.oasis-open.org/committees/security"`, request.Header.Get("SOAPAction"))
	assert.Equal(t, "no-cache, no-store", request.Header.Get("Cache-Control"))
	assert.Equal(t, "no-cache", request.Header.Get("Pragma"))

	_, _, message, err := parseSOAPEnvelope(f.bodies[0])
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
	persistent := string(PersistentNameIDFormat)

	for name, tc := range map[string]struct {
		nameID   func(idp, sp string) NameID
		expected func(idp, sp string) NameID
	}{
		"persistent without qualifiers": {
			func(_, _ string) NameID { return NameID{Format: persistent, Value: "p"} },
			func(idp, sp string) NameID {
				return NameID{Format: persistent, Value: "p", NameQualifier: idp, SPNameQualifier: sp}
			},
		},
		"persistent of an affiliation": {
			func(_, _ string) NameID {
				return NameID{Format: persistent, Value: "p", SPNameQualifier: "affiliation"}
			},
			func(idp, _ string) NameID {
				return NameID{Format: persistent, Value: "p", NameQualifier: idp, SPNameQualifier: "affiliation"}
			},
		},
		"another format": {
			func(_, _ string) NameID { return NameID{Format: string(EmailAddressNameIDFormat), Value: "a"} },
			func(_, _ string) NameID { return NameID{Format: string(EmailAddressNameIDFormat), Value: "a"} },
		},
		"no format": {
			func(_, _ string) NameID { return NameID{Value: "a"} },
			func(_, _ string) NameID { return NameID{Value: "a"} },
		},
	} {
		t.Run(name, func(t *testing.T) {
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
	assert.NotContains(t, elementToString(query.Element()), f.nameID.Value)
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
	for name, tc := range map[string]struct {
		configure  func(f *attributeQueryFixture)
		attributes []Attribute
		err        error
		reason     string
	}{
		"no NameID": {
			configure: func(f *attributeQueryFixture) { f.nameID.Value = "" },
			reason:    "NameID is empty",
		},
		"attribute without a name": {
			attributes: []Attribute{{NameFormat: uriAttrNameFormat}},
			err:        ErrInvalidAttribute,
			reason:     "no Name",
		},
		"attribute named twice": {
			attributes: []Attribute{{Name: "a"}, {Name: "a", NameFormat: AttributeNameFormatUnspecified}},
			err:        ErrInvalidAttribute,
			reason:     "twice",
		},
		"no attribute authority": {
			configure: func(f *attributeQueryFixture) { spStore(f.sp).IDPMetadata.AttributeAuthorityDescriptors = nil },
			err:       ErrAttributeQuery,
			reason:    "no AttributeService",
		},
		"no SOAP endpoint": {
			configure: func(f *attributeQueryFixture) { f.authority().AttributeServices[0].Binding = HTTPPostBinding },
			err:       ErrAttributeQuery,
			reason:    "no AttributeService",
		},
		"plain http endpoint": {
			configure: func(f *attributeQueryFixture) {
				f.authority().AttributeServices[0].Location = "http://idp.example.com/saml/attributes"
			},
			err:    ErrInsecureEndpoint,
			reason: "not https",
		},
		"expired attribute authority": {
			configure: func(f *attributeQueryFixture) {
				f.authority().ValidUntil = RelaxedTime{Time: testNow().Add(-time.Hour)}
			},
			err:    ErrAttributeQuery,
			reason: "no AttributeService",
		},
		"nothing to encrypt the NameID to": {
			configure: func(f *attributeQueryFixture) {
				spConfig(f.sp).EncryptNameID = true
				f.authority().KeyDescriptors = nil
			},
			reason: "no encryption key",
		},
		"a signature method without a key": {
			configure: func(f *attributeQueryFixture) { spConfig(f.sp).Key = nil },
			reason:    "Key is not set",
		},
		"a signature method of another key": {
			configure: func(f *attributeQueryFixture) { spConfig(f.sp).SignatureMethod = dsig.ECDSASHA256SignatureMethod },
			reason:    "requires an ECDSA key",
		},
		"expired metadata": {
			configure: func(f *attributeQueryFixture) {
				spStore(f.sp).IDPMetadata.ValidUntil = RelaxedTime{Time: testNow().Add(-time.Hour)}
			},
			err:    ErrIDPMetadataExpired,
			reason: "expired",
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAttributeQueryFixture(t)
			if tc.configure != nil {
				tc.configure(f)
			}

			result, err := f.sp.QueryAttributes(context.Background(), f.nameID, tc.attributes...)
			require.ErrorContains(t, err, tc.reason)
			assert.Nil(t, result)
			assert.Empty(t, f.requests)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
			}
		})
	}
}

func TestSPQueriesTheAttributeAuthorityThatHasNotExpired(t *testing.T) {
	f := newAttributeQueryFixture(t)
	expired := *f.authority()
	expired.ValidUntil = RelaxedTime{Time: testNow().Add(-time.Hour)}
	expired.AttributeServices = []Endpoint{{Binding: SOAPBinding, Location: "https://old.example.com/saml/attributes"}}
	spStore(f.sp).IDPMetadata.AttributeAuthorityDescriptors = []AttributeAuthorityDescriptor{expired, *f.authority()}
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
	spStore(f.sp).IDPMetadata.ValidUntil = RelaxedTime{Time: testNow().Add(time.Second)}

	answer := f.answer
	f.answer = func(r *http.Request) (*http.Response, error) {
		clock.Advance(3 * time.Second)

		return answer(r)
	}

	result, err := f.sp.QueryAttributes(context.Background(), f.nameID)
	assert.ErrorIs(t, err, ErrIDPMetadataExpired)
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
	assert.ErrorIs(t, err, ErrInsecureEndpoint)
}

func TestSPAttributeQueryTransport(t *testing.T) {
	failure := errors.New("no route")

	for name, tc := range map[string]struct {
		answer func(*http.Request) (*http.Response, error)
		err    error
		reason string
	}{
		"not reached": {
			func(*http.Request) (*http.Response, error) { return nil, failure }, failure, "no route",
		},
		"SOAP fault": {
			func(*http.Request) (*http.Response, error) {
				return httpAnswer(http.StatusInternalServerError, "<fault/>"), nil
			},
			ErrAttributeQuery, "HTTP status 500",
		},
		"redirect": {
			func(*http.Request) (*http.Response, error) {
				response := httpAnswer(http.StatusTemporaryRedirect, "")
				response.Header.Set("Location", "https://other.example.com/")

				return response, nil
			},
			ErrAttributeQuery, "HTTP status 307",
		},
		"not XML": {
			func(*http.Request) (*http.Response, error) { return httpAnswer(http.StatusOK, "no"), nil },
			ErrMalformedRequest, "not a SOAP 1.1 Envelope",
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAttributeQueryFixture(t)
			f.answer = tc.answer

			_, err := f.sp.QueryAttributes(context.Background(), f.nameID)
			require.ErrorContains(t, err, tc.reason)
			assert.ErrorIs(t, err, tc.err)
			assert.Len(t, f.requests, 1)
		})
	}
}

func TestSPAttributeQueryLimitsResponseSize(t *testing.T) {
	previous := maxSOAPResponseSize
	maxSOAPResponseSize = 1024

	t.Cleanup(func() { maxSOAPResponseSize = previous })

	f := newAttributeQueryFixture(t)
	f.answer = func(*http.Request) (*http.Response, error) {
		return httpAnswer(http.StatusOK, strings.Repeat(" ", 1025)), nil
	}

	_, err := f.sp.QueryAttributes(context.Background(), f.nameID)
	assert.ErrorIs(t, err, ErrAttributeQuery)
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
	for name, change := range map[string]func(f *attributeQueryFixture, a *attributeAnswer){
		"signed Response":             func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertionKey = nil },
		"signed Assertion":            func(_ *attributeQueryFixture, a *attributeAnswer) { a.responseKey = nil },
		"both signed":                 func(*attributeQueryFixture, *attributeAnswer) {},
		"encrypted, signed Assertion": func(_ *attributeQueryFixture, a *attributeAnswer) { a.responseKey, a.encrypt = nil, true },
		"Destination of the entity ID": func(f *attributeQueryFixture, a *attributeAnswer) {
			a.response.Destination = spConfig(f.sp).MetadataURL.String()
		},
		"Destination of the ACS": func(f *attributeQueryFixture, a *attributeAnswer) {
			a.response.Destination = spConfig(f.sp).AcsURL.String()
		},
		"Issuer without a Format": func(_ *attributeQueryFixture, a *attributeAnswer) { a.response.Issuer.Format = "" },
		"persistent without qualifiers": func(_ *attributeQueryFixture, a *attributeAnswer) {
			a.assertion.Subject.NameID.NameQualifier, a.assertion.Subject.NameID.SPNameQualifier = "", ""
		},
		"unspecified written out": func(f *attributeQueryFixture, a *attributeAnswer) {
			f.nameID = NameID{Value: "alice"}
			a.assertion.Subject.NameID = &NameID{Value: "alice", Format: string(UnspecifiedNameIDFormat)}
		},
		"sender-vouches confirmation": func(_ *attributeQueryFixture, a *attributeAnswer) {
			a.assertion.Subject.SubjectConfirmations = []SubjectConfirmation{{Method: "urn:oasis:names:tc:SAML:2.0:cm:sender-vouches"}}
		},
		"certificate that is configured": func(f *attributeQueryFixture, _ *attributeAnswer) {
			f.authority().KeyDescriptors = nil
			spConfig(f.sp).IDPCertificate = new(base64.StdEncoding.EncodeToString(f.idpCertificate().Raw))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAttributeQueryFixture(t)
			a := f.newAnswer(t)
			change(f, a)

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

		result, err := f.sp.ParseXMLAttributeQueryResponse(context.Background(), a.bytes(t, f), &AttributeQuery{ID: id, Destination: attributeServiceTestURL}, f.nameID)
		require.NoError(t, err)
		require.Len(t, result.Assertions, 1)
		assert.Equal(t, "id-assertion", result.Assertions[0].ID)
	}
}

func TestSPVerifiesAnAnswerWithTheKeysOfTheQueriedAuthority(t *testing.T) {
	f := newAttributeQueryFixture(t)
	_, certificate := propagationServiceProviderKey(t)
	other := *f.authority()
	other.KeyDescriptors = []KeyDescriptor{signingKeyDescriptor(encodeCertificate(certificate))}
	other.AttributeServices = []Endpoint{{Binding: SOAPBinding, Location: "https://other.example.com/saml/attributes"}}
	spStore(f.sp).IDPMetadata.AttributeAuthorityDescriptors = []AttributeAuthorityDescriptor{other, *f.authority()}

	_, err := f.parse(t, f.newAnswer(t).bytes(t, f))
	require.NoError(t, err)

	a := f.newAnswer(t)
	a.responseKey, a.assertionKey = f.otherKey, f.otherKey
	_, err = f.parse(t, a.bytes(t, f))
	require.ErrorIs(t, err, ErrInvalidSignature)

	spStore(f.sp).IDPMetadata.AttributeAuthorityDescriptors = []AttributeAuthorityDescriptor{other}
	_, err = f.parse(t, f.newAnswer(t).bytes(t, f))
	assert.ErrorIs(t, err, ErrServerError)
}

func TestSPKeepsTheOrderOfQueriedAssertions(t *testing.T) {
	f := newAttributeQueryFixture(t)
	a := f.newAnswer(t)
	a.responseKey, a.copies, a.encrypt = nil, 2, true
	a.last = func(assertion *Assertion) {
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
	encryptedID, err := otherKeyEncrypter(t, f.idp.test).encryptNameID(&f.nameID)
	require.NoError(t, err)

	a := f.newAnswer(t)
	a.assertion.Subject.SubjectConfirmations = []SubjectConfirmation{{Method: "urn:oasis:names:tc:SAML:2.0:cm:sender-vouches", EncryptedID: encryptedID}}

	result, err := f.parse(t, a.bytes(t, f))
	require.NoError(t, err)
	require.Len(t, result.Assertions, 1)
	assert.Empty(t, result.Assertions[0].Subject.SubjectConfirmations)

	a = f.newAnswer(t)
	a.assertion.Subject.EncryptedID = encryptedID
	_, err = f.parse(t, a.bytes(t, f))
	assert.ErrorIs(t, err, ErrDecryptionFailed)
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

func TestSPRefusesAttributeQueryAnswer(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(f *attributeQueryFixture, a *attributeAnswer)
		err    error
	}{
		"nothing signed": {
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.responseKey, a.assertionKey = nil, nil }, ErrSignatureRequired,
		},
		"unsigned without an Assertion": {
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.responseKey, a.copies = nil, 0 }, ErrSignatureRequired,
		},
		"Response signed with another key": {
			func(f *attributeQueryFixture, a *attributeAnswer) { a.responseKey = f.otherKey }, ErrInvalidSignature,
		},
		"Assertion signed with another key": {
			func(f *attributeQueryFixture, a *attributeAnswer) { a.responseKey, a.assertionKey = nil, f.otherKey }, ErrInvalidSignature,
		},
		"invalid signature in a signed Response": {
			func(f *attributeQueryFixture, a *attributeAnswer) { a.assertionKey = f.otherKey }, ErrInvalidSignature,
		},
		"one invalid Assertion of two": {
			func(f *attributeQueryFixture, a *attributeAnswer) {
				a.copies = 2
				a.last = func(assertion *Assertion) { assertion.Subject.NameID.Value = "mallory" }
			}, ErrInvalidResponse,
		},
		"Response signed with a key of only the single sign-on role": {
			func(f *attributeQueryFixture, a *attributeAnswer) {
				f.authority().KeyDescriptors, a.assertionKey = nil, nil
			}, ErrServerError,
		},
		"Assertion signed with a key of only the single sign-on role": {
			func(f *attributeQueryFixture, a *attributeAnswer) {
				f.authority().KeyDescriptors, a.responseKey = nil, nil
			}, ErrServerError,
		},
		"CBC in an unsigned Response": {
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.responseKey, a.encrypt, a.cbc = nil, true, true }, ErrDecryptionFailed,
		},
		"Response of another version": {
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.response.Version = "1.1" }, ErrVersionMismatch,
		},
		"Assertion of another version": {
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertion.Version = "1.1" }, ErrVersionMismatch,
		},
		"answer to another query": {
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.response.InResponseTo = "id-other" }, ErrInResponseToMismatch,
		},
		"answer to no query": {
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.response.InResponseTo = "" }, ErrInResponseToMismatch,
		},
		"old Response": {
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.response.IssueInstant = RelaxedTime{Time: testNow().Add(-time.Hour)}
			}, ErrResponseExpired,
		},
		"Response from the future": {
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.response.IssueInstant = RelaxedTime{Time: testNow().Add(time.Hour)}
			}, ErrResponseNotYetValid,
		},
		"no Issuer": {
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.response.Issuer = nil }, ErrIssuerMismatch,
		},
		"another Issuer": {
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.response.Issuer.Value = "https://other.example.com"
			}, ErrIssuerMismatch,
		},
		"Issuer of another Format": {
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.response.Issuer.Format = string(EmailAddressNameIDFormat)
			}, ErrIssuerMismatch,
		},
		"Destination of another service provider": {
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.response.Destination = "https://other.example.com/acs"
			}, ErrDestinationMismatch,
		},
		"error status": {
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.response.Status.StatusCode = StatusCode{Value: StatusRequester, StatusCode: &StatusCode{Value: StatusRequestDenied}}
			}, ErrReceivedStatus,
		},
		"Assertion of another issuer": {
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.assertion.Issuer.Value = "https://other.example.com"
			}, ErrIssuerMismatch,
		},
		"old Assertion": {
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.assertion.IssueInstant = RelaxedTime{Time: testNow().Add(-time.Hour)}
			}, ErrResponseExpired,
		},
		"expired Conditions": {
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.assertion.Conditions.NotOnOrAfter = RelaxedTime{Time: testNow().Add(-time.Hour)}
			}, ErrResponseExpired,
		},
		"Conditions of the future": {
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.assertion.Conditions.NotBefore = RelaxedTime{Time: testNow().Add(time.Hour)}
			}, ErrResponseNotYetValid,
		},
		"another audience": {
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.assertion.Conditions.AudienceRestrictions[0].Audiences[0].Value = "https://other.example.com"
			}, ErrAudienceMismatch,
		},
		"no Subject": {
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertion.Subject = nil }, ErrInvalidResponse,
		},
		"no NameID": {
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertion.Subject.NameID = nil }, ErrInvalidResponse,
		},
		"another principal": {
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertion.Subject.NameID.Value = "mallory" }, ErrInvalidResponse,
		},
		"another Format": {
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.assertion.Subject.NameID.Format = string(TransientNameIDFormat)
			}, ErrInvalidResponse,
		},
		"another NameQualifier": {
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertion.Subject.NameID.NameQualifier = "other" }, ErrInvalidResponse,
		},
		"another SPNameQualifier": {
			func(_ *attributeQueryFixture, a *attributeAnswer) {
				a.assertion.Subject.NameID.SPNameQualifier = "other"
			}, ErrInvalidResponse,
		},
		"another SPProvidedID": {
			func(_ *attributeQueryFixture, a *attributeAnswer) { a.assertion.Subject.NameID.SPProvidedID = "other" }, ErrInvalidResponse,
		},
		"qualifier left out of another Format": {
			func(f *attributeQueryFixture, a *attributeAnswer) {
				f.nameID.Format = string(TransientNameIDFormat)
				a.assertion.Subject.NameID.Format = string(TransientNameIDFormat)
				a.assertion.Subject.NameID.NameQualifier = ""
			}, ErrInvalidResponse,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAttributeQueryFixture(t)
			a := f.newAnswer(t)
			tc.change(f, a)

			result, err := f.parse(t, a.bytes(t, f))
			require.ErrorIs(t, err, tc.err)
			assert.Nil(t, result)
			assert.NotContains(t, err.Error(), f.nameID.Value)
		})
	}
}

func TestSPRefusesAttributeQueryAnswerEnvelope(t *testing.T) {
	for name, change := range map[string]func(envelope string) string{
		"no envelope": func(envelope string) string {
			return envelope[strings.Index(envelope, "<samlp:Response"):strings.Index(envelope, "</soapenv:Body>")]
		},
		"another envelope namespace": func(envelope string) string {
			return strings.ReplaceAll(envelope, xmlutil.SOAPEnvelopeNS, "http://www.w3.org/2003/05/soap-envelope")
		},
		"another element beside it": func(envelope string) string {
			return strings.Replace(envelope, "</soapenv:Body>", "<other/></soapenv:Body>", 1)
		},
		"another message": func(string) string {
			return `<soapenv:Envelope xmlns:soapenv="` + xmlutil.SOAPEnvelopeNS + `"><soapenv:Body><soapenv:Fault/></soapenv:Body></soapenv:Envelope>`
		},
		"two headers": func(envelope string) string {
			return strings.Replace(envelope, "<soapenv:Body>", "<soapenv:Header/><soapenv:Header/><soapenv:Body>", 1)
		},
		"header after the body": func(envelope string) string {
			return strings.Replace(envelope, "</soapenv:Body>", "</soapenv:Body><soapenv:Header/>", 1)
		},
		"header that must be understood": func(envelope string) string {
			return strings.Replace(envelope, "<soapenv:Body>", `<soapenv:Header><a:b xmlns:a="urn:a" soapenv:mustUnderstand="1"/></soapenv:Header><soapenv:Body>`, 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAttributeQueryFixture(t)
			envelope := string(f.newAnswer(t).bytes(t, f))
			changed := change(envelope)
			require.NotEqual(t, envelope, changed)

			_, err := f.parse(t, []byte(changed))
			assert.ErrorIs(t, err, ErrMalformedRequest)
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

	for _, query := range []*AttributeQuery{nil, {Destination: attributeServiceTestURL}} {
		_, err := f.sp.ParseXMLAttributeQueryResponse(context.Background(), answer, query, f.nameID)
		assert.ErrorIs(t, err, ErrInResponseToMismatch)
	}
}

func TestSPSingleSignOnDoesNotUseTheAttributeAuthority(t *testing.T) {
	f := newAttributeQueryFixture(t)
	a := f.newAnswer(t)
	a.assertion.Subject.SubjectConfirmations = []SubjectConfirmation{{
		Method: bearerSubjectConfirmationMethod,
		SubjectConfirmationData: &SubjectConfirmationData{
			InResponseTo: attributeQueryTestID,
			Recipient:    spConfig(f.sp).AcsURL.String(),
			NotOnOrAfter: RelaxedTime{Time: testNow().Add(time.Minute)},
		},
	}}
	a.response.Destination = spConfig(f.sp).AcsURL.String()
	response := elementToString(a.element(t, f))

	_, err := f.sp.ParseXMLResponse(context.Background(), []byte(response), []string{attributeQueryTestID}, spConfig(f.sp).AcsURL)
	require.NoError(t, privateError(err))

	spStore(f.sp).ReplayStore = NewMemoryReplayStore(8)
	spStore(f.sp).IDPMetadata.IDPSSODescriptors[0].KeyDescriptors = nil
	_, err = f.sp.ParseXMLResponse(context.Background(), []byte(response), []string{attributeQueryTestID}, spConfig(f.sp).AcsURL)
	assert.ErrorIs(t, err, ErrServerError)
}

func TestSPSingleSignOnRefusesAttributeQueryAnswer(t *testing.T) {
	f := newAttributeQueryFixture(t)
	a := f.newAnswer(t)
	a.response.Destination = spConfig(f.sp).AcsURL.String()

	_, err := f.sp.ParseXMLResponse(context.Background(), []byte(elementToString(a.element(t, f))), []string{attributeQueryTestID}, spConfig(f.sp).AcsURL)
	assert.ErrorContains(t, privateError(err), "bearer SubjectConfirmation")
}

type attributeQueryFixture struct {
	idp      *queryFixture
	sp       *ServiceProvider
	nameID   NameID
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

func (f *attributeQueryFixture) authority() *AttributeAuthorityDescriptor {
	return &spStore(f.sp).IDPMetadata.AttributeAuthorityDescriptors[0]
}

func (f *attributeQueryFixture) idpCertificate() *x509.Certificate {
	return f.idp.test.Config().SigningKeys[0].Certificate
}

func (f *attributeQueryFixture) parse(t *testing.T, answer []byte) (*AttributeQueryResult, error) {
	t.Helper()

	return f.sp.ParseXMLAttributeQueryResponse(context.Background(), answer, &AttributeQuery{ID: attributeQueryTestID, Destination: attributeServiceTestURL}, f.nameID)
}

type attributeAnswer struct {
	response  *Response
	assertion *Assertion

	responseKey, assertionKey *rsa.PrivateKey

	copies       int
	last         func(*Assertion)
	encrypt, cbc bool
}

func (f *attributeQueryFixture) newAnswer(t *testing.T) *attributeAnswer {
	t.Helper()

	key := mustParsePrivateKey(golden.Get(t, "idp_key.pem")).(*rsa.PrivateKey)
	issuer := Issuer{Format: string(EntityNameIDFormat), Value: spStore(f.sp).IDPMetadata.EntityID}
	nameID := f.nameID

	return &attributeAnswer{
		response: &Response{
			ID: "id-response", InResponseTo: attributeQueryTestID, Version: "2.0", IssueInstant: RelaxedTime{Time: testNow()}, Issuer: &issuer,
			Status: Status{StatusCode: StatusCode{Value: StatusSuccess}},
		},
		assertion: &Assertion{
			ID: "id-assertion", Version: "2.0", IssueInstant: RelaxedTime{Time: testNow()}, Issuer: issuer, Subject: &Subject{NameID: &nameID},
			Conditions: &Conditions{
				NotBefore: RelaxedTime{Time: testNow()}, NotOnOrAfter: RelaxedTime{Time: testNow().Add(time.Minute)},
				AudienceRestrictions: []AudienceRestriction{{Audiences: []Audience{{Value: spConfig(f.sp).MetadataURL.String()}}}},
			},
			AttributeStatements: []AttributeStatement{{Attributes: []Attribute{{
				Name: mailAttributeName, NameFormat: uriAttrNameFormat, Values: []AttributeValue{{Type: "xs:string", Value: "alice@example.com"}},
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

	policy, err := newEncryptionPolicy("IdentityProviderConfig", false, nil, nil, nil, nil)
	require.NoError(t, err)

	encrypter, err := policy.encrypterFor([]EncryptionMethod{{Algorithm: method}}, encryptionChoice{}, spConfig(f.sp).Certificate.PublicKey)
	require.NoError(t, err)

	encryptedEl, err := (&elementEncrypter{certificate: spConfig(f.sp).Certificate, encrypter: encrypter, recipient: spConfig(f.sp).MetadataURL.String()}).encryptAssertion(assertionEl)
	require.NoError(t, err)

	return encryptedEl
}

func signAnswer(t *testing.T, f *attributeQueryFixture, el *etree.Element, key *rsa.PrivateKey) *etree.Element {
	t.Helper()

	if key == nil {
		return el
	}

	signer := ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{Key: key, Certificate: f.idpCertificate(), SignatureMethod: dsig.RSASHA256SignatureMethod}}

	return signQueryElement(t, &signer, el)
}

func httpAnswer(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}
