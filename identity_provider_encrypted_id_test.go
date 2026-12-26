// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/xmlutil"
	"authelia.com/provider/saml/xmlenc"
)

func TestIDPIssuesEncryptedIDWhenRequested(t *testing.T) {
	test, req := encryptedPartsRequest(t)
	requestEncryptedID(req)

	body := respond(t, req)

	require.NotNil(t, req.Assertion.Subject.NameID)
	assert.Nil(t, req.Assertion.Subject.EncryptedID)

	sent := sentAssertionElement(t, test, body)
	assert.Nil(t, sent.FindElement("./Subject/NameID"))
	assert.False(t, strings.Contains(elementToString(sent.FindElement("./Subject")), req.Assertion.Subject.NameID.Value))

	encryptedID := sent.FindElement("./Subject/EncryptedID")
	require.NotNil(t, encryptedID)
	assert.Equal(t, encryptedID.Index(), 0)
	assert.Equal(t, xmlencElementType, encryptedID.FindElement("./EncryptedData").SelectAttrValue("Type", ""))
	assert.Equal(t, spConfig(&test.SP).MetadataURL.String(), encryptedID.FindElement("./EncryptedData/KeyInfo/EncryptedKey").SelectAttrValue("Recipient", ""))

	assert.Equal(t, aes128GCM, encryptedID.FindElement("./EncryptedData/EncryptionMethod").SelectAttrValue("Algorithm", ""))

	assert.NoError(t, spValidateSignature(context.Background(), &test.SP, sent))

	assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, err)
	require.True(t, assertion.Assertion().Subject != nil && assertion.Assertion().Subject.NameID != nil)

	assert.Equal(t, *req.Assertion.Subject.NameID, *assertion.Assertion().Subject.NameID)
	assert.Equal(t, assertion.Assertion().Subject.NameID.Format, string(EmailAddressNameIDFormat))
	assert.Equal(t, assertion.Assertion().Subject.NameID.Value, "alice@example.com")
	assert.Len(t, assertion.Assertion().Subject.SubjectConfirmations, 1)
}

func TestIDPDoesNotEncryptPartsUnasked(t *testing.T) {
	test, req := encryptedPartsRequest(t)

	sent := sentAssertionElement(t, test, respond(t, req))
	assert.NotNil(t, sent.FindElement("./Subject/NameID"))
	assert.Nil(t, sent.FindElement("./Subject/EncryptedID"))
	assert.Nil(t, sent.FindElement("./AttributeStatement/EncryptedAttribute"))

	participant, err := (&IdpAuthnRequest{IDP: &test.IDP}).sessionParticipant()
	require.NoError(t, err)
	assert.Nil(t, participant)
}

func TestIDPEncryptsNameIDByPolicy(t *testing.T) {
	for name, tc := range map[string]struct {
		providers []string
		encrypted bool
	}{
		"listed":     {[]string{"https://other.example.com", "https://sp.example.com/saml2/metadata"}, true},
		"not listed": {[]string{"https://other.example.com"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			test, req := encryptedPartsRequest(t)
			test.Config().ElementEncryptionPolicy = DefaultElementEncryptionPolicy{NameIDServiceProviders: tc.providers}

			body := respond(t, req)
			sent := sentAssertionElement(t, test, body)
			assert.Equal(t, tc.encrypted, sent.FindElement("./Subject/EncryptedID") != nil)
			assert.Equal(t, tc.encrypted, sent.FindElement("./Subject/NameID") == nil)

			assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			require.NoError(t, err)
			assert.Equal(t, *req.Assertion.Subject.NameID, *assertion.Assertion().Subject.NameID)
		})
	}
}

func TestIDPEncryptsAttributesByPolicy(t *testing.T) {
	t.Run("every attribute of a listed service provider", func(t *testing.T) {
		test, req := encryptedPartsRequest(t)
		test.Config().ElementEncryptionPolicy = DefaultElementEncryptionPolicy{AttributeServiceProviders: []string{spConfig(&test.SP).MetadataURL.String()}}

		body := respond(t, req)
		sent := sentAssertionElement(t, test, body)
		assert.Nil(t, sent.FindElement("./AttributeStatement/Attribute"))
		assert.Len(t, sent.FindElements("./AttributeStatement/EncryptedAttribute"), 4)
		assert.NotNil(t, sent.FindElement("./Subject/NameID"))

		assert.False(t, strings.Contains(elementToString(sent), "admins"))
		assert.NoError(t, spValidateSignature(context.Background(), &test.SP, sent))

		assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
		require.NoError(t, err)
		assert.Equal(t, req.Assertion.AttributeStatements, assertion.Assertion().AttributeStatements)
		assert.Equal(t, []string{"uid", "mail", "eduPersonPrincipalName", "eduPersonAffiliation"}, friendlyNames(assertion.Assertion().AttributeStatements))
	})

	t.Run("chosen attributes", func(t *testing.T) {
		test, req := encryptedPartsRequest(t)

		var asked []string

		test.Config().ElementEncryptionPolicy = elementEncryptionPolicyFunc{attribute: func(req *IdpAuthnRequest, attribute Attribute) bool {
			assert.Equal(t, req.serviceProviderMetadata.EntityID, spConfig(&test.SP).MetadataURL.String())

			asked = append(asked, attribute.FriendlyName)

			return attribute.FriendlyName == "mail" || attribute.FriendlyName == "eduPersonAffiliation"
		}}

		body := respond(t, req)
		assert.Equal(t, []string{"uid", "mail", "eduPersonPrincipalName", "eduPersonAffiliation"}, asked)

		sent := sentAssertionElement(t, test, body)

		children := sent.FindElement("./AttributeStatement").ChildElements()

		tags := make([]string, 0, len(children))
		for _, child := range children {
			tags = append(tags, child.Tag)
		}

		assert.Equal(t, []string{"Attribute", "Attribute", "EncryptedAttribute", "EncryptedAttribute"}, tags)
		assert.False(t, strings.Contains(elementToString(sent), "admins"))

		assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
		require.NoError(t, err)
		assert.Equal(t, []string{"uid", "eduPersonPrincipalName", "mail", "eduPersonAffiliation"}, friendlyNames(assertion.Assertion().AttributeStatements))

		groups := assertion.Assertion().AttributeStatements[0].Attributes[3]
		assert.Equal(t, []AttributeValue{{Type: "xs:string", Value: "admins"}, {Type: "xs:string", Value: "users"}}, groups.Values)

		assert.Equal(t, []string{"uid", "mail", "eduPersonPrincipalName", "eduPersonAffiliation"}, friendlyNames(req.Assertion.AttributeStatements))
		assert.Len(t, req.Assertion.AttributeStatements[0].EncryptedAttributes, 0)
	})

	t.Run("name id and attributes", func(t *testing.T) {
		test, req := encryptedPartsRequest(t)
		requestEncryptedID(req)

		test.Config().ElementEncryptionPolicy = DefaultElementEncryptionPolicy{AttributeServiceProviders: []string{spConfig(&test.SP).MetadataURL.String()}}

		body := respond(t, req)
		sent := sentAssertionElement(t, test, body)
		assert.False(t, strings.Contains(elementToString(sent), "alice"))

		assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
		require.NoError(t, err)
		assert.Equal(t, *req.Assertion.Subject.NameID, *assertion.Assertion().Subject.NameID)
		assert.Equal(t, req.Assertion.AttributeStatements, assertion.Assertion().AttributeStatements)
	})
}

func TestIDPSendsNothingWhenAPartCannotBeEncrypted(t *testing.T) {
	withoutKey := func(req *IdpAuthnRequest) {
		req.spSSODescriptor.KeyDescriptors = nil
	}

	t.Run("requested", func(t *testing.T) {
		_, req := encryptedPartsRequest(t)
		requestEncryptedID(req)
		withoutKey(req)

		req.Assertion = &Assertion{Subject: &Subject{NameID: &NameID{Value: "alice"}}}

		err := req.MakeAssertionEl()
		assert.True(t, errors.Is(err, ErrInvalidNameIDPolicy), "error: %v", err)
		assert.Nil(t, req.assertionEl)
		assert.ErrorContains(t, DefaultNameIDPolicyEnforcer{}.EnforceNameIDPolicy(context.Background(), req, nil), "the service provider has no encryption key")

		_, err = req.resolveNameID(encryptedPartsSession)
		assert.True(t, errors.Is(err, ErrInvalidNameIDPolicy), "error: %v", err)
	})

	t.Run("name id by policy", func(t *testing.T) {
		test, req := encryptedPartsRequest(t)
		withoutKey(req)

		test.Config().ElementEncryptionPolicy = elementEncryptionPolicyFunc{nameID: func(*IdpAuthnRequest) bool { return true }}

		require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, encryptedPartsSession))

		err := req.MakeResponse()
		assert.ErrorContains(t, err, "the NameID must be encrypted, and the service provider has no encryption key")
		assert.False(t, errors.Is(err, ErrInvalidNameIDPolicy))
		assert.True(t, req.assertionEl == nil && req.responseEl == nil)
	})

	t.Run("attribute by policy", func(t *testing.T) {
		test, req := encryptedPartsRequest(t)
		withoutKey(req)

		test.Config().ElementEncryptionPolicy = elementEncryptionPolicyFunc{attribute: func(_ *IdpAuthnRequest, attribute Attribute) bool {
			return attribute.FriendlyName == "mail"
		}}

		require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, encryptedPartsSession))
		assert.ErrorContains(t, req.MakeResponse(), `the attribute "urn:oid:0.9.2342.19200300.100.1.3" must be encrypted`)
		assert.True(t, req.assertionEl == nil && req.responseEl == nil)
	})

	t.Run("served", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		spConfig(&test.SP).Certificate = nil

		encrypted := string(EncryptedNameIDFormat)
		assertInvalidNameIDPolicy(t, serveSSOWithPolicy(t, test, &Session{ID: "s", NameID: "alice"}, &NameIDPolicy{Format: &encrypted}))
	})
}

func TestServeSSOIssuesEncryptedID(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	captured := captureNameID(test)
	encrypted := string(EncryptedNameIDFormat)

	response := serveSSOWithPolicy(t, test, &Session{ID: "s", NameID: "alice"}, &NameIDPolicy{Format: &encrypted})
	assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
	assert.NotNil(t, response.EncryptedAssertion)
	require.NotNil(t, *captured)
	assert.Equal(t, (*captured).Format, string(TransientNameIDFormat))
}

func TestSessionParticipantRecordsEncryptedNameID(t *testing.T) {
	for name, requested := range map[string]bool{"encrypted": true, "plaintext": false} {
		t.Run(name, func(t *testing.T) {
			test, req := encryptedPartsRequest(t)

			provider := &propagationSessionProvider{participants: map[string][]SessionParticipant{}}
			useSessionProvider(&test.IDP, provider)

			req.Session = encryptedPartsSession

			if requested {
				requestEncryptedID(req)
			}

			respond(t, req)
			require.NoError(t, req.PublishResponse(func() error { return nil }))

			participants := provider.participants[encryptedPartsSession.ID]
			require.Len(t, participants, 1)
			assert.Equal(t, requested, participants[0].NameIDEncrypted)

			assert.Equal(t, *req.Assertion.Subject.NameID, participants[0].NameID)
		})
	}
}

func TestSPDecryptsPartsOfPlaintextAssertion(t *testing.T) {
	test, req := encryptedPartsRequest(t)
	requestEncryptedID(req)

	test.Config().ElementEncryptionPolicy = DefaultElementEncryptionPolicy{AttributeServiceProviders: []string{spConfig(&test.SP).MetadataURL.String()}}

	body := plaintextAssertionResponse(t, req, func(sent *Assertion) {
		sent.Subject.SubjectConfirmations[0].EncryptedID = sent.Subject.EncryptedID
	})
	assert.True(t, strings.Contains(body, "<saml:Assertion"))
	assert.False(t, strings.Contains(body, "EncryptedAssertion"))
	assert.False(t, strings.Contains(body, "admins"))
	assert.False(t, strings.Contains(body, req.Assertion.Subject.NameID.Value))

	assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, err)
	assert.Equal(t, *req.Assertion.Subject.NameID, *assertion.Assertion().Subject.NameID)
	assert.Equal(t, *req.Assertion.Subject.NameID, *assertion.Assertion().Subject.SubjectConfirmations[0].NameID)
	assert.Equal(t, req.Assertion.AttributeStatements, assertion.Assertion().AttributeStatements)
}

func TestSPRejectsEncryptedPartsItCannotDecrypt(t *testing.T) {
	response := func(t *testing.T) (*IdentityProviderTest, string) {
		t.Helper()

		test, req := encryptedPartsRequest(t)
		requestEncryptedID(req)

		return test, plaintextAssertionResponse(t, req, nil)
	}

	t.Run("another key", func(t *testing.T) {
		test, body := response(t)

		other, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		spConfig(&test.SP).Key = other

		assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
		assert.Nil(t, assertion)
		require.NotNil(t, err)

		invalid, ok := errors.AsType[*InvalidResponseError](err)
		require.True(t, ok)
		assert.ErrorContains(t, invalid.PrivateErr, "failed to decrypt EncryptedID")
		assert.False(t, strings.Contains(err.Error(), "decrypt"))
	})

	t.Run("no key", func(t *testing.T) {
		test, body := response(t)
		spConfig(&test.SP).Key = nil

		_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
		require.NotNil(t, err)
	})

	t.Run("tampered ciphertext", func(t *testing.T) {
		test, body := response(t)

		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromString(body))

		value := doc.Root().FindElement("./Assertion/Subject/EncryptedID/EncryptedData/CipherData/CipherValue")
		require.NotNil(t, value)

		text := value.Text()
		value.SetText(text[:10] + "AAAA" + text[14:])

		doc.Root().RemoveChild(doc.Root().FindElement("./Signature"))

		altered, err := doc.WriteToString()
		require.NoError(t, err)

		_, err = test.SP.ParseXMLResponse(context.Background(), []byte(altered), []string{"id-request"}, spConfig(&test.SP).AcsURL)

		invalid, ok := errors.AsType[*InvalidResponseError](err)
		require.True(t, ok)
		assert.False(t, strings.Contains(invalid.PrivateErr.Error(), "decrypt"), "error: %v", invalid.PrivateErr)
	})
}

func TestSPRejectsSubjectWithTwoIdentifiers(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	encrypter := &elementEncrypter{certificate: test.SPCertificate, encrypter: testElementEncrypter(t).encrypter}

	encryptedID, err := encrypter.encryptNameID(&testEncryptedNameID)
	require.NoError(t, err)

	for name, build := range map[string]func(subject *etree.Element){
		"name id and encrypted id": func(subject *etree.Element) {
			subject.AddChild((&NameID{Value: "mallory"}).Element())
			subject.AddChild(encryptedID.Copy())
		},
		"two encrypted ids": func(subject *etree.Element) {
			subject.AddChild(encryptedID.Copy())
			subject.AddChild(encryptedID.Copy())
		},
	} {
		t.Run(name, func(t *testing.T) {
			assertion := etree.NewElement("saml:Assertion")
			assertion.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)
			build(assertion.CreateElement("saml:Subject"))

			err := test.SP.decryptAssertionParts(context.Background(), reparse(t, assertion))
			assert.ErrorContains(t, err, "the Subject has more than one identifier")
		})
	}

	t.Run("one encrypted id", func(t *testing.T) {
		assertion := etree.NewElement("saml:Assertion")
		assertion.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)
		assertion.CreateElement("saml:Subject").AddChild(encryptedID.Copy())

		el := reparse(t, assertion)
		require.NoError(t, test.SP.decryptAssertionParts(context.Background(), el))
		assert.Nil(t, el.FindElement("./Subject/EncryptedID"))
		assert.Equal(t, testEncryptedNameID.Value, el.FindElement("./Subject/NameID").Text())
	})
}

func TestQueryAnswerEncryptsPartsByPolicy(t *testing.T) {
	f := newQueryFixture(t)
	f.requestAttributes(requested(mailAttributeName, uriAttrNameFormat))

	serviceProviders := []string{spConfig(&f.test.SP).MetadataURL.String()}
	f.test.Config().ElementEncryptionPolicy = DefaultElementEncryptionPolicy{
		NameIDServiceProviders:    serviceProviders,
		AttributeServiceProviders: serviceProviders,
	}

	response := f.queryAttributes(t, f.attributeQuery())
	assertQueryStatus(t, response, StatusSuccess, "")
	require.Len(t, response.AssertionEls, 1)
	assert.Equal(t, response.Encrypted, 1)

	require.Len(t, f.store.saved, 1)

	for name, el := range map[string]*etree.Element{
		"sent":  response.AssertionEls[0],
		"saved": f.store.assertions[f.store.saved[0]].Assertion,
	} {
		t.Run(name, func(t *testing.T) {
			assert.NotNil(t, el.FindElement("./Subject/EncryptedID"))
			assert.Nil(t, el.FindElement("./Subject/NameID"))
			assert.NotNil(t, el.FindElement("./AttributeStatement/EncryptedAttribute"))
			assert.Nil(t, el.FindElement("./AttributeStatement/Attribute"))
			assert.NotNil(t, el.FindElement("./Signature"))
		})
	}
}

func TestEncryptedAttributeKeepsX500Encoding(t *testing.T) {
	test, req := encryptedPartsRequest(t)
	test.Config().ElementEncryptionPolicy = DefaultElementEncryptionPolicy{AttributeServiceProviders: []string{spConfig(&test.SP).MetadataURL.String()}}

	body := respond(t, req)
	sent := sentAssertionElement(t, test, body)
	require.Nil(t, sent.FindElement("./AttributeStatement/Attribute"))

	encrypted := sent.FindElements("./AttributeStatement/EncryptedAttribute")
	require.Len(t, encrypted, 4)

	plaintext, err := xmlenc.Decrypt(test.SPKey, encrypted[0].FindElement("./EncryptedData"))
	require.NoError(t, err)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(plaintext))
	require.Equal(t, doc.Root().Tag, "Attribute")
	assert.Equal(t, doc.Root().SelectAttrValue("xmlns:x500", ""), X500AttributeNamespace)
	assert.Equal(t, doc.Root().SelectAttrValue("x500:Encoding", ""), X500EncodingLDAP)

	for _, declaration := range []string{
		`xmlns:x500="` + X500AttributeNamespace + `"`,
		`xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"`,
		`xmlns:xs="http://www.w3.org/2001/XMLSchema"`,
		`xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"`,
	} {
		assert.Contains(t, string(plaintext), declaration)
	}

	assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, err)
	require.Len(t, assertion.Assertion().AttributeStatements, 1)
	assertX500Encoded(t, assertion.Assertion().AttributeStatements[0].Attributes, 4)
}

type elementEncryptionPolicyFunc struct {
	nameID    func(*IdpAuthnRequest) bool
	attribute func(*IdpAuthnRequest, Attribute) bool
}

func (p elementEncryptionPolicyFunc) EncryptNameID(_ context.Context, req *IdpAuthnRequest) bool {
	return p.nameID != nil && p.nameID(req)
}

func (p elementEncryptionPolicyFunc) EncryptAttribute(_ context.Context, req *IdpAuthnRequest, attribute Attribute) bool {
	return p.attribute != nil && p.attribute(req, attribute)
}

func encryptedPartsRequest(t *testing.T) (*IdentityProviderTest, *IdpAuthnRequest) {
	t.Helper()

	test := NewIdentityProviderTest(t, applyKey)
	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())
	test.Config().AttributeReleasePolicy = attributeReleasePolicyFunc(func(_ AttributeReleaseRequest, _ *Session, candidates []Attribute) ([]Attribute, error) {
		return candidates, nil
	})

	metadata := test.SP.Metadata(context.Background())
	descriptor := &metadata.SPSSODescriptors[0]
	req := &IdpAuthnRequest{
		IDP:                     &test.IDP,
		HTTPRequest:             httptest.NewRequest("GET", "/", nil),
		Now:                     testNow(),
		serviceProviderMetadata: metadata,
		spSSODescriptor:         descriptor,
		acsEndpoint:             &descriptor.AssertionConsumerServices[0],
	}
	req.Request.ID = "id-request"
	req.Request.Issuer = &Issuer{Value: spConfig(&test.SP).MetadataURL.String()}

	return test, req
}

func requestEncryptedID(req *IdpAuthnRequest) {
	format := string(EncryptedNameIDFormat)
	req.Request.NameIDPolicy = &NameIDPolicy{Format: &format}
}

func respond(t *testing.T, req *IdpAuthnRequest) string {
	t.Helper()

	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(requestContext(req.HTTPRequest), req, encryptedPartsSession))
	require.NoError(t, req.MakeResponse())

	doc := etree.NewDocument()
	doc.SetRoot(req.responseEl)

	body, err := doc.WriteToString()
	require.NoError(t, err)

	return body
}

func sentAssertionElement(t *testing.T, test *IdentityProviderTest, body string) *etree.Element {
	t.Helper()

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(body))

	encryptedAssertion := doc.Root().FindElement("./EncryptedAssertion")
	require.True(t, encryptedAssertion != nil, "the assertion is not encrypted: %s", body)

	el, err := spDecryptElement(context.Background(), &test.SP, encryptedAssertion)
	require.NoError(t, err)

	return el
}

func friendlyNames(statements []AttributeStatement) []string {
	var names []string

	for _, statement := range statements {
		for _, attribute := range statement.Attributes {
			names = append(names, attribute.FriendlyName)
		}
	}

	return names
}

func plaintextAssertionResponse(t *testing.T, req *IdpAuthnRequest, mutate func(sent *Assertion)) string {
	t.Helper()

	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(requestContext(req.HTTPRequest), req, encryptedPartsSession))

	sent, err := req.sentAssertion(req.elementEncrypter)
	require.NoError(t, err)

	if mutate != nil {
		mutate(sent)
	}

	signingContext, err := req.IDP.defaultSigningContext(requestContext(req.HTTPRequest), &signingExchange{})
	require.NoError(t, err)

	sentEl, err := sent.Element()
	require.NoError(t, err)

	signed, err := signingContext.SignEnveloped(sentEl)
	require.NoError(t, err)

	sent.Signature = signed.ChildElements()[len(signed.ChildElements())-1]
	req.assertionEl, err = sent.Element()
	require.NoError(t, err)

	require.NoError(t, req.MakeResponse())

	doc := etree.NewDocument()
	doc.SetRoot(req.responseEl)

	body, err := doc.WriteToString()
	require.NoError(t, err)

	return body
}
