// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestIDPEncryptsToKeyValueKey(t *testing.T) {
	test, req := encryptedPartsRequest(t)
	useKeyValueMetadata(t, req)
	requestEncryptedID(req)

	enforcer := &recordingEnforcer{}
	test.Config().EncryptionKeyEnforcer = enforcer
	test.Config().ElementEncryptionPolicy = DefaultElementEncryptionPolicy{AttributeServiceProviders: []string{spConfig(&test.SP).MetadataURL.String()}}

	spKey := spConfig(&test.SP).Certificate.PublicKey.(*rsa.PublicKey)

	body := respond(t, req)

	require.True(t, len(enforcer.keys) != 0)

	for _, key := range enforcer.keys {
		assert.Nil(t, key.Certificate)
		assert.True(t, spKey.Equal(key.PublicKey))
	}

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(body))

	encryptedAssertion := doc.Root().FindElement("./EncryptedAssertion")
	require.True(t, encryptedAssertion != nil, "the assertion is not encrypted: %s", body)
	checkKeyValueKeyInfo(t, encryptedAssertion, spKey)
	assert.Nil(t, encryptedAssertion.FindElement(".//X509Data"))

	sent := sentAssertionElement(t, test, body)
	assert.False(t, strings.Contains(samlcore.ElementToString(sent), "alice"))

	encryptedID := sent.FindElement("./Subject/EncryptedID")
	require.NotNil(t, encryptedID)
	checkKeyValueKeyInfo(t, encryptedID, spKey)
	assert.Equal(t, spConfig(&test.SP).MetadataURL.String(), encryptedID.FindElement("./EncryptedData/KeyInfo/EncryptedKey").SelectAttrValue("Recipient", ""))

	encryptedAttributes := sent.FindElements("./AttributeStatement/EncryptedAttribute")
	require.Len(t, encryptedAttributes, 4)
	assert.Nil(t, sent.FindElement("./AttributeStatement/Attribute"))

	for _, encryptedAttribute := range encryptedAttributes {
		checkKeyValueKeyInfo(t, encryptedAttribute, spKey)
		assert.Equal(t, spConfig(&test.SP).MetadataURL.String(), encryptedAttribute.FindElement("./EncryptedData/KeyInfo/EncryptedKey").SelectAttrValue("Recipient", ""))
	}

	assert.Equal(t, aes128GCM, encryptedID.FindElement("./EncryptedData/EncryptionMethod").SelectAttrValue("Algorithm", ""))

	assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, err)
	assert.Equal(t, *req.Assertion.Subject.NameID, *assertion.Assertion().Subject.NameID)
	assert.Equal(t, req.Assertion.AttributeStatements, assertion.Assertion().AttributeStatements)
}

func TestIDPEnforcerRefusesKeyValueKey(t *testing.T) {
	refusal := errors.New("this key is not allowed")

	t.Run("CustomEnforcer", func(t *testing.T) {
		test, req := encryptedPartsRequest(t)
		useKeyValueMetadata(t, req)

		req.spSSODescriptor.KeyDescriptors = append(req.spSSODescriptor.KeyDescriptors, test.SP.Metadata(context.Background()).SPSSODescriptors[0].KeyDescriptors[1])

		enforcer := &recordingEnforcer{err: refusal}
		test.Config().EncryptionKeyEnforcer = enforcer

		require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, encryptedPartsSession))

		err := req.MakeAssertionEl()
		assert.True(t, errors.Is(err, refusal), "err=%v", err)
		assert.False(t, errors.Is(err, os.ErrNotExist))
		assert.Nil(t, req.assertionEl)
		assert.True(t, errors.Is(req.MakeResponse(), refusal))
		assert.Nil(t, req.responseEl)

		require.True(t, len(enforcer.keys) != 0)
		assert.Nil(t, enforcer.keys[0].Certificate)
	})

	rsa2048, rsa1024 := spCertTestKeys(t)

	testCases := []struct {
		name         string
		haveKey      *rsa.PrivateKey
		haveEnforcer EncryptionKeyEnforcer
		expected     string
	}{
		{name: "RSA2048WithTheDefaultEnforcer", haveKey: rsa2048, haveEnforcer: DefaultEncryptionKeyEnforcer{}},
		{name: "RSA2048WithNoEnforcer", haveKey: rsa2048},
		{name: "RSA1024WithTheDefaultEnforcer", haveKey: rsa1024, haveEnforcer: DefaultEncryptionKeyEnforcer{}, expected: "1024-bit"},
		{name: "RSA1024WithNoEnforcer", haveKey: rsa1024, expected: "1024-bit"},
		{name: "RSA1024Allowed", haveKey: rsa1024, haveEnforcer: DefaultEncryptionKeyEnforcer{MinimumRSAKeySize: 1024}},
		{name: "RSA2048WithAStricterMinimum", haveKey: rsa2048, haveEnforcer: DefaultEncryptionKeyEnforcer{MinimumRSAKeySize: 3072}, expected: "2048-bit"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			idp := *cloneIDP(&test.IDP)
			idpConfig(&idp).EncryptionKeyEnforcer = tc.haveEnforcer

			descriptor := saml.SPSSODescriptor{KeyDescriptors: []saml.KeyDescriptor{
				{Use: "encryption", KeyInfo: saml.KeyInfo{KeyValues: []saml.KeyValue{saml.NewRSAKeyValue(&tc.haveKey.PublicKey)}}},
			}}
			req := &AuthnRequest{
				IDP:                     &idp,
				Now:                     testNow(),
				spSSODescriptor:         &descriptor,
				serviceProviderMetadata: &saml.EntityDescriptor{EntityID: "https://sp.example.com/saml2/metadata", SPSSODescriptors: []saml.SPSSODescriptor{descriptor}},
			}

			key, err := req.spEncryptionKey(Issuance{})
			if tc.expected == "" {
				require.NoError(t, err)
				assert.Nil(t, key.Certificate)
				assert.True(t, tc.haveKey.PublicKey.Equal(key.PublicKey))

				return
			}

			assert.ErrorContains(t, err, tc.expected)
			assert.False(t, errors.Is(err, os.ErrNotExist), "a refused key must not fall back to plaintext")
			assert.Nil(t, key)
		})
	}
}

func TestDefaultEncryptionKeyEnforcerRequiresKey(t *testing.T) {
	_, ecdsaCert := newECDSATestKey(t, elliptic.P256())
	req := &AuthnRequest{Now: ecdsaCert.NotBefore}
	enforcer := DefaultEncryptionKeyEnforcer{IgnoreValidityPeriod: true}

	assert.ErrorContains(t, enforcer.EnforceEncryptionKey(context.Background(), req, ServiceProviderEncryptionKey{}), "not an RSA, elliptic curve or ML-KEM")
	assert.ErrorContains(t, enforcer.EnforceEncryptionKey(context.Background(), req, ServiceProviderEncryptionKey{PublicKey: ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))}), "not an RSA, elliptic curve or ML-KEM")
	assert.NoError(t, enforcer.EnforceEncryptionKey(context.Background(), req, ServiceProviderEncryptionKey{Certificate: ecdsaCert}))
	assert.ErrorContains(t, enforcer.EnforceEncryptionKey(context.Background(), req, ServiceProviderEncryptionKey{PublicKey: (*ecdsa.PublicKey)(nil)}), "not an elliptic curve public key")
}

func TestIDPEncryptionKeySelection(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	rsa2048, _ := spCertTestKeys(t)
	now := testNow()

	certData := base64.StdEncoding.EncodeToString(test.SPCertificate.Raw)
	certKey := test.SPCertificate.PublicKey.(*rsa.PublicKey)

	_, ecdsaCert := newECDSATestKey(t, elliptic.P256())

	withCerts := func(use string, data ...string) saml.KeyDescriptor {
		keyDescriptor := saml.KeyDescriptor{Use: use}
		for _, d := range data {
			keyDescriptor.KeyInfo.X509Data.X509Certificates = append(keyDescriptor.KeyInfo.X509Data.X509Certificates, saml.X509Certificate{Data: d})
		}

		return keyDescriptor
	}
	withKeyValue := func(use string, key *rsa.PublicKey) saml.KeyDescriptor {
		return saml.KeyDescriptor{Use: use, KeyInfo: saml.KeyInfo{KeyValues: []saml.KeyValue{saml.NewRSAKeyValue(key)}}}
	}
	parsed := func(template, use string) saml.KeyDescriptor { return parsedKeyDescriptor(t, template, use) }
	wrapped := "\n\t  " + certData[:64] + "\n  " + certData[64:] + "\r\n "
	ecData := base64.StdEncoding.EncodeToString(ecdsaCert.Raw)

	_, p224Cert := newECDSATestKey(t, elliptic.P224())
	p224Data := base64.StdEncoding.EncodeToString(p224Cert.Raw)

	const (
		failClosed = "fail closed"
		plaintext  = "plaintext"
		broken     = "broken"
		toCert     = "certificate"
		toECCert   = "elliptic curve certificate"
		toKeyValue = "key value"
	)

	testCases := []struct {
		name            string
		haveDescriptors []saml.KeyDescriptor
		expected        string
		haveKey         *rsa.PublicKey
	}{
		{name: "WhitespaceThenGoodAcrossDescriptors", haveDescriptors: []saml.KeyDescriptor{withCerts("encryption", " \n\t "), withCerts("encryption", certData)}, expected: toCert},
		{name: "EmptyThenGoodAcrossDescriptors", haveDescriptors: []saml.KeyDescriptor{withCerts("encryption", ""), withCerts("encryption", certData)}, expected: toCert},
		{name: "WhitespaceThenGoodInOneDescriptor", haveDescriptors: []saml.KeyDescriptor{withCerts("encryption", "\n  ", certData)}, expected: toCert},
		{name: "EmptyThenGoodInOneDescriptor", haveDescriptors: []saml.KeyDescriptor{withCerts("encryption", "", certData)}, expected: toCert},
		{name: "WhitespaceThenGoodWithNoUse", haveDescriptors: []saml.KeyDescriptor{withCerts("encryption", " "), withCerts("", certData)}, expected: toCert},
		{name: "WhitespaceWithNoUseThenGoodWithNoUse", haveDescriptors: []saml.KeyDescriptor{withCerts("", "\r\n"), withCerts("", certData)}, expected: toCert},
		{name: "WhitespaceOnly", haveDescriptors: []saml.KeyDescriptor{withCerts("encryption", " \n ")}, expected: failClosed},
		{name: "EmptyOnly", haveDescriptors: []saml.KeyDescriptor{withCerts("encryption", "")}, expected: failClosed},
		{name: "WhitespaceOnlyWithNoUse", haveDescriptors: []saml.KeyDescriptor{withCerts("", " \n ")}, expected: failClosed},
		{name: "WhitespaceAndSigning", haveDescriptors: []saml.KeyDescriptor{withCerts("encryption", " \n "), withCerts("signing", certData)}, expected: failClosed},
		{name: "WhitespaceForSigningOnly", haveDescriptors: []saml.KeyDescriptor{withCerts("signing", " \n ")}, expected: plaintext},
		{name: "CertificateWrappedInWhitespace", haveDescriptors: []saml.KeyDescriptor{withCerts("encryption", wrapped)}, expected: toCert},

		{name: "CertificateThatIsNotBase64", haveDescriptors: []saml.KeyDescriptor{withCerts("encryption", "!!!"), withCerts("encryption", certData)}, expected: broken},
		{name: "CertificateThatIsNotACertificate", haveDescriptors: []saml.KeyDescriptor{withCerts("encryption", "bm90IGEgY2VydGlmaWNhdGU="), withCerts("encryption", certData)}, expected: broken},
		{name: "CertificateThatIsNotACertificateWithNoUse", haveDescriptors: []saml.KeyDescriptor{withCerts("", "bm90IGEgY2VydGlmaWNhdGU=")}, expected: broken},
		{name: "GoodThenOneThatIsNotACertificate", haveDescriptors: []saml.KeyDescriptor{withCerts("encryption", certData), withCerts("encryption", "bm90IGEgY2VydGlmaWNhdGU=")}, expected: toCert},

		{name: "KeyValue", haveDescriptors: []saml.KeyDescriptor{withKeyValue("encryption", &rsa2048.PublicKey)}, expected: toKeyValue, haveKey: &rsa2048.PublicKey},
		{name: "KeyValueWithNoUse", haveDescriptors: []saml.KeyDescriptor{withKeyValue("", &rsa2048.PublicKey)}, expected: toKeyValue, haveKey: &rsa2048.PublicKey},
		{name: "KeyValueForSigningOnly", haveDescriptors: []saml.KeyDescriptor{withKeyValue("signing", &rsa2048.PublicKey)}, expected: plaintext},
		{name: "KeyValueForEncryptionBeforeOneWithNoUse", haveDescriptors: []saml.KeyDescriptor{withCerts("", certData), withKeyValue("encryption", &rsa2048.PublicKey)}, expected: toKeyValue, haveKey: &rsa2048.PublicKey},
		{name: "KeyNameThenKeyValue", haveDescriptors: []saml.KeyDescriptor{parsed(keyValueTestKeyNameDescriptor, "encryption"), withKeyValue("encryption", &rsa2048.PublicKey)}, expected: toKeyValue, haveKey: &rsa2048.PublicKey},
		{name: "EmptyCertificateBesideAKeyValue", haveDescriptors: []saml.KeyDescriptor{{
			Use:     "encryption",
			KeyInfo: saml.KeyInfo{KeyValues: []saml.KeyValue{saml.NewRSAKeyValue(&rsa2048.PublicKey)}, X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: " "}}}},
		}}, expected: toKeyValue, haveKey: &rsa2048.PublicKey},
		{name: "CertificateBesideItsKeyValue", haveDescriptors: []saml.KeyDescriptor{{
			Use:     "encryption",
			KeyInfo: saml.KeyInfo{KeyValues: []saml.KeyValue{saml.NewRSAKeyValue(certKey)}, X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: certData}}}},
		}}, expected: toCert},
		{name: "KeyValueThatIsNotBase64", haveDescriptors: []saml.KeyDescriptor{
			{Use: "encryption", KeyInfo: saml.KeyInfo{KeyValues: []saml.KeyValue{{RSAKeyValue: &saml.RSAKeyValue{Modulus: "!!!", Exponent: "AQAB"}}}}},
			withCerts("encryption", certData),
		}, expected: broken},
		{name: "KeyValueWithNoModulus", haveDescriptors: []saml.KeyDescriptor{
			{Use: "encryption", KeyInfo: saml.KeyInfo{KeyValues: []saml.KeyValue{{RSAKeyValue: &saml.RSAKeyValue{Exponent: "AQAB"}}}}},
		}, expected: broken},
		{name: "KeyValueWithNoExponent", haveDescriptors: []saml.KeyDescriptor{
			{Use: "encryption", KeyInfo: saml.KeyInfo{KeyValues: []saml.KeyValue{{RSAKeyValue: &saml.RSAKeyValue{Modulus: saml.NewRSAKeyValue(certKey).RSAKeyValue.Modulus}}}}},
		}, expected: broken},

		{name: "ECKeyValueForEncryption", haveDescriptors: []saml.KeyDescriptor{parsed(keyValueTestECKeyDescriptor, "encryption")}, expected: failClosed},
		{name: "ECKeyValueWithNoUse", haveDescriptors: []saml.KeyDescriptor{parsed(keyValueTestECKeyDescriptor, "")}, expected: failClosed},
		{name: "ECKeyValueForSigningOnly", haveDescriptors: []saml.KeyDescriptor{parsed(keyValueTestECKeyDescriptor, "signing")}, expected: plaintext},
		{name: "DSAKeyValueForEncryption", haveDescriptors: []saml.KeyDescriptor{parsed(keyValueTestDSAKeyDescriptor, "encryption")}, expected: failClosed},
		{name: "DSAKeyValueForSigningOnly", haveDescriptors: []saml.KeyDescriptor{parsed(keyValueTestDSAKeyDescriptor, "signing")}, expected: plaintext},
		{name: "KeyNameForEncryption", haveDescriptors: []saml.KeyDescriptor{parsed(keyValueTestKeyNameDescriptor, "encryption")}, expected: failClosed},
		{name: "KeyNameWithNoUse", haveDescriptors: []saml.KeyDescriptor{parsed(keyValueTestKeyNameDescriptor, "")}, expected: failClosed},
		{name: "KeyNameForSigningOnly", haveDescriptors: []saml.KeyDescriptor{parsed(keyValueTestKeyNameDescriptor, "signing")}, expected: plaintext},
		{name: "KeyNameForEncryptionAndASigningCertificate", haveDescriptors: []saml.KeyDescriptor{parsed(keyValueTestKeyNameDescriptor, "encryption"), withCerts("signing", certData)}, expected: failClosed},
		{name: "ECKeyValueThenCertificate", haveDescriptors: []saml.KeyDescriptor{parsed(keyValueTestECKeyDescriptor, "encryption"), withCerts("encryption", certData)}, expected: toCert},
		{name: "ECKeyValueThenRSAKeyValue", haveDescriptors: []saml.KeyDescriptor{parsed(keyValueTestECKeyDescriptor, "encryption"), withKeyValue("", &rsa2048.PublicKey)}, expected: toKeyValue, haveKey: &rsa2048.PublicKey},

		{name: "ECCertificate", haveDescriptors: []saml.KeyDescriptor{withCerts("encryption", ecData)}, expected: toECCert},
		{name: "ECCertificateWithNoUse", haveDescriptors: []saml.KeyDescriptor{withCerts("", ecData)}, expected: toECCert},
		{name: "ECCertificateThenRSACertificate", haveDescriptors: []saml.KeyDescriptor{withCerts("encryption", ecData), withCerts("encryption", certData)}, expected: toECCert},
		{name: "P224Certificate", haveDescriptors: []saml.KeyDescriptor{withCerts("encryption", p224Data)}, expected: failClosed},
		{name: "P224CertificateThenRSACertificate", haveDescriptors: []saml.KeyDescriptor{withCerts("encryption", p224Data), withCerts("encryption", certData)}, expected: toCert},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			descriptor := saml.SPSSODescriptor{KeyDescriptors: tc.haveDescriptors}
			req := &AuthnRequest{
				IDP:                     &test.IDP,
				Now:                     now,
				spSSODescriptor:         &descriptor,
				serviceProviderMetadata: &saml.EntityDescriptor{EntityID: "https://sp.example.com/saml2/metadata", SPSSODescriptors: []saml.SPSSODescriptor{descriptor}},
			}

			key, err := req.spEncryptionKey(Issuance{})

			switch tc.expected {
			case toCert:
				require.NoError(t, err)
				assert.True(t, test.SPCertificate.Equal(key.Certificate))
				assert.True(t, certKey.Equal(key.PublicKey))
				assert.NotNil(t, req.spEncryptionKeyDescriptor())
			case toECCert:
				require.NoError(t, err)
				assert.True(t, ecdsaCert.Equal(key.Certificate))
				assert.True(t, ecdsaCert.PublicKey.(*ecdsa.PublicKey).Equal(key.PublicKey))
				assert.NotNil(t, req.spEncryptionKeyDescriptor())
			case toKeyValue:
				require.NoError(t, err)
				assert.Nil(t, key.Certificate)
				assert.True(t, tc.haveKey.Equal(key.PublicKey))
				assert.NotNil(t, req.spEncryptionKeyDescriptor())
			case plaintext:
				assert.Equal(t, os.ErrNotExist, err)
				assert.Nil(t, key)
				assert.Nil(t, req.spEncryptionKeyDescriptor())
			case failClosed:
				assert.ErrorContains(t, err, "allows encryption but has no usable key")
				assert.False(t, errors.Is(err, os.ErrNotExist))
				assert.Nil(t, key)
				assert.Nil(t, req.spEncryptionKeyDescriptor())
			case broken:
				assert.ErrorContains(t, err, "cannot ")
				assert.False(t, errors.Is(err, os.ErrNotExist))
				assert.Nil(t, key)

				assert.NotNil(t, req.spEncryptionKeyDescriptor())
			}
		})
	}
}

func TestIDPKeyValueFailsClosed(t *testing.T) {
	testCases := []struct {
		name         string
		haveTemplate string
		haveUse      string
		expected     bool
	}{
		{name: "ECKeyValueForEncryption", haveTemplate: keyValueTestECKeyDescriptor, haveUse: "encryption"},
		{name: "ECKeyValueWithNoUse", haveTemplate: keyValueTestECKeyDescriptor},
		{name: "ECKeyValueForSigning", haveTemplate: keyValueTestECKeyDescriptor, haveUse: "signing", expected: true},
		{name: "KeyNameForEncryption", haveTemplate: keyValueTestKeyNameDescriptor, haveUse: "encryption"},
		{name: "KeyNameWithNoUse", haveTemplate: keyValueTestKeyNameDescriptor},
		{name: "KeyNameForSigning", haveTemplate: keyValueTestKeyNameDescriptor, haveUse: "signing", expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, req := encryptedPartsRequest(t)
			req.spSSODescriptor.KeyDescriptors = []saml.KeyDescriptor{parsedKeyDescriptor(t, tc.haveTemplate, tc.haveUse)}

			require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, encryptedPartsSession))

			err := req.MakeResponse()
			if !tc.expected {
				assert.ErrorContains(t, err, "allows encryption but has no usable key")
				assert.Nil(t, req.assertionEl)
				assert.Nil(t, req.responseEl)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, req.assertionEl.Tag, "Assertion")
			assert.NotNil(t, req.responseEl.FindElement("./Assertion"))
			assert.Nil(t, req.responseEl.FindElement("./EncryptedAssertion"))
		})
	}
}

func TestIDPEncryptsPastWhitespaceCertificate(t *testing.T) {
	blank := saml.KeyDescriptor{Use: "encryption", KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: "\n      "}}}}}

	testCases := []struct {
		name string
		have func(descriptor *saml.SPSSODescriptor)
	}{
		{name: "AcrossDescriptors", have: func(descriptor *saml.SPSSODescriptor) {
			descriptor.KeyDescriptors = append([]saml.KeyDescriptor{blank}, descriptor.KeyDescriptors...)
		}},
		{name: "InOneDescriptor", have: func(descriptor *saml.SPSSODescriptor) {
			certificates := &descriptor.KeyDescriptors[0].KeyInfo.X509Data.X509Certificates
			*certificates = append([]saml.X509Certificate{{Data: "\n      "}}, *certificates...)
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, req := encryptedPartsRequest(t)
			tc.have(req.spSSODescriptor)

			buf, err := xml.Marshal(req.serviceProviderMetadata)
			require.NoError(t, err)

			req.serviceProviderMetadata = &saml.EntityDescriptor{}
			require.NoError(t, xml.Unmarshal(buf, req.serviceProviderMetadata))
			req.spSSODescriptor = &req.serviceProviderMetadata.SPSSODescriptors[0]
			req.acsEndpoint = &req.spSSODescriptor.AssertionConsumerServices[0]

			assert.Equal(t, req.spSSODescriptor.KeyDescriptors[0].KeyInfo.X509Data.X509Certificates[0].Data, "\n      ")

			body := respond(t, req)

			encryptedKey := req.responseEl.FindElement("./EncryptedAssertion/EncryptedData/KeyInfo/EncryptedKey")
			require.True(t, encryptedKey != nil, "the assertion is not encrypted: %s", body)
			assert.Equal(t, encryptedKey.FindElement("./KeyInfo/X509Data/X509Certificate").Text(), base64.StdEncoding.EncodeToString(spConfig(&test.SP).Certificate.Raw))

			_, err = test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			require.NoError(t, err)
		})
	}
}

func TestLogoutRequestToParticipantWithKeyValueKey(t *testing.T) {
	f := newPropagationFixture(t)
	nameIDTestServiceProviders(f.test, func(metadata *saml.EntityDescriptor) { *metadata = *keyValueMetadata(t, metadata) }, f.a, f.b)
	f.encryptParticipants(spConfig(f.a).MetadataURL.String())

	enforcer := &recordingEnforcer{}
	f.test.Config().EncryptionKeyEnforcer = enforcer

	el := sentLogoutRequestElement(t, f.a, sentLogoutRequest(t, f.startLogout(t)))
	checkEncryptedLogoutRequest(t, f.test, f.a, el)

	encryptedID, err := xmlutil.FindOneChild(el, xmlutil.SAMLAssertionNamespace, "EncryptedID")
	require.NoError(t, err)
	checkKeyValueKeyInfo(t, encryptedID, spConfig(f.a).Certificate.PublicKey.(*rsa.PublicKey))

	require.Len(t, enforcer.keys, 1)
	assert.Nil(t, enforcer.keys[0].Certificate)
}

func TestNameIDMappingToKeyValueKey(t *testing.T) {
	f := newNameIDMappingFixture(t)
	nameIDTestServiceProviders(f.test, func(metadata *saml.EntityDescriptor) {
		if metadata.EntityID == spConfig(f.b).MetadataURL.String() {
			*metadata = *keyValueMetadata(t, metadata)
		}
	}, f.a, f.b, f.c)

	enforcer := &recordingEnforcer{}
	f.test.Config().EncryptionKeyEnforcer = enforcer

	result := f.send(t, nameIDMappingOptions{})
	checkStatus(t, result.Response.Status, saml.StatusSuccess, "")

	encryptedID := result.Element.FindElement("./EncryptedID")
	require.NotNil(t, encryptedID)
	checkKeyValueKeyInfo(t, encryptedID, spConfig(f.b).Certificate.PublicKey.(*rsa.PublicKey))
	assert.Equal(t, encryptedID.FindElement("./EncryptedData/KeyInfo/EncryptedKey").SelectAttrValue("Recipient", ""), spConfig(f.b).MetadataURL.String())

	nameID, err := f.b.DecryptNameID(context.Background(), reparse(t, encryptedID))
	require.NoError(t, err)
	assert.Equal(t, nameID.Value, "b-alice")

	require.Len(t, enforcer.keys, 1)
	assert.Nil(t, enforcer.keys[0].Certificate)
	assert.True(t, spConfig(f.b).Certificate.PublicKey.(*rsa.PublicKey).Equal(enforcer.keys[0].PublicKey))

	enforcer.err = errors.New("this key is not allowed")

	f.send(t, nameIDMappingOptions{}).checkNoIdentifier(t, saml.StatusRequester, saml.StatusInvalidNameIDPolicy)
}

func TestQueryAnswerEncryptedToKeyValueKey(t *testing.T) {
	f := newQueryFixture(t)
	f.metadata = func(metadata *saml.EntityDescriptor) {
		metadata.SPSSODescriptors[0].AttributeConsumingServices = []saml.AttributeConsumingService{service(1, nil, requested(mailAttributeName, uriAttrNameFormat))}
		*metadata = *keyValueMetadata(t, metadata)
	}

	enforcer := &recordingEnforcer{}
	f.test.Config().EncryptionKeyEnforcer = enforcer

	response := f.queryAttributes(t, f.attributeQuery())
	assertQueryStatus(t, response, saml.StatusSuccess, "")
	require.Len(t, response.Assertions, 1)
	assert.Equal(t, response.Encrypted, 1)

	require.True(t, len(enforcer.keys) != 0)
	assert.Nil(t, enforcer.keys[0].Certificate)
	assert.True(t, spConfig(&f.test.SP).Certificate.PublicKey.(*rsa.PublicKey).Equal(enforcer.keys[0].PublicKey))

	enforcer.err = errors.New("this key is not allowed")
	response = f.queryAttributes(t, f.attributeQuery())
	assertQueryStatus(t, response, saml.StatusResponder, "")
	assert.Len(t, response.Assertions, 0)
}

func keyValueMetadata(t *testing.T, metadata *saml.EntityDescriptor) *saml.EntityDescriptor {
	t.Helper()

	for i := range metadata.SPSSODescriptors {
		keyDescriptors := metadata.SPSSODescriptors[i].KeyDescriptors

		for j := range keyDescriptors {
			if keyDescriptors[j].Use != "encryption" {
				continue
			}

			cert, err := samlcore.ParseCert(samlcore.FirstCertificateData(keyDescriptors[j]))
			require.NoError(t, err)

			keyDescriptors[j].KeyInfo = saml.KeyInfo{KeyValues: []saml.KeyValue{saml.NewRSAKeyValue(cert.PublicKey.(*rsa.PublicKey))}}
		}
	}

	buf, err := xml.Marshal(metadata)
	require.NoError(t, err)
	assert.Contains(t, string(buf), "<RSAKeyValue")

	parsed := &saml.EntityDescriptor{}

	require.NoError(t, xml.Unmarshal(buf, parsed))

	return parsed
}

func useKeyValueMetadata(t *testing.T, req *AuthnRequest) {
	t.Helper()

	req.serviceProviderMetadata = keyValueMetadata(t, req.serviceProviderMetadata)
	req.spSSODescriptor = &req.serviceProviderMetadata.SPSSODescriptors[0]
	req.acsEndpoint = &req.spSSODescriptor.AssertionConsumerServices[0]

	keyDescriptor := req.spEncryptionKeyDescriptor()
	require.True(t, keyDescriptor != nil, "the key value is not taken for an encryption key")
	require.Len(t, keyDescriptor.KeyInfo.X509Data.X509Certificates, 0)
}

func checkKeyValueKeyInfo(t *testing.T, encryptedEl *etree.Element, key *rsa.PublicKey) {
	t.Helper()

	encryptedKey := encryptedEl.FindElement("./EncryptedData/KeyInfo/EncryptedKey")
	require.NotNil(t, encryptedKey)

	keyInfo, err := xmlutil.FindOneChild(encryptedKey, xmlutil.XMLDSigNamespace, "KeyInfo")
	require.NoError(t, err)
	assert.Equal(t, childTags(keyInfo), []string{"KeyValue"})

	rsaKeyValue := keyInfo.FindElement("./KeyValue/RSAKeyValue")
	require.NotNil(t, rsaKeyValue)
	assert.Equal(t, rsaKeyValue.NamespaceURI(), xmlutil.XMLDSigNamespace)
	assert.Equal(t, childTags(rsaKeyValue), []string{"Modulus", "Exponent"})

	want := saml.NewRSAKeyValue(key).RSAKeyValue
	assert.Equal(t, rsaKeyValue.FindElement("./Modulus").Text(), want.Modulus)
	assert.Equal(t, rsaKeyValue.FindElement("./Exponent").Text(), want.Exponent)
}

type recordingEnforcer struct {
	keys []ServiceProviderEncryptionKey
	err  error
}

func (e *recordingEnforcer) EnforceEncryptionKey(_ context.Context, _ *AuthnRequest, key ServiceProviderEncryptionKey) error {
	e.keys = append(e.keys, key)

	return e.err
}

func parsedKeyDescriptor(t *testing.T, template, use string) saml.KeyDescriptor {
	t.Helper()

	if use == "" {
		template = strings.Replace(template, ` use="%USE%"`, "", 1)
	}

	var keyDescriptor saml.KeyDescriptor

	require.NoError(t, xml.Unmarshal([]byte(strings.Replace(template, "%USE%", use, 1)), &keyDescriptor))
	assert.Equal(t, keyDescriptor.Use, use)

	return keyDescriptor
}
