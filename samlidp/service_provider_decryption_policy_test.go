// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto"
	"crypto/rsa"
	"io"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlutil"
	"authelia.com/provider/saml/samlsp"
)

func TestSPRefusesCBCEncryptedAssertionInUnsignedResponse(t *testing.T) {
	for _, content := range []string{aes128CBC, aes192CBC, aes256CBC} {
		t.Run(content, func(t *testing.T) {
			test, key, body := decryptionPolicyResponse(t, saml.SignAssertion, content, false, false)
			require.False(t, hasSignature(t, body, "./Signature"))

			assertionAlgorithm, _ := encryptionAlgorithms(t, body)
			require.Equal(t, content, assertionAlgorithm)

			_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			require.Error(t, err)
			assert.ErrorContains(t, privateError(err), "not covered by a verified signature")
			assert.Equal(t, 0, key.decryptions)
		})
	}
}

func TestSPRefusesListedCBCInUnsignedResponse(t *testing.T) {
	test, key, body := decryptionPolicyResponse(t, saml.SignAssertion, aes128CBC, false, false)
	spConfig(&test.SP).ContentEncryptionMethods = []string{aes128CBC}

	_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.Error(t, err)
	assert.ErrorContains(t, privateError(err), "not covered by a verified signature")
	assert.Equal(t, 0, key.decryptions)
}

func TestSPAcceptsCBCEncryptedAssertionInSignedResponse(t *testing.T) {
	testCases := []struct {
		name string
		have saml.ResponseSigning
	}{{name: "ResponseAndAssertion", have: saml.SignResponseAndAssertion}, {name: "ResponseOnly", have: saml.SignResponse}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, key, body := decryptionPolicyResponse(t, tc.have, aes128CBC, false, false)
			require.True(t, hasSignature(t, body, "./Signature"))

			assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			require.NoError(t, err)
			assert.Equal(t, "alice@example.com", assertion.Assertion().Subject.NameID.Value)
			assert.NotZero(t, key.decryptions)
		})
	}
}

func TestSPAcceptsGCMEncryptedAssertionInUnsignedResponse(t *testing.T) {
	for _, content := range []string{aes128GCM, aes192GCM, aes256GCM} {
		t.Run(content, func(t *testing.T) {
			test, _, body := decryptionPolicyResponse(t, saml.SignAssertion, content, false, false)
			require.False(t, hasSignature(t, body, "./Signature"))

			assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			require.NoError(t, err)
			assert.Equal(t, "alice@example.com", assertion.Assertion().Subject.NameID.Value)
		})
	}
}

func TestSPDecryptsCBCEncryptedIDOnlyUnderAVerifiedSignature(t *testing.T) {
	t.Run("SignedAssertionInAnUnsignedResponse", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, saml.SignAssertion, aes128CBC, true, true)
		require.False(t, hasSignature(t, body, "./Signature"))
		require.True(t, hasSignature(t, body, "./Assertion/Signature"))

		_, nameIDAlgorithm := encryptionAlgorithms(t, body)
		require.Equal(t, aes128CBC, nameIDAlgorithm)

		assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
		require.NoError(t, err)
		assert.Equal(t, "alice@example.com", assertion.Assertion().Subject.NameID.Value)
		assert.NotZero(t, key.decryptions)
	})

	t.Run("UnsignedAssertionInASignedResponse", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, saml.SignResponse, aes128CBC, true, true)
		require.True(t, hasSignature(t, body, "./Signature"))
		require.False(t, hasSignature(t, body, "./Assertion/Signature"))

		assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
		require.NoError(t, err)
		assert.Equal(t, "alice@example.com", assertion.Assertion().Subject.NameID.Value)
		assert.NotZero(t, key.decryptions)
	})

	t.Run("UnsignedAssertionInAnUnsignedResponse", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, saml.SignAssertion, aes128CBC, true, true)

		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromString(body))
		assertionEl := doc.Root().FindElement("./Assertion")
		assertionEl.RemoveChild(assertionEl.FindElement("./Signature"))

		body, err := doc.WriteToString()
		require.NoError(t, err)

		_, err = test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
		require.Error(t, err)
		assert.Equal(t, 0, key.decryptions)
	})
}

func TestSPRefusesAlgorithmsThatAreNotListed(t *testing.T) {
	t.Run("ContentEncryption", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, saml.SignResponseAndAssertion, aes128GCM, false, false)
		spConfig(&test.SP).ContentEncryptionMethods = []string{aes256GCM}

		_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
		require.Error(t, err)
		assert.ErrorContains(t, privateError(err), "is not allowed")
		assert.Equal(t, 0, key.decryptions)
	})

	t.Run("UnsupportedContentEncryption", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, saml.SignResponseAndAssertion, aes128GCM, false, false)
		spConfig(&test.SP).ContentEncryptionMethods = []string{camellia128CBC}

		_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
		require.Error(t, err)
		assert.ErrorContains(t, privateError(err), "samlsp.Config.ContentEncryptionMethods")
		assert.Equal(t, 0, key.decryptions)

		assert.Nil(t, encryptionKeyDescriptor(test.SP.Metadata(context.Background())))
	})

	t.Run("KeyTransport", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, saml.SignResponseAndAssertion, aes128GCM, false, false)
		spConfig(&test.SP).KeyTransportMethods = []string{rsaOAEP2009}

		_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
		require.Error(t, err)
		assert.ErrorContains(t, privateError(err), "key transport algorithm")
		assert.Equal(t, 0, key.decryptions)
	})

	t.Run("UnsupportedKeyTransport", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, saml.SignResponseAndAssertion, aes128GCM, false, false)
		spConfig(&test.SP).KeyTransportMethods = []string{"http://www.w3.org/2009/xmlenc11#dh-es"}

		_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
		require.Error(t, err)
		assert.ErrorContains(t, privateError(err), "samlsp.Config.KeyTransportMethods")
		assert.Equal(t, 0, key.decryptions)
	})
}

func TestSPDecryptsKeyTransportedWithSHA384(t *testing.T) {
	testCases := []struct {
		name string
		have saml.EncryptionMethod
	}{
		{name: "RSAOAEPMgf1p", have: oaepMethod(rsaOAEP, digestSHA384, "")},
		{name: "RSAOAEPMgf1pWithTheXMLEncryptionIdentifier", have: oaepMethod(rsaOAEP, digestXMLEnc384, "")},
		{name: "RSAOAEP", have: oaepMethod(rsaOAEP11, digestSHA384, mgf1SHA384)},
		{name: "RSAOAEPWithTheXMLEncryptionIdentifier", have: oaepMethod(rsaOAEP11, digestXMLEnc384, mgf1SHA384)},
		{name: "RSAOAEPWithASHA256Digest", have: oaepMethod(rsaOAEP11, digestSHA256, mgf1SHA384)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, req := encryptedPartsRequest(t)

			metadata := test.SP.Metadata(context.Background())
			encryptionKeyDescriptor(metadata).EncryptionMethods = []saml.EncryptionMethod{method(aes128GCM), tc.have}
			req.serviceProviderMetadata, req.spSSODescriptor = metadata, &metadata.SPSSODescriptors[0]
			req.acsEndpoint = &metadata.SPSSODescriptors[0].AssertionConsumerServices[0]

			body := respond(t, req)
			assert.Contains(t, body, `Algorithm="`+tc.have.DigestMethod.Algorithm+`"`)

			assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			require.NoError(t, privateError(err))
			assert.Equal(t, "alice@example.com", assertion.Assertion().Subject.NameID.Value)

			spConfig(&test.SP).KeyTransportDigestMethods = []string{digestSHA256}

			_, err = test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			require.Error(t, err)
			assert.ErrorContains(t, privateError(err), "is not allowed")
		})
	}
}

func TestSPMetadataListsTheDecryptionPolicy(t *testing.T) {
	t.Run("Default", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)

		descriptor := encryptionKeyDescriptor(test.SP.Metadata(context.Background()))
		require.NotNil(t, descriptor)
		assert.Equal(t, []string{aes128GCM, aes192GCM, aes256GCM, aes128CBC, aes192CBC, aes256CBC, rsaOAEP, rsaOAEP2009}, encryptionMethodAlgorithms(descriptor))

		for _, method := range descriptor.EncryptionMethods {
			assert.Nil(t, method.DigestMethod)
			assert.Nil(t, method.MGF)
		}
	})

	t.Run("Listed", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		spConfig(&test.SP).ContentEncryptionMethods = []string{aes256CBC, aes256GCM}
		spConfig(&test.SP).KeyTransportMethods = []string{rsaOAEP2009}
		spConfig(&test.SP).KeyTransportDigestMethods = []string{"http://www.w3.org/2001/04/xmlenc#sha256"}

		descriptor := encryptionKeyDescriptor(test.SP.Metadata(context.Background()))
		require.NotNil(t, descriptor)
		assert.Equal(t, []string{aes256GCM, aes256CBC, rsaOAEP2009}, encryptionMethodAlgorithms(descriptor))

		transport := descriptor.EncryptionMethods[2]
		require.NotNil(t, transport.DigestMethod)
		assert.Equal(t, "http://www.w3.org/2001/04/xmlenc#sha256", transport.DigestMethod.Algorithm)
		require.NotNil(t, transport.MGF)
		assert.Equal(t, "http://www.w3.org/2009/xmlenc11#mgf1sha256", transport.MGF.Algorithm)
	})

	for _, identifier := range []string{digestSHA384, digestXMLEnc384} {
		t.Run("SHA384ListedAs/"+identifier, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			spConfig(&test.SP).KeyTransportMethods = []string{rsaOAEP2009}
			spConfig(&test.SP).KeyTransportDigestMethods = []string{identifier}

			descriptor := encryptionKeyDescriptor(test.SP.Metadata(context.Background()))
			require.NotNil(t, descriptor)
			assert.Contains(t, descriptor.EncryptionMethods, oaepMethod(rsaOAEP2009, digestSHA384, mgf1SHA384))
		})
	}

	t.Run("GCMOnlyIsNegotiatedByTheIdentityProviderOfThisLibrary", func(t *testing.T) {
		test, req := encryptedPartsRequest(t)
		spConfig(&test.SP).ContentEncryptionMethods = []string{aes256GCM}

		metadata := test.SP.Metadata(context.Background())
		req.serviceProviderMetadata, req.spSSODescriptor = metadata, &metadata.SPSSODescriptors[0]
		req.acsEndpoint = &metadata.SPSSODescriptors[0].AssertionConsumerServices[0]

		body := respond(t, req)

		assertionAlgorithm, _ := encryptionAlgorithms(t, body)
		assert.Equal(t, aes256GCM, assertionAlgorithm)

		_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
		require.NoError(t, err)
	})
}

func TestSPDecryptsCBCInUnsignedResponseOfSignedArtifactResponse(t *testing.T) {
	t.Run("Signed", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, saml.SignAssertion, aes128CBC, false, false)
		require.False(t, hasSignature(t, body, "./Signature"))

		assertion, err := spParseArtifactResponse(t.Context(), &test.SP, artifactResponseFor(t, test, body, true), []string{"id-request"}, "id-resolve", testNow(), spConfig(&test.SP).AcsURL)
		require.NoError(t, privateError(err))
		assert.Equal(t, "alice@example.com", assertion.Subject.NameID.Value)
		assert.NotZero(t, key.decryptions)
	})

	t.Run("Unsigned", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, saml.SignAssertion, aes128CBC, false, false)

		_, err := spParseArtifactResponse(t.Context(), &test.SP, artifactResponseFor(t, test, body, false), []string{"id-request"}, "id-resolve", testNow(), spConfig(&test.SP).AcsURL)
		require.Error(t, err)
		assert.ErrorContains(t, privateError(err), "not covered by a verified signature")
		assert.Equal(t, 0, key.decryptions)
	})
}

func TestSPWithInvalidDecryptionPolicyAcceptsPlaintextAssertion(t *testing.T) {
	const unsupported = camellia128CBC

	t.Run("Plaintext", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, saml.SignAssertion, aes128GCM, false, true)
		spConfig(&test.SP).ContentEncryptionMethods = []string{unsupported}

		assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
		require.NoError(t, privateError(err))
		assert.Equal(t, "alice@example.com", assertion.Assertion().Subject.NameID.Value)
		assert.Equal(t, 0, key.decryptions)
	})

	testCases := []struct {
		name string
		have bool
	}{{name: "EncryptedNameID", have: true}, {name: "EncryptedAssertion", have: false}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, key, body := decryptionPolicyResponse(t, saml.SignAssertion, aes128GCM, tc.have, tc.have)
			spConfig(&test.SP).ContentEncryptionMethods = []string{unsupported}

			_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			require.Error(t, err)
			assert.ErrorContains(t, privateError(err), "samlsp.Config.ContentEncryptionMethods: unsupported algorithm")
			assert.Equal(t, 0, key.decryptions)
		})
	}
}

type countingSPKey struct {
	*rsa.PrivateKey

	decryptions int
}

func (k *countingSPKey) Decrypt(rand io.Reader, msg []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	k.decryptions++

	return k.PrivateKey.Decrypt(rand, msg, opts)
}

func spDecryptElement(ctx context.Context, sp *samlsp.Provider, encryptedEl *etree.Element) (*etree.Element, error) {
	decrypter, err := spElementDecrypter(ctx, sp, true)
	if err != nil {
		return nil, err
	}

	return decrypter.Decrypt(encryptedEl)
}

func decryptionPolicyResponse(t *testing.T, sign saml.ResponseSigning, content string, encryptedID, plaintextAssertion bool) (*IdentityProviderTest, *countingSPKey, string) {
	t.Helper()

	test, req := encryptedPartsRequest(t)

	if sign == saml.SignResponse {
		wantAssertionsSigned := false
		req.spSSODescriptor.WantAssertionsSigned = &wantAssertionsSigned
	}

	test.Config().IssuancePolicy = issuancePolicyFunc(func(r IssuanceRequest) (Issuance, error) {
		issuance := r.Defaults
		issuance.Sign, issuance.AllowUnsignedCBC = sign, true
		issuance.ContentEncryptionMethod = content

		if plaintextAssertion {
			issuance.AssertionEncryption = saml.NoAssertionEncryption
		}

		return issuance, nil
	})

	if encryptedID {
		requestEncryptedID(req)
	}

	body := respond(t, req)

	key := &countingSPKey{PrivateKey: test.SPKey}
	spConfig(&test.SP).Key = key

	return test, key, body
}

func encryptionAlgorithms(t *testing.T, body string) (assertion, nameID string) {
	t.Helper()

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(body))

	if el := doc.Root().FindElement("./EncryptedAssertion/EncryptedData/EncryptionMethod"); el != nil {
		assertion = el.SelectAttrValue("Algorithm", "")
	}

	if el := doc.Root().FindElement("./Assertion/Subject/EncryptedID/EncryptedData/EncryptionMethod"); el != nil {
		nameID = el.SelectAttrValue("Algorithm", "")
	}

	return assertion, nameID
}

func hasSignature(t *testing.T, body, path string) bool {
	t.Helper()

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(body))

	return doc.Root().FindElement(path) != nil
}

func encryptionKeyDescriptor(metadata *saml.EntityDescriptor) *saml.KeyDescriptor {
	for i, descriptor := range metadata.SPSSODescriptors[0].KeyDescriptors {
		if descriptor.Use == "encryption" {
			return &metadata.SPSSODescriptors[0].KeyDescriptors[i]
		}
	}

	return nil
}

func encryptionMethodAlgorithms(descriptor *saml.KeyDescriptor) []string {
	algorithms := make([]string, 0, len(descriptor.EncryptionMethods))
	for _, method := range descriptor.EncryptionMethods {
		algorithms = append(algorithms, method.Algorithm)
	}

	return algorithms
}

func artifactResponseFor(t *testing.T, test *IdentityProviderTest, body string, signed bool) *etree.Element {
	t.Helper()

	responseDoc := etree.NewDocument()
	require.NoError(t, responseDoc.ReadFromString(body))

	el := etree.NewElement("samlp:ArtifactResponse")
	el.CreateAttr("xmlns:samlp", xmlutil.SAMLProtocolNS)
	el.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)
	el.CreateAttr("ID", "id-artifact-response")
	el.CreateAttr("InResponseTo", "id-resolve")
	el.CreateAttr("Version", "2.0")
	el.CreateAttr("IssueInstant", testNow().UTC().Format(timeutil.TimeFormat))
	el.CreateElement("saml:Issuer").SetText(test.IDP.Metadata(context.Background()).EntityID)
	el.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").CreateAttr("Value", saml.StatusSuccess)
	el.AddChild(responseDoc.Root())

	if signed {
		signingContext, err := test.IDP.defaultSigningContext(context.Background(), &signingExchange{})
		require.NoError(t, err)

		el, err = signingContext.SignEnveloped(el)
		require.NoError(t, err)

		signature := el.RemoveChildAt(len(el.Child) - 1)
		el.InsertChildAt(1, signature)
	}

	return reparse(t, el)
}
