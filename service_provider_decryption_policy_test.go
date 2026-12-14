package saml

import (
	"crypto"
	"crypto/rsa"
	"io"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const rsaOAEP2009 = "http://www.w3.org/2009/xmlenc11#rsa-oaep"

// countingSPKey is the key of a service provider, which counts the private key operations it is asked to decrypt
// with, so that a test can tell that a ciphertext was refused before anything was decrypted.
type countingSPKey struct {
	*rsa.PrivateKey

	decryptions int
}

func (k *countingSPKey) Decrypt(rand io.Reader, msg []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	k.decryptions++

	return k.PrivateKey.Decrypt(rand, msg, opts)
}

// decryptElement returns the element that encryptedEl holds, decrypted as one that a verified signature covers,
// for a test that looks at what was encrypted.
func (sp *ServiceProvider) decryptElement(encryptedEl *etree.Element) (*etree.Element, error) {
	decrypter, err := sp.elementDecrypter(true)
	if err != nil {
		return nil, err
	}

	return decrypter.decrypt(encryptedEl)
}

// decryptionPolicyResponse returns a response from the identity provider to the test service provider, for the
// request id-request, which signs what sign says and encrypts with content. With encryptedID the NameID is an
// EncryptedID, and with plaintextAssertion the assertion is not encrypted as a whole. The service provider is given
// a key that counts its decryptions.
func decryptionPolicyResponse(t *testing.T, sign ResponseSigning, content string, encryptedID, plaintextAssertion bool) (*IdentityProviderTest, *countingSPKey, string) {
	t.Helper()

	test, req := encryptedPartsRequest(t)

	if sign == SignResponse {
		// The assertion is then only signed if the metadata asks for it.
		wantAssertionsSigned := false
		req.SPSSODescriptor.WantAssertionsSigned = &wantAssertionsSigned
	}

	test.IDP.IssuancePolicy = issuancePolicyFunc(func(r IssuanceRequest) (Issuance, error) {
		issuance := r.Defaults
		issuance.Sign = sign
		issuance.ContentEncryptionMethod = content

		if plaintextAssertion {
			issuance.AssertionEncryption = NoAssertionEncryption
		}

		return issuance, nil
	})

	if encryptedID {
		requestEncryptedID(req)
	}

	body := respond(t, req)

	key := &countingSPKey{PrivateKey: test.SPKey}
	test.SP.Key = key

	return test, key, body
}

// encryptionAlgorithms returns the content encryption algorithms of the EncryptedAssertion and the EncryptedID of
// the response, which are empty for one that it doesn't have.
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

// Errata E93: an EncryptedAssertion in CBC mode, which doesn't protect its own integrity, is only decrypted when a
// signature that verified covers it. The signature of the assertion is inside the ciphertext, so only that of the
// Response can. Without it the ciphertext is refused before the key is decrypted, so a tampered one tells nothing
// about what it decrypts to.
func TestSPRefusesCBCEncryptedAssertionInUnsignedResponse(t *testing.T) {
	for _, content := range []string{aes128CBC, aes192CBC, aes256CBC} {
		t.Run(content, func(t *testing.T) {
			test, key, body := decryptionPolicyResponse(t, SignAssertion, content, false, false)
			require.False(t, hasSignature(t, body, "./Signature"))

			assertionAlgorithm, _ := encryptionAlgorithms(t, body)
			require.Equal(t, content, assertionAlgorithm)

			_, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
			require.Error(t, err)
			assert.ErrorContains(t, privateError(err), "not covered by a verified signature")
			assert.Equal(t, 0, key.decryptions)
		})
	}
}

// Listing CBC doesn't lift the requirement of a signature over it.
func TestSPRefusesListedCBCInUnsignedResponse(t *testing.T) {
	test, key, body := decryptionPolicyResponse(t, SignAssertion, aes128CBC, false, false)
	test.SP.ContentEncryptionMethods = []string{aes128CBC}

	_, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
	require.Error(t, err)
	assert.ErrorContains(t, privateError(err), "not covered by a verified signature")
	assert.Equal(t, 0, key.decryptions)
}

func TestSPAcceptsCBCEncryptedAssertionInSignedResponse(t *testing.T) {
	for name, sign := range map[string]ResponseSigning{"response and assertion": SignResponseAndAssertion, "response only": SignResponse} {
		t.Run(name, func(t *testing.T) {
			test, key, body := decryptionPolicyResponse(t, sign, aes128CBC, false, false)
			require.True(t, hasSignature(t, body, "./Signature"))

			assertion, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
			require.NoError(t, err)
			assert.Equal(t, "alice@example.com", assertion.Subject.NameID.Value)
			assert.NotZero(t, key.decryptions)
		})
	}
}

func TestSPAcceptsGCMEncryptedAssertionInUnsignedResponse(t *testing.T) {
	for _, content := range []string{aes128GCM, aes192GCM, aes256GCM} {
		t.Run(content, func(t *testing.T) {
			test, _, body := decryptionPolicyResponse(t, SignAssertion, content, false, false)
			require.False(t, hasSignature(t, body, "./Signature"))

			assertion, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
			require.NoError(t, err)
			assert.Equal(t, "alice@example.com", assertion.Subject.NameID.Value)
		})
	}
}

// The signature of an assertion covers an EncryptedID in it (SAMLCore §6.2), so one in CBC mode is decrypted once
// that signature has verified, although the Response is not signed. An assertion that has no signature is refused
// before anything in it is decrypted, unless the signature of the Response covers it.
func TestSPDecryptsCBCEncryptedIDOnlyUnderAVerifiedSignature(t *testing.T) {
	t.Run("signed assertion in an unsigned response", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, SignAssertion, aes128CBC, true, true)
		require.False(t, hasSignature(t, body, "./Signature"))
		require.True(t, hasSignature(t, body, "./Assertion/Signature"))

		_, nameIDAlgorithm := encryptionAlgorithms(t, body)
		require.Equal(t, aes128CBC, nameIDAlgorithm)

		assertion, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
		require.NoError(t, err)
		assert.Equal(t, "alice@example.com", assertion.Subject.NameID.Value)
		assert.NotZero(t, key.decryptions)
	})

	t.Run("unsigned assertion in a signed response", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, SignResponse, aes128CBC, true, true)
		require.True(t, hasSignature(t, body, "./Signature"))
		require.False(t, hasSignature(t, body, "./Assertion/Signature"))

		assertion, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
		require.NoError(t, err)
		assert.Equal(t, "alice@example.com", assertion.Subject.NameID.Value)
		assert.NotZero(t, key.decryptions)
	})

	t.Run("unsigned assertion in an unsigned response", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, SignAssertion, aes128CBC, true, true)

		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromString(body))
		assertionEl := doc.Root().FindElement("./Assertion")
		assertionEl.RemoveChild(assertionEl.FindElement("./Signature"))

		body, err := doc.WriteToString()
		require.NoError(t, err)

		_, err = test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
		require.Error(t, err)
		assert.Equal(t, 0, key.decryptions)
	})
}

// An algorithm that the policy doesn't list is refused before anything is decrypted, whatever covers it.
func TestSPRefusesAlgorithmsThatAreNotListed(t *testing.T) {
	t.Run("content encryption", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, SignResponseAndAssertion, aes128GCM, false, false)
		test.SP.ContentEncryptionMethods = []string{aes256GCM}

		_, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
		require.Error(t, err)
		assert.ErrorContains(t, privateError(err), "is not allowed")
		assert.Equal(t, 0, key.decryptions)
	})

	t.Run("triple des is not supported", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, SignResponseAndAssertion, aes128GCM, false, false)
		test.SP.ContentEncryptionMethods = []string{tripleDES}

		_, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
		require.Error(t, err)
		assert.ErrorContains(t, privateError(err), "ServiceProvider.ContentEncryptionMethods")
		assert.Equal(t, 0, key.decryptions)

		// A key that nothing can be decrypted with is not published for encryption.
		assert.Nil(t, encryptionKeyDescriptor(test.SP.Metadata()))
	})

	t.Run("key transport", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, SignResponseAndAssertion, aes128GCM, false, false)
		test.SP.KeyTransportMethods = []string{rsaOAEP2009}

		_, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
		require.Error(t, err)
		assert.ErrorContains(t, privateError(err), "key transport algorithm")
		assert.Equal(t, 0, key.decryptions)
	})

	t.Run("unsupported key transport", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, SignResponseAndAssertion, aes128GCM, false, false)
		test.SP.KeyTransportMethods = []string{"http://www.w3.org/2001/04/xmlenc#rsa-1_5"}

		_, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
		require.Error(t, err)
		assert.ErrorContains(t, privateError(err), "ServiceProvider.KeyTransportMethods")
		assert.Equal(t, 0, key.decryptions)
	})
}

func encryptionKeyDescriptor(metadata *EntityDescriptor) *KeyDescriptor {
	for i, descriptor := range metadata.SPSSODescriptors[0].KeyDescriptors {
		if descriptor.Use == "encryption" {
			return &metadata.SPSSODescriptors[0].KeyDescriptors[i]
		}
	}

	return nil
}

func encryptionMethodAlgorithms(descriptor *KeyDescriptor) []string {
	algorithms := make([]string, 0, len(descriptor.EncryptionMethods))
	for _, method := range descriptor.EncryptionMethods {
		algorithms = append(algorithms, method.Algorithm)
	}

	return algorithms
}

// The metadata lists exactly the algorithms that are accepted, with those in GCM mode first, so that an identity
// provider which negotiates (Metadata Profile for Algorithm Support §2.5) encrypts with GCM.
func TestSPMetadataListsTheDecryptionPolicy(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)

		descriptor := encryptionKeyDescriptor(test.SP.Metadata())
		require.NotNil(t, descriptor)
		assert.Equal(t, []string{aes128GCM, aes192GCM, aes256GCM, aes128CBC, aes192CBC, aes256CBC, rsaOAEP, rsaOAEP2009}, encryptionMethodAlgorithms(descriptor))

		for _, method := range descriptor.EncryptionMethods {
			assert.Nil(t, method.DigestMethod)
			assert.Nil(t, method.MGF)
		}
	})

	t.Run("listed", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.SP.ContentEncryptionMethods = []string{aes256CBC, aes256GCM}
		test.SP.KeyTransportMethods = []string{rsaOAEP2009}
		test.SP.KeyTransportDigestMethods = []string{"http://www.w3.org/2001/04/xmlenc#sha256"}

		descriptor := encryptionKeyDescriptor(test.SP.Metadata())
		require.NotNil(t, descriptor)
		assert.Equal(t, []string{aes256GCM, aes256CBC, rsaOAEP2009}, encryptionMethodAlgorithms(descriptor))

		transport := descriptor.EncryptionMethods[2]
		require.NotNil(t, transport.DigestMethod)
		assert.Equal(t, "http://www.w3.org/2001/04/xmlenc#sha256", transport.DigestMethod.Algorithm)
		require.NotNil(t, transport.MGF)
		assert.Equal(t, "http://www.w3.org/2009/xmlenc11#mgf1sha256", transport.MGF.Algorithm)
	})

	t.Run("gcm only is negotiated by the identity provider of this library", func(t *testing.T) {
		test, req := encryptedPartsRequest(t)
		test.SP.ContentEncryptionMethods = []string{aes256GCM}

		metadata := test.SP.Metadata()
		req.ServiceProviderMetadata, req.SPSSODescriptor = metadata, &metadata.SPSSODescriptors[0]
		req.ACSEndpoint = &metadata.SPSSODescriptors[0].AssertionConsumerServices[0]

		body := respond(t, req)

		assertionAlgorithm, _ := encryptionAlgorithms(t, body)
		assert.Equal(t, aes256GCM, assertionAlgorithm)

		_, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
		require.NoError(t, err)
	})
}

// artifactResponseFor returns an ArtifactResponse from the identity provider of test to the ArtifactResolve
// id-resolve, which holds the Response of body, and is signed if signed is set.
func artifactResponseFor(t *testing.T, test *IdentityProviderTest, body string, signed bool) *etree.Element {
	t.Helper()

	responseDoc := etree.NewDocument()
	require.NoError(t, responseDoc.ReadFromString(body))

	el := etree.NewElement("samlp:ArtifactResponse")
	el.CreateAttr("xmlns:samlp", samlProtocolNS)
	el.CreateAttr("xmlns:saml", samlAssertionNamespace)
	el.CreateAttr("ID", "id-artifact-response")
	el.CreateAttr("InResponseTo", "id-resolve")
	el.CreateAttr("Version", "2.0")
	el.CreateAttr("IssueInstant", TimeNow().UTC().Format(timeFormat))
	el.CreateElement("saml:Issuer").SetText(test.IDP.Metadata().EntityID)
	el.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").CreateAttr("Value", StatusSuccess)
	el.AddChild(responseDoc.Root())

	if signed {
		signingContext, err := test.IDP.signingContext()
		require.NoError(t, err)

		el, err = signingContext.SignEnveloped(el)
		require.NoError(t, err)

		// SAMLCore §3.2.2: the Signature follows the Issuer.
		signature := el.RemoveChildAt(len(el.Child) - 1)
		el.InsertChildAt(1, signature)
	}

	return reparse(t, el)
}

// The signature of an ArtifactResponse covers the Response in it, and so an EncryptedAssertion in CBC mode in a
// Response that is not signed itself.
func TestSPDecryptsCBCInUnsignedResponseOfSignedArtifactResponse(t *testing.T) {
	t.Run("signed", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, SignAssertion, aes128CBC, false, false)
		require.False(t, hasSignature(t, body, "./Signature"))

		assertion, err := test.SP.parseArtifactResponse(t.Context(), artifactResponseFor(t, test, body, true), []string{"id-request"}, "id-resolve", TimeNow(), test.SP.AcsURL)
		require.NoError(t, privateError(err))
		assert.Equal(t, "alice@example.com", assertion.Subject.NameID.Value)
		assert.NotZero(t, key.decryptions)
	})

	t.Run("unsigned", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, SignAssertion, aes128CBC, false, false)

		_, err := test.SP.parseArtifactResponse(t.Context(), artifactResponseFor(t, test, body, false), []string{"id-request"}, "id-resolve", TimeNow(), test.SP.AcsURL)
		require.Error(t, err)
		assert.ErrorContains(t, privateError(err), "not covered by a verified signature")
		assert.Equal(t, 0, key.decryptions)
	})
}

// A list that names an algorithm which isn't supported refuses everything that is encrypted, and nothing else: an
// assertion with no encrypted part is accepted as it is with a valid list.
func TestSPWithInvalidDecryptionPolicyAcceptsPlaintextAssertion(t *testing.T) {
	const unsupported = "http://www.w3.org/2001/04/xmlenc#tripledes-cbc"

	t.Run("plaintext", func(t *testing.T) {
		test, key, body := decryptionPolicyResponse(t, SignAssertion, aes128GCM, false, true)
		test.SP.ContentEncryptionMethods = []string{unsupported}

		assertion, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
		require.NoError(t, privateError(err))
		assert.Equal(t, "alice@example.com", assertion.Subject.NameID.Value)
		assert.Equal(t, 0, key.decryptions)
	})

	for name, encryptedID := range map[string]bool{"encrypted name id": true, "encrypted assertion": false} {
		t.Run(name, func(t *testing.T) {
			test, key, body := decryptionPolicyResponse(t, SignAssertion, aes128GCM, encryptedID, encryptedID)
			test.SP.ContentEncryptionMethods = []string{unsupported}

			_, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
			require.Error(t, err)
			assert.ErrorContains(t, privateError(err), "ServiceProvider.ContentEncryptionMethods: unsupported algorithm")
			assert.Equal(t, 0, key.decryptions)
		})
	}
}

// Whether an element is in GCM mode is decided from the EncryptedData that is decrypted, which is the one of the
// XML Encryption namespace, and not from an element of another namespace with the same name before it.
func TestAuthenticatedEncryptionIsOfTheEncryptedDataThatIsDecrypted(t *testing.T) {
	el := etree.NewElement("saml:EncryptedID")
	el.CreateAttr("xmlns:saml", samlAssertionNamespace)

	decoy := el.CreateElement("decoy:EncryptedData")
	decoy.CreateAttr("xmlns:decoy", "urn:example:decoy")
	decoy.CreateElement("decoy:EncryptionMethod").CreateAttr("Algorithm", aes128GCM)

	data := el.CreateElement("xenc:EncryptedData")
	data.CreateAttr("xmlns:xenc", xmlencNamespace)
	method := data.CreateElement("xenc:EncryptionMethod")
	method.CreateAttr("Algorithm", aes128CBC)

	el = reparse(t, el)
	assert.False(t, isAuthenticatedEncryption(el))

	el.FindElement("./EncryptedData[2]/EncryptionMethod").CreateAttr("Algorithm", aes128GCM)
	assert.True(t, isAuthenticatedEncryption(el))
}
