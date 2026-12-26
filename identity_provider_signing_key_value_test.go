// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"crypto/rsa"
	"encoding/xml"
	"net/http"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/sigverify"
)

func TestValidateAcceptsPostSignedWithKeyValueKey(t *testing.T) {
	key, _ := spCertTestKeys(t)
	test := signingKeyValueIDP(t, key, &key.PublicKey)

	body := signedPostBody(t, &test.SP, nil)
	require.Contains(t, string(body), "X509Certificate")
	require.NoError(t, validatePost(t, test, body))
}

func TestValidateAcceptsRedirectSignedWithKeyValueKey(t *testing.T) {
	key, _ := spCertTestKeys(t)
	test := signingKeyValueIDP(t, key, &key.PublicKey)

	require.NoError(t, validateURL(t, test, signedRedirectURL(t, test).String()))
}

func TestValidateAcceptsPostSignedWithKeyValueKeyAndNoKeyInfo(t *testing.T) {
	key, _ := spCertTestKeys(t)
	test := signingKeyValueIDP(t, key, &key.PublicKey)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(signedPostBody(t, &test.SP, nil)))

	keyInfo := doc.Root().FindElement("./Signature/KeyInfo")
	require.NotNil(t, keyInfo)
	keyInfo.Parent().RemoveChild(keyInfo)

	body, err := doc.WriteToBytes()
	require.NoError(t, err)
	require.NoError(t, validatePost(t, test, body))
}

func TestValidateRejectsSignatureByAnotherKeyThanTheKeyValue(t *testing.T) {
	key, _ := spCertTestKeys(t)

	t.Run("post", func(t *testing.T) {
		test := signingKeyValueIDP(t, key, &key.PublicKey)
		spConfig(&test.SP).Key = test.SPKey

		assert.ErrorContains(t, validatePost(t, test, signedPostBody(t, &test.SP, nil)), "signature")
	})

	t.Run("redirect", func(t *testing.T) {
		test := signingKeyValueIDP(t, key, &key.PublicKey)
		spConfig(&test.SP).Key = test.SPKey

		assert.ErrorContains(t, validateURL(t, test, signedRedirectURL(t, test).String()), "signature")
	})

	t.Run("altered", func(t *testing.T) {
		test := signingKeyValueIDP(t, key, &key.PublicKey)
		body := signedPostBody(t, &test.SP, nil)
		altered := strings.Replace(string(body), `AssertionConsumerServiceURL="https://sp.example.com/saml2/acs"`,
			`AssertionConsumerServiceURL="https://sp.example.com/saml2/acs" ProviderName="other"`, 1)
		require.NotEqual(t, string(body), altered)

		assert.ErrorContains(t, validatePost(t, test, []byte(altered)), "signature")
	})
}

func TestValidateHoldsKeyValueKeyToSignatureMethods(t *testing.T) {
	key, _ := spCertTestKeys(t)

	t.Run("post", func(t *testing.T) {
		test := signingKeyValueIDP(t, key, &key.PublicKey)
		test.Config().SignatureMethods = []string{dsig.RSASHA512SignatureMethod}

		assert.Contains(t, errorText(validatePost(t, test, signedPostBody(t, &test.SP, nil))), "is not allowed")
	})

	t.Run("redirect", func(t *testing.T) {
		test := signingKeyValueIDP(t, key, &key.PublicKey)
		test.Config().SignatureMethods = []string{dsig.RSASHA512SignatureMethod}

		assert.Contains(t, errorText(validateURL(t, test, signedRedirectURL(t, test).String())), "is not allowed")
	})
}

func TestSigningKeysSkipKeyValueOfAnotherType(t *testing.T) {
	key, _ := spCertTestKeys(t)

	keys, err := signingKeysOf(keyValueKeyDescriptor(t, dsaKeyValueXML+ecKeyValueXML))
	require.NoError(t, err)
	assert.Empty(t, keys)

	keys, err = signingKeysOf(
		keyValueKeyDescriptor(t, dsaKeyValueXML),
		keyValueKeyDescriptor(t, ecKeyValueXML+rsaKeyValueXML(t, &key.PublicKey)),
	)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Nil(t, keys[0].Certificate)
	assert.True(t, key.PublicKey.Equal(keys[0].PublicKey))

	test := signatureTestIDP(t)
	test.Config().WantAuthnRequestsSigned = true

	metadata := test.SP.Metadata(context.Background())
	for i := range metadata.SPSSODescriptors {
		metadata.SPSSODescriptors[i].KeyDescriptors = []KeyDescriptor{keyValueKeyDescriptor(t, dsaKeyValueXML)}
	}

	useServiceProviderMetadata(test, metadata)

	assert.Contains(t, errorText(validatePost(t, test, signedPostBody(t, &test.SP, nil))), "has no signing key")
}

func TestSigningKeysIncludeKeyValueWithNoUse(t *testing.T) {
	key, _ := spCertTestKeys(t)

	signing := keyValueKeyDescriptor(t, rsaKeyValueXML(t, &key.PublicKey))
	signing.Use = ""

	encryption := signing
	encryption.Use = "encryption"

	keys, err := signingKeysOf(encryption, signing)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.True(t, key.PublicKey.Equal(keys[0].PublicKey))
}

func TestSigningKeysPreferCertificateToKeyValue(t *testing.T) {
	_, small := spCertTestKeys(t)
	test := signatureTestIDP(t)

	keyDescriptor := keyValueKeyDescriptor(t, rsaKeyValueXML(t, &small.PublicKey))
	keyDescriptor.KeyInfo.X509Data.X509Certificates = []X509Certificate{
		{Data: " "},
		{Data: encodeCertificate(test.SPCertificate)},
	}

	keys, err := signingKeysOf(keyDescriptor)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	require.NotNil(t, keys[0].Certificate)
	assert.True(t, test.SPCertificate.Equal(keys[0].Certificate))
	assert.True(t, test.SPKey.PublicKey.Equal(keys[0].PublicKey))
}

func TestSigningKeysRefuseMalformedKeyValue(t *testing.T) {
	for name, content := range map[string]string{
		"modulus":  `<KeyValue><RSAKeyValue><Modulus>!</Modulus><Exponent>AQAB</Exponent></RSAKeyValue></KeyValue>`,
		"exponent": `<KeyValue><RSAKeyValue><Modulus>AQAB</Modulus><Exponent></Exponent></RSAKeyValue></KeyValue>`,
		"empty":    `<KeyValue><RSAKeyValue></RSAKeyValue></KeyValue>`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := signingKeysOf(keyValueKeyDescriptor(t, content))
			assert.ErrorContains(t, err, "cannot parse service provider key value")
		})
	}
}

func TestServeSLOAcceptsRequestSignedWithKeyValueKey(t *testing.T) {
	key, _ := spCertTestKeys(t)

	setup := func(t *testing.T) (*IdentityProviderTest, *logoutSessionProvider) {
		t.Helper()

		test, provider := logoutTestIDP(t)
		spConfig(&test.SP).Key = key

		useServiceProviderMetadata(test, signingKeyValueMetadata(t, &test.SP, KeyInfo{KeyValues: []KeyValue{NewRSAKeyValue(&key.PublicKey)}}))

		return test, provider
	}

	t.Run("redirect", func(t *testing.T) {
		test, provider := setup(t)
		r, id := redirectLogoutRequest(t, &test.SP, nil)

		_, response := redirectedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, id, response.InResponseTo)
		assert.Equal(t, StatusSuccess, response.Status.StatusCode.Value)
		assert.Len(t, provider.terminated, 1)
	})

	t.Run("post", func(t *testing.T) {
		test, provider := setup(t)
		r, id := postLogoutRequest(t, &test.SP, nil)

		_, _, response := postedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, id, response.InResponseTo)
		assert.Equal(t, StatusSuccess, response.Status.StatusCode.Value)
		assert.Len(t, provider.terminated, 1)
	})

	t.Run("another key", func(t *testing.T) {
		test, provider := setup(t)
		spConfig(&test.SP).Key = test.SPKey

		for _, r := range []*http.Request{
			first(redirectLogoutRequest(t, &test.SP, nil)),
			first(postLogoutRequest(t, &test.SP, nil)),
		} {
			assert.Equal(t, http.StatusBadRequest, serveSLO(test, r).Code)
		}

		assert.Empty(t, provider.lookups)
		assert.Empty(t, provider.terminated)
	})
}

func signingKeyValueMetadata(t *testing.T, sp *ServiceProvider, keyInfo KeyInfo) *EntityDescriptor {
	t.Helper()

	metadata := sp.Metadata(context.Background())
	replaced := 0

	for i := range metadata.SPSSODescriptors {
		keyDescriptors := metadata.SPSSODescriptors[i].KeyDescriptors

		for j := range keyDescriptors {
			if keyDescriptors[j].Use != "signing" {
				continue
			}

			keyDescriptors[j].KeyInfo = keyInfo
			replaced++
		}
	}

	require.NotZero(t, replaced, "the service provider has no signing key")

	buf, err := xml.Marshal(metadata)
	require.NoError(t, err)

	parsed := &EntityDescriptor{}

	require.NoError(t, xml.Unmarshal(buf, parsed))

	return parsed
}

func signingKeyValueIDP(t *testing.T, key *rsa.PrivateKey, published *rsa.PublicKey) *IdentityProviderTest {
	t.Helper()

	test := signatureTestIDP(t)
	test.Config().WantAuthnRequestsSigned = true
	spConfig(&test.SP).Key = key

	metadata := signingKeyValueMetadata(t, &test.SP, KeyInfo{KeyValues: []KeyValue{NewRSAKeyValue(published)}})

	keys, err := serviceProviderSigningKeys(metadata)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Nil(t, keys[0].Certificate)
	assert.True(t, published.Equal(keys[0].PublicKey))

	useServiceProviderMetadata(test, metadata)

	return test
}

func useServiceProviderMetadata(test *IdentityProviderTest, metadata *EntityDescriptor) {
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(context.Context, string) (RegisteredServiceProvider, error) { return metadata, nil },
	}
}

func keyValueKeyDescriptor(t *testing.T, content string) KeyDescriptor {
	t.Helper()

	var keyDescriptor KeyDescriptor

	require.NoError(t, xml.Unmarshal([]byte(`<KeyDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" use="signing">`+
		`<KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">`+content+`</KeyInfo></KeyDescriptor>`), &keyDescriptor))

	return keyDescriptor
}

func rsaKeyValueXML(t *testing.T, key *rsa.PublicKey) string {
	t.Helper()

	buf, err := xml.Marshal(NewRSAKeyValue(key))
	require.NoError(t, err)

	return string(buf)
}

func signingKeysOf(keyDescriptors ...KeyDescriptor) ([]sigverify.Key, error) {
	return serviceProviderSigningKeys(&EntityDescriptor{SPSSODescriptors: []SPSSODescriptor{
		{SSODescriptor: SSODescriptor{RoleDescriptor: RoleDescriptor{KeyDescriptors: keyDescriptors}}},
	}})
}

func first(r *http.Request, _ string) *http.Request {
	return r
}
