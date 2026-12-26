package samlsp

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/testcert"
	"authelia.com/provider/saml/samlidp"
)

func mldsaTestKey(t *testing.T, parameters mldsa.Parameters) (*mldsa.PrivateKey, *x509.Certificate) {
	t.Helper()

	key, err := mldsa.GenerateKey(parameters)
	require.NoError(t, err)

	return key, testcert.New(t, key, testcert.CommonName("ml-dsa"))
}

func TestServiceProviderMLDSAKeyNeedsSignatureMethod(t *testing.T) {
	for _, parameters := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		key, certificate := mldsaTestKey(t, parameters)
		sp := &Provider{Store: &Store{}, Config: &Config{Key: key, Certificate: certificate}}

		_, err := sp.defaultSigningContext(context.Background())
		require.ErrorContains(t, err, "samlsp.Config.SignatureMethod must be set to \""+dsig.MLDSASignatureMethod(key.PublicKey())+"\"")

		spConfig(sp).SignatureMethod = dsig.MLDSASignatureMethod(key.PublicKey())
		spConfig(sp).SendUnsignedAuthnRequests = false
		_, err = sp.defaultSigningContext(context.Background())
		require.NoError(t, err)
	}

	_, key, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	_, err = (&Provider{Store: &Store{}, Config: &Config{Key: key}}).defaultSigningContext(context.Background())
	require.ErrorContains(t, err, "neither an RSA nor an ECDSA key")
}

func TestIDPSignsWithMLDSAOnlyForServiceProviderThatListsIt(t *testing.T) {
	for name, tc := range map[string]struct {
		listed   []saml.SigningMethod
		issuance samlidp.ServiceProviderIssuance
		key      string
		method   string
		digest   string
	}{
		"nothing listed": {key: "rsa", method: dsig.RSASHA256SignatureMethod, digest: dsig.SHA256DigestMethod},
		"another listed": {listed: signingMethods(dsig.ECDSASHA256SignatureMethod), key: "ecdsa", method: dsig.ECDSASHA256SignatureMethod, digest: dsig.SHA256DigestMethod},
		"another parameter set listed": {
			listed: signingMethods(dsig.MLDSA44SignatureMethod, dsig.RSASHA256SignatureMethod),
			key:    "rsa", method: dsig.RSASHA256SignatureMethod, digest: dsig.SHA256DigestMethod,
		},
		"listed": {
			listed: signingMethods(dsig.MLDSA65SignatureMethod, dsig.RSASHA256SignatureMethod),
			key:    "ml-dsa", method: dsig.MLDSA65SignatureMethod, digest: dsig.SHA384DigestMethod,
		},
		"chosen by the policy": {
			issuance: samlidp.ServiceProviderIssuance{SigningKeyID: "ml-dsa"},
			key:      "ml-dsa", method: dsig.MLDSA65SignatureMethod, digest: dsig.SHA384DigestMethod,
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := signingKeysTestIDP(t)
			key, certificate := mldsaTestKey(t, mldsa.MLDSA65())
			test.Config().SigningKeys = append(test.Config().SigningKeys, saml.SigningKey{ID: "ml-dsa", Signer: key, Certificate: certificate})
			require.NoError(t, test.IDP.CheckSigningKeys(context.Background()))

			issuanceFor(test, tc.issuance)
			issuanceMetadata(test, func(descriptor *saml.SPSSODescriptor) {
				descriptor.Extensions = &saml.Extensions{SigningMethods: tc.listed}
			})

			responseEl, responseXML, id := issuanceSSO(t, test)
			response, assertion, _ := issuanceSignatures(t, &test.SP, responseEl)

			for _, signature := range []*etree.Element{response, assertion} {
				method, digest := issuanceAlgorithms(t, signature)
				assert.Equal(t, tc.method, method)
				assert.Equal(t, tc.digest, digest)
			}

			expected := signingKeyCertificate(t, test, tc.key)
			useIdentityProviderKeys(&test.SP, expected)
			spConfig(&test.SP).IgnoreSigningCertificateValidityPeriod = true

			// A service provider doesn't accept ML-DSA either, unless it lists it.
			if tc.key == "ml-dsa" {
				spConfig(&test.SP).SignatureMethods = nil
				_, err := test.SP.ParseXMLResponse(context.Background(), responseXML, []string{id}, spConfig(&test.SP).AcsURL)
				require.Error(t, err)
			}

			spConfig(&test.SP).SignatureMethods = []string{tc.method}
			issuanceAccept(t, &test.SP, responseXML, []string{id})
		})
	}
}
