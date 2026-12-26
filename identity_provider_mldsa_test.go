package saml

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"net/http"
	"slices"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/testcert"
)

func mldsaTestKey(t *testing.T, parameters mldsa.Parameters) (*mldsa.PrivateKey, *x509.Certificate) {
	t.Helper()

	key, err := mldsa.GenerateKey(parameters)
	require.NoError(t, err)

	return key, testcert.New(t, key, testcert.CommonName("ml-dsa"))
}

// mldsaServiceProvider gives the service provider of test an ML-DSA key and registers it, with the default algorithms and
// keys accepted.
func mldsaServiceProvider(t *testing.T, parameters mldsa.Parameters) *IdentityProviderTest {
	t.Helper()

	test := signatureTestIDP(t)
	test.Config().SigningKeyEnforcer = nil
	test.Config().IgnoreSigningCertificateValidityPeriod = true

	key, certificate := mldsaTestKey(t, parameters)
	spConfig(&test.SP).Key, spConfig(&test.SP).SignatureMethod = key, dsig.MLDSASignatureMethod(key.PublicKey())
	spConfig(&test.SP).Certificate = certificate

	metadata := test.SP.Metadata(context.Background())
	metadata.SPSSODescriptors[0].KeyDescriptors = signingKeyDescriptors(certificate)
	useServiceProviderMetadata(test, metadata)

	return test
}

var signedBindings = map[string]func(t *testing.T, test *IdentityProviderTest) error{
	"HTTP-Redirect": func(t *testing.T, test *IdentityProviderTest) error {
		return validateURL(t, test, signedRedirectURL(t, test).String())
	},
	"HTTP-POST": func(t *testing.T, test *IdentityProviderTest) error {
		return validatePost(t, test, signedPostBody(t, &test.SP, nil))
	},
	"HTTP-POST-SimpleSign": func(t *testing.T, test *IdentityProviderTest) error {
		message := simpleSignAuthnRequest(t, test, nil)

		signingContext, err := GetSigningContext(context.Background(), &test.SP)
		require.NoError(t, err)

		signature, err := signSimple(signingContext, "SAMLRequest", []byte(message), "")
		require.NoError(t, err)

		form := simpleSignedForm(t, &ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{Key: testcert.RSA(t)}}, "SAMLRequest", message, "")
		form.Set("SigAlg", signature.SigAlg)
		form.Set("Signature", signature.Signature)

		req, err := NewIdpAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, form))
		require.NoError(t, err)

		return req.Validate()
	},
	"SOAP": func(t *testing.T, test *IdentityProviderTest) error {
		el, _ := soapLogoutRequestElement(t, &test.SP, nil)
		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromBytes(elementBytes(t, el)))

		r, err := http.NewRequest(http.MethodPost, soapLogoutTestURL, nil)
		require.NoError(t, err)

		_, _, err = test.IDP.verifySOAPRequester(r, doc.Root(), spConfig(&test.SP).MetadataURL.String())

		return err
	},
}

func TestIDPAcceptsMLDSAFromServiceProviderThatRegisteredIt(t *testing.T) {
	for _, parameters := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		for name, send := range signedBindings {
			t.Run(parameters.String()+"/"+name, func(t *testing.T) {
				test := mldsaServiceProvider(t, parameters)
				require.NoError(t, send(t, test))

				// The lists of the operator are held to, whatever is registered.
				test.Config().SignatureMethods = []string{dsig.RSASHA256SignatureMethod}
				err := send(t, test)
				require.ErrorIs(t, err, ErrInvalidSignature)
				assert.Contains(t, errorDebug(err), "is not allowed")

				test.Config().SignatureMethods = []string{spConfig(&test.SP).SignatureMethod}
				require.NoError(t, send(t, test))

				// The same service provider with another key registered.
				test.Config().SignatureMethods = nil
				_, other := mldsaTestKey(t, parameters)
				metadata := test.SP.Metadata(context.Background())
				metadata.SPSSODescriptors[0].KeyDescriptors = signingKeyDescriptors(other)
				useServiceProviderMetadata(test, metadata)
				require.ErrorIs(t, send(t, test), ErrInvalidSignature)
			})
		}
	}
}

func TestIDPAcceptsMLDSAOnlyFromServiceProviderThatRegisteredIt(t *testing.T) {
	test := mldsaServiceProvider(t, mldsa.MLDSA65())
	ctx := context.Background()

	accepted := func(metadata *EntityDescriptor) []string {
		policy, err := test.IDP.signaturePolicy(ctx, metadata)
		require.NoError(t, err)

		return policy.SignatureMethods
	}

	_, first := mldsaTestKey(t, mldsa.MLDSA87())
	_, second := mldsaTestKey(t, mldsa.MLDSA87())

	registered := mustGetServiceProvider(t, test)
	several := test.SP.Metadata(ctx)
	several.SPSSODescriptors[0].KeyDescriptors = signingKeyDescriptors(first, test.SPCertificate, second)
	encryption := test.SP.Metadata(ctx)
	encryption.SPSSODescriptors[0].KeyDescriptors = signingKeyDescriptors(first)
	encryption.SPSSODescriptors[0].KeyDescriptors[0].Use = "encryption"
	none := test.SP.Metadata(ctx)
	none.SPSSODescriptors[0].KeyDescriptors = signingKeyDescriptors(test.SPCertificate)

	assert.Equal(t, append(slices.Clone(sigverify.DefaultSignatureMethods), dsig.MLDSA65SignatureMethod), accepted(registered))
	assert.Equal(t, append(slices.Clone(sigverify.DefaultSignatureMethods), dsig.MLDSA87SignatureMethod), accepted(several))
	assert.Equal(t, sigverify.DefaultSignatureMethods, accepted(encryption))
	assert.Equal(t, sigverify.DefaultSignatureMethods, accepted(none))
	assert.Equal(t, sigverify.DefaultSignatureMethods, accepted(nil))
}

func TestServiceProviderMLDSAKeyNeedsSignatureMethod(t *testing.T) {
	for _, parameters := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		key, certificate := mldsaTestKey(t, parameters)
		sp := &ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{Key: key, Certificate: certificate}}

		_, err := sp.defaultSigningContext(context.Background())
		require.ErrorContains(t, err, "ServiceProviderConfig.SignatureMethod must be set to \""+dsig.MLDSASignatureMethod(key.PublicKey())+"\"")

		spConfig(sp).SignatureMethod = dsig.MLDSASignatureMethod(key.PublicKey())
		spConfig(sp).SendUnsignedAuthnRequests = false
		_, err = sp.defaultSigningContext(context.Background())
		require.NoError(t, err)
	}

	_, key, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	_, err = (&ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{Key: key}}).defaultSigningContext(context.Background())
	require.ErrorContains(t, err, "neither an RSA nor an ECDSA key")
}

func TestIDPMetadataPublishesMLDSAOnlyWhenListed(t *testing.T) {
	test := mldsaServiceProvider(t, mldsa.MLDSA65())

	for _, method := range test.IDP.Metadata(context.Background()).Extensions.SigningMethods {
		assert.NotContains(t, method.Algorithm, "ml-dsa")
	}

	test.Config().SignatureMethods = []string{dsig.MLDSA65SignatureMethod, dsig.RSASHA256SignatureMethod}
	assert.Equal(t, []SigningMethod{
		{Algorithm: dsig.MLDSA65SignatureMethod},
		{Algorithm: dsig.RSASHA256SignatureMethod, MinKeySize: 2048},
	}, test.IDP.Metadata(context.Background()).Extensions.SigningMethods)
}

func TestIDPRefusesAlteredMLDSASignature(t *testing.T) {
	test := mldsaServiceProvider(t, mldsa.MLDSA65())

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(signedPostBody(t, &test.SP, nil)))
	doc.Root().CreateAttr("ForceAuthn", "true")
	assert.ErrorIs(t, validatePost(t, test, elementBytes(t, doc.Root())), ErrInvalidSignature)

	// The algorithm must be that of the parameter set of the key.
	doc = etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(signedPostBody(t, &test.SP, nil)))
	doc.FindElement("//SignatureMethod").CreateAttr("Algorithm", dsig.MLDSA87SignatureMethod)
	test.Config().SignatureMethods = []string{dsig.MLDSA65SignatureMethod, dsig.MLDSA87SignatureMethod}
	assert.ErrorIs(t, validatePost(t, test, elementBytes(t, doc.Root())), ErrInvalidSignature)
}

func TestIDPSignsWithMLDSAOnlyForServiceProviderThatListsIt(t *testing.T) {
	for name, tc := range map[string]struct {
		listed   []SigningMethod
		issuance ServiceProviderIssuance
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
			issuance: ServiceProviderIssuance{SigningKeyID: "ml-dsa"},
			key:      "ml-dsa", method: dsig.MLDSA65SignatureMethod, digest: dsig.SHA384DigestMethod,
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := signingKeysTestIDP(t)
			key, certificate := mldsaTestKey(t, mldsa.MLDSA65())
			test.Config().SigningKeys = append(test.Config().SigningKeys, SigningKey{ID: "ml-dsa", Signer: key, Certificate: certificate})
			require.NoError(t, test.IDP.CheckSigningKeys(context.Background()))

			issuanceFor(test, tc.issuance)
			issuanceMetadata(test, func(descriptor *SPSSODescriptor) { descriptor.Extensions = &Extensions{SigningMethods: tc.listed} })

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

func TestIDPMLDSAKeyIsNeverTheDefault(t *testing.T) {
	test := signingKeysTestIDP(t)
	key, certificate := mldsaTestKey(t, mldsa.MLDSA65())
	signing := SigningKey{ID: "ml-dsa", Signer: key, Certificate: certificate}
	published := signing
	published.PublishOnly = true
	rsaKey := test.Config().SigningKeys[0]

	check := func(keys ...SigningKey) error {
		test.Config().SigningKeys = keys

		return test.IDP.CheckSigningKeys(context.Background())
	}

	assert.ErrorContains(t, check(signing), "the first key that signs can't be an ML-DSA key")
	assert.ErrorContains(t, check(signing, rsaKey), "the first key that signs can't be an ML-DSA key")
	assert.NoError(t, check(published, rsaKey))
	assert.NoError(t, check(rsaKey, signing))

	signing.SignatureMethods = []string{dsig.MLDSA44SignatureMethod}
	assert.ErrorContains(t, check(rsaKey, signing), "is not a signature method of an ML-DSA key")

	signing.SignatureMethods, signing.Signer = nil, rsaKey.Signer.(*rsa.PrivateKey)
	assert.ErrorContains(t, check(rsaKey, signing), "the private key is not that of the certificate")
}
