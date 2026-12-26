package saml

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"math/big"
	"net/http"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/testcert"
)

// signingKeyEnforcerFunc is a SigningKeyEnforcer that calls a function.
type signingKeyEnforcerFunc func(serviceProvider *EntityDescriptor, key ServiceProviderSigningKey) error

func (f signingKeyEnforcerFunc) EnforceSigningKey(_ context.Context, serviceProvider *EntityDescriptor, key ServiceProviderSigningKey) error {
	return f(serviceProvider, key)
}

func TestDefaultSigningKeyEnforcer(t *testing.T) {
	rsaKey := func(bits uint) crypto.PublicKey {
		return &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), bits-1), E: 65537}
	}

	ecKey := func(curve elliptic.Curve) crypto.PublicKey { return testcert.ECDSA(t, curve).Public() }

	testCases := []struct {
		name     string
		enforcer DefaultSigningKeyEnforcer
		key      crypto.PublicKey
		err      string
	}{
		{"ShouldRefuseRSA1024", DefaultSigningKeyEnforcer{}, rsaKey(1024), "the RSA key is 1024-bit, shorter than the minimum of 2048 bits"},
		{"ShouldRefuseRSA2047", DefaultSigningKeyEnforcer{}, rsaKey(2047), "the RSA key is 2047-bit, shorter than the minimum of 2048 bits"},
		{"ShouldAllowRSA2048", DefaultSigningKeyEnforcer{}, rsaKey(2048), ""},
		{"ShouldRefuseP224", DefaultSigningKeyEnforcer{}, ecKey(elliptic.P224()), "the elliptic curve key is on a 224-bit curve, smaller than the minimum of 256 bits"},
		{"ShouldAllowP256", DefaultSigningKeyEnforcer{}, ecKey(elliptic.P256()), ""},
		{"ShouldAllowRSA1024OptIn", DefaultSigningKeyEnforcer{MinimumRSAKeySize: 1024}, rsaKey(1024), ""},
		{"ShouldNotAllowP224WithRSAOptIn", DefaultSigningKeyEnforcer{MinimumRSAKeySize: 1024}, ecKey(elliptic.P224()), "224-bit curve"},
		{"ShouldAllowP224OptIn", DefaultSigningKeyEnforcer{MinimumECKeySize: 224}, ecKey(elliptic.P224()), ""},
		{"ShouldNotAllowRSA1024WithECOptIn", DefaultSigningKeyEnforcer{MinimumECKeySize: 224}, rsaKey(1024), "1024-bit"},
		{"ShouldRefuseRSA2048WhenStricter", DefaultSigningKeyEnforcer{MinimumRSAKeySize: 3072}, rsaKey(2048), "minimum of 3072 bits"},
		{"ShouldRefuseP256WhenStricter", DefaultSigningKeyEnforcer{MinimumECKeySize: 384}, ecKey(elliptic.P256()), "minimum of 384 bits"},
		{"ShouldRefuseAnotherType", DefaultSigningKeyEnforcer{}, ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)), "not an RSA, elliptic curve or ML-DSA public key"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.enforcer.EnforceSigningKey(t.Context(), nil, ServiceProviderSigningKey{PublicKey: tc.key})
			if tc.err == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tc.err)
			}
		})
	}
}

// The key of the service provider of the fixtures has 1024 bits.
func TestIDPRefusesWeakSigningKeyOfServiceProvider(t *testing.T) {
	const refusal = "refusing a signing key in the metadata: the RSA key is 1024-bit, shorter than the minimum of 2048 bits"

	for name, send := range map[string]func(t *testing.T, test *IdentityProviderTest) error{
		"HTTP-Redirect": func(t *testing.T, test *IdentityProviderTest) error {
			return validateURL(t, test, signedRedirectURL(t, test).String())
		},
		"HTTP-POST": func(t *testing.T, test *IdentityProviderTest) error {
			return validatePost(t, test, signedPostBody(t, &test.SP, nil))
		},
		"HTTP-POST-SimpleSign": func(t *testing.T, test *IdentityProviderTest) error {
			form := simpleSignedForm(t, &test.SP, "SAMLRequest", simpleSignAuthnRequest(t, test, nil), "")
			req, err := NewIdpAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, form))
			require.NoError(t, err)

			return req.Validate()
		},
		"SOAP": func(t *testing.T, test *IdentityProviderTest) error {
			el, _ := soapLogoutRequestElement(t, &test.SP, nil)
			doc := etree.NewDocument()
			doc.SetRoot(el)

			r, err := http.NewRequest(http.MethodPost, soapLogoutTestURL, nil)
			require.NoError(t, err)

			_, _, err = test.IDP.verifySOAPRequester(r, doc.Root(), spConfig(&test.SP).MetadataURL.String())

			return err
		},
		"HTTP-POST with a ds:KeyValue": func(t *testing.T, test *IdentityProviderTest) error {
			useServiceProviderMetadata(test, signingKeyValueMetadata(t, &test.SP, KeyInfo{KeyValues: []KeyValue{NewRSAKeyValue(&test.SPKey.PublicKey)}}))

			return validatePost(t, test, signedPostBody(t, &test.SP, nil))
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := signatureTestIDP(t)
			test.Config().SigningKeyEnforcer = nil

			err := send(t, test)
			require.ErrorIs(t, err, ErrInvalidSignature)
			assert.Contains(t, errorDebug(err), refusal)

			test = signatureTestIDP(t)
			test.Config().SigningKeyEnforcer = DefaultSigningKeyEnforcer{MinimumRSAKeySize: 1024}
			assert.NoError(t, send(t, test))
		})
	}
}

// Whether a request must be signed is not changed by the key: one that isn't signed doesn't use it.
func TestIDPAcceptsUnsignedRequestFromServiceProviderWithWeakKey(t *testing.T) {
	test := signatureTestIDP(t)
	test.Config().SigningKeyEnforcer = nil
	spConfig(&test.SP).SignatureMethod = ""
	spConfig(&test.SP).SendUnsignedAuthnRequests = true

	assert.NoError(t, validateURL(t, test, signedRedirectURL(t, test).String()))
}

// A weak key that the metadata still has doesn't stop the service provider from using another.
func TestIDPTriesTheOtherSigningKeysOfServiceProvider(t *testing.T) {
	test := signatureTestIDP(t)
	test.Config().SigningKeyEnforcer = nil

	strong := *cloneSP(&test.SP)
	spConfig(&strong).Key = testcert.RSA(t)
	spConfig(&strong).Certificate = testcert.New(t, spConfig(&strong).Key)

	metadata := test.SP.Metadata(context.Background())
	keyDescriptors := &metadata.SPSSODescriptors[0].KeyDescriptors
	*keyDescriptors = append(*keyDescriptors, KeyDescriptor{Use: "signing", KeyInfo: KeyInfo{X509Data: X509Data{
		X509Certificates: []X509Certificate{{Data: base64.StdEncoding.EncodeToString(spConfig(&strong).Certificate.Raw)}},
	}}})

	useServiceProviderMetadata(test, metadata)

	assert.NoError(t, validatePost(t, test, signedPostBody(t, &strong, nil)))

	err := validatePost(t, test, signedPostBody(t, &test.SP, nil))
	require.ErrorIs(t, err, ErrInvalidSignature)
	assert.Contains(t, errorDebug(err), "the RSA key is 1024-bit")
}

func TestSigningKeyEnforcerIsAskedForEachServiceProvider(t *testing.T) {
	test := signatureTestIDP(t)
	refusal := errors.New("not this one")

	var asked []ServiceProviderSigningKey

	test.Config().SigningKeyEnforcer = signingKeyEnforcerFunc(func(serviceProvider *EntityDescriptor, key ServiceProviderSigningKey) error {
		assert.Equal(t, spConfig(&test.SP).MetadataURL.String(), serviceProvider.EntityID)

		asked = append(asked, key)

		return refusal
	})

	err := validatePost(t, test, signedPostBody(t, &test.SP, nil))
	require.ErrorIs(t, err, ErrInvalidSignature)
	require.ErrorIs(t, err, refusal)
	require.Len(t, asked, 1)
	assert.Equal(t, test.SPCertificate.Raw, asked[0].Certificate.Raw)
	assert.True(t, test.SPKey.PublicKey.Equal(asked[0].PublicKey))
}

// No key must never be taken for a valid signature.
func TestVerifyEnvelopedSignatureWithoutKey(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString("<a/>"))

	verified, err := sigverify.VerifyEnveloped(doc.Root(), nil, &sigverify.Policy{})
	assert.Nil(t, verified)
	assert.EqualError(t, err, "no key is allowed to verify the signature")
}
