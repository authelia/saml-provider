package samlidp

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/testcert"
	"authelia.com/provider/saml/samlsp"
)

func TestMaximumRSAKeySize(t *testing.T) {
	signer := testcert.RSA(t)

	certificateOf := func(bits int) string {
		return base64.StdEncoding.EncodeToString(testcert.NewFor(t, testcert.RSAPublicKeyOfSize(bits), signer).Raw)
	}

	keyDescriptorsOf := func(bits int) []saml.KeyDescriptor {
		return []saml.KeyDescriptor{{Use: "signing", KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: certificateOf(bits)}}}}}}
	}

	keyValueMetadataOf := func(bits int) *saml.EntityDescriptor {
		descriptor := saml.SPSSODescriptor{}
		descriptor.KeyDescriptors = []saml.KeyDescriptor{{Use: "signing", KeyInfo: saml.KeyInfo{KeyValues: []saml.KeyValue{saml.NewRSAKeyValue(testcert.RSAPublicKeyOfSize(bits))}}}}

		return &saml.EntityDescriptor{SPSSODescriptors: []saml.SPSSODescriptor{descriptor}}
	}

	testCases := []struct {
		name     string
		have     func(bits int) error
		expected string
	}{
		{
			name: "ShouldBoundAnRSAKeyValue",
			have: func(bits int) error {
				_, err := saml.NewRSAKeyValue(testcert.RSAPublicKeyOfSize(bits)).RSAKeyValue.PublicKey()

				return err
			},
			expected: "the RSAKeyValue has a Modulus of 16385 bits, which is longer than the maximum of 16384 bits",
		},
		{
			name: "ShouldBoundTheKeyValueOfAServiceProvider",
			have: func(bits int) error {
				_, err := serviceProviderSigningKeys(keyValueMetadataOf(bits))

				return err
			},
			expected: "cannot parse service provider key value: the RSAKeyValue has a Modulus of 16385 bits, which is longer than the maximum of 16384 bits",
		},
		{
			name: "ShouldBoundTheSigningKeyOfAServiceProvider",
			have: func(bits int) error {
				return DefaultSigningKeyEnforcer{}.EnforceSigningKey(t.Context(), nil, ServiceProviderSigningKey{PublicKey: testcert.RSAPublicKeyOfSize(bits)})
			},
			expected: "the RSA key is 16385-bit, longer than the maximum of 16384 bits",
		},
		{
			name: "ShouldBoundTheEncryptionKeyOfAServiceProvider",
			have: func(bits int) error {
				return DefaultEncryptionKeyEnforcer{}.EnforceEncryptionKey(t.Context(), nil, ServiceProviderEncryptionKey{PublicKey: testcert.RSAPublicKeyOfSize(bits)})
			},
			expected: "the RSA key is 16385-bit, longer than the maximum of 16384 bits",
		},
		{
			name: "ShouldBoundTheSigningKeyOfTheIdentityProvider",
			have: func(bits int) error {
				return checkSigningKeySize(testcert.RSAPublicKeyOfSize(bits))
			},
			expected: "the signing key of the identity provider can't be used: the RSA key is 16385-bit, longer than the maximum of 16384 bits",
		},
		{
			name: "ShouldBoundTheEncryptionKeyOfTheEntity",
			have: func(bits int) error {
				public := testcert.RSAPublicKeyOfSize(bits)

				return samlcore.CheckEncryptionKeyPair(testcert.NewFor(t, public, signer), &rsa.PrivateKey{PublicKey: *public}, "EncryptionCertificate", "EncryptionKey")
			},
			expected: "EncryptionCertificate: the RSA key is 16385-bit, longer than the maximum of 16384 bits",
		},
		{
			name: "ShouldBoundTheSigningKeyThatAServiceProviderDecryptsWith",
			have: func(bits int) error {
				return (&samlsp.Provider{Store: &samlsp.Store{}, Config: &samlsp.Config{Key: &rsa.PrivateKey{PublicKey: *testcert.RSAPublicKeyOfSize(bits)}}}).CheckEncryptionKeys(context.Background())
			},
			expected: "samlsp.Config.Key: the RSA key is 16385-bit, longer than the maximum of 16384 bits",
		},
		{
			name: "ShouldBoundTheSigningCertificateThatAServiceProviderIsEncryptedTo",
			have: func(bits int) error {
				return (&samlsp.Provider{Store: &samlsp.Store{}, Config: &samlsp.Config{Key: signer, Certificate: testcert.NewFor(t, testcert.RSAPublicKeyOfSize(bits), signer)}}).CheckEncryptionKeys(context.Background())
			},
			expected: "samlsp.Config.Certificate: the RSA key is 16385-bit, longer than the maximum of 16384 bits",
		},
		{
			name: "ShouldBoundTheSigningCertificateOfAnIdentityProvider",
			have: func(bits int) error {
				_, err := samlcore.SigningCertsOf(keyDescriptorsOf(bits))

				return err
			},
			expected: "cannot use certificate: the RSA key is 16385-bit, longer than the maximum of 16384 bits",
		},
		{
			name: "ShouldBoundTheCertificateOfASignature",
			have: func(bits int) error {
				_, err := samlcore.ParseCert(certificateOf(bits))

				return err
			},
			expected: "parse cert, cannot use certificate: the RSA key is 16385-bit, longer than the maximum of 16384 bits",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, tc.have(saml.MaximumRSAKeySize))
			assert.EqualError(t, tc.have(saml.MaximumRSAKeySize+1), tc.expected)
		})
	}
}
