// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/testcert"
)

func TestIDPMetadataPublishesSeparateEncryptionKey(t *testing.T) {
	current := encryptionTestPair(t, 0, "idp encryption")

	test := NewIdentityProviderTest(t, applyKey)
	test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, current.Key

	require.NoError(t, test.IDP.CheckEncryptionKeys(context.Background()))

	descriptors := test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors
	require.Equal(t, []string{"signing", "encryption"}, keyDescriptorUses(descriptors))

	assert.Equal(t, encodeCertificate(test.Certificate), descriptors[0].KeyInfo.X509Data.X509Certificates[0].Data)
	assert.Len(t, descriptors[0].EncryptionMethods, 0)
	require.Len(t, descriptors[1].KeyInfo.X509Data.X509Certificates, 1)
	assert.Equal(t, encodeCertificate(current.Certificate), descriptors[1].KeyInfo.X509Data.X509Certificates[0].Data)
	assert.Equal(t, test.IDP.encryptionMethods(context.Background()), descriptors[1].EncryptionMethods)
	assert.True(t, len(descriptors[1].EncryptionMethods) != 0)
}

func TestIDPSigningKeyIsNeverUsedForEncryption(t *testing.T) {
	key := encryptionTestKeys()[0]

	testCases := []struct {
		name string
		have x509.KeyUsage
	}{
		{name: "NoKeyUsage", have: 0},
		{name: "KeyEncipherment", have: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t)
			test.Config().SigningKeys[0].Signer = key
			test.Config().SigningKeys[0].Certificate = encryptionTestCertificate(t, key, "idp", func(c *x509.Certificate) { c.KeyUsage = tc.have })
			test.Config().EncryptionCertificate, test.Config().EncryptionKey = nil, nil

			require.NoError(t, test.IDP.CheckEncryptionKeys(context.Background()))
			assert.Equal(t, []string{"signing"}, keyDescriptorUses(test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors))

			_, keys, err := test.IDP.encryptionKeys(context.Background())
			require.NoError(t, err)
			assert.Len(t, keys, 0)
		})
	}
}

func TestIDPMetadataEncryptionKeyWithSigningKeyThatCannotDecrypt(t *testing.T) {
	current := encryptionTestPair(t, 0, "idp encryption")

	testCases := []struct {
		name string
		have func(t *testing.T, test *IdentityProviderTest)
	}{
		{name: "ECDSASigningKey", have: func(t *testing.T, test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Signer, test.Config().SigningKeys[0].Certificate = newECDSATestKey(t, elliptic.P256())
		}},
		{name: "Signer", have: func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Signer = opaqueSigner{test.Key}
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			tc.have(t, test)

			test.Config().EncryptionCertificate, test.Config().EncryptionKey = nil, nil

			assert.Equal(t, []string{"signing"}, keyDescriptorUses(test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors))

			test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, &countingDecrypter{key: encryptionTestKeys()[0]}

			descriptors := test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors
			require.Equal(t, []string{"signing", "encryption"}, keyDescriptorUses(descriptors))
			assert.Equal(t, encodeCertificate(test.Config().SigningKeys[0].Certificate), descriptors[0].KeyInfo.X509Data.X509Certificates[0].Data)
			assert.Equal(t, encodeCertificate(current.Certificate), descriptors[1].KeyInfo.X509Data.X509Certificates[0].Data)
		})
	}
}

func TestIDPMetadataDoesNotPublishDecryptionKeys(t *testing.T) {
	current := encryptionTestPair(t, 0, "idp encryption")
	previous := encryptionTestPair(t, 1, "idp encryption")

	testCases := []struct {
		name string
		have bool
	}{{name: "PublishedKey", have: true}, {name: "NoPublishedKey", have: false}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newQueryFixture(t)
			idp := &f.test.IDP
			idpConfig(idp).DecryptionKeys = []saml.DecryptionKey{previous}

			var expected []string

			idpConfig(idp).EncryptionCertificate, idpConfig(idp).EncryptionKey = nil, nil

			if tc.have {
				idpConfig(idp).EncryptionCertificate, idpConfig(idp).EncryptionKey = current.Certificate, current.Key
				expected = []string{encodeCertificate(current.Certificate)}
			}

			require.NoError(t, idp.CheckEncryptionKeys(context.Background()))

			metadata := idp.Metadata(context.Background())

			for _, descriptors := range [][]saml.KeyDescriptor{
				metadata.IDPSSODescriptors[0].KeyDescriptors,
				metadata.AttributeAuthorityDescriptors[0].KeyDescriptors,
				metadata.AuthnAuthorityDescriptors[0].KeyDescriptors,
			} {
				var actual []string
				for _, descriptor := range encryptionKeyDescriptors(descriptors) {
					actual = append(actual, descriptor.KeyInfo.X509Data.X509Certificates[0].Data)
				}

				assert.Equal(t, expected, actual)
			}

			assert.False(t, strings.Contains(metadataString(t, idp), encodeCertificate(previous.Certificate)))
		})
	}
}

func TestIDPCheckEncryptionKeys(t *testing.T) {
	keys := encryptionTestKeys()
	current := encryptionTestPair(t, 0, "current")
	previous := encryptionTestPair(t, 1, "previous")
	_, ecdsaCertificate := newECDSATestKey(t, elliptic.P256())

	usage := func(usage x509.KeyUsage) *x509.Certificate {
		return encryptionTestCertificate(t, keys[0], "current", func(c *x509.Certificate) { c.KeyUsage = usage })
	}
	expired := encryptionTestCertificate(t, keys[0], "current", func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour)
	})

	var nilKey *rsa.PrivateKey

	testCases := []struct {
		name     string
		have     func(test *IdentityProviderTest)
		expected string
	}{
		{name: "NothingConfigured", have: func(test *IdentityProviderTest) {
			test.Config().EncryptionCertificate, test.Config().EncryptionKey = nil, nil
		}},
		{name: "RetiredSigningKeyAsADecryptionKey", have: func(test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Signer, test.Config().SigningKeys[0].Certificate = previous.Key.(crypto.Signer), previous.Certificate
			test.Config().DecryptionKeys = []saml.DecryptionKey{previous}
		}},
		{
			name: "SigningKey",
			have: func(test *IdentityProviderTest) {
				test.Config().SigningKeys[0].Signer, test.Config().SigningKeys[0].Certificate = current.Key.(crypto.Signer), current.Certificate
				test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, current.Key
			},
			expected: "samlidp.Config.EncryptionCertificate: the key is also a signing key, and must be a separate one",
		},
		{
			name: "SigningKeyWithAnotherCertificate",
			have: func(test *IdentityProviderTest) {
				test.Config().SigningKeys[0].Signer, test.Config().SigningKeys[0].Certificate = current.Key.(crypto.Signer), usage(x509.KeyUsageDigitalSignature)
				test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, current.Key
			},
			expected: "samlidp.Config.EncryptionCertificate: the key is also a signing key, and must be a separate one",
		},
		{name: "SeparateKey", have: func(test *IdentityProviderTest) {
			test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, current.Key
		}},
		{name: "OpaqueKey", have: func(test *IdentityProviderTest) {
			test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, &countingDecrypter{key: keys[0]}
		}},
		{name: "KeyEnciphermentUsage", have: func(test *IdentityProviderTest) {
			test.Config().EncryptionCertificate, test.Config().EncryptionKey = usage(x509.KeyUsageKeyEncipherment), current.Key
		}},
		{name: "ExpiredCertificate", have: func(test *IdentityProviderTest) {
			test.Config().EncryptionCertificate, test.Config().EncryptionKey = expired, current.Key
		}},
		{name: "DecryptionKeysWhichRepeat", have: func(test *IdentityProviderTest) {
			test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, current.Key
			test.Config().DecryptionKeys = []saml.DecryptionKey{current, previous, previous, current}
		}},
		{
			name: "CertificateWithoutKey",
			have: func(test *IdentityProviderTest) {
				test.Config().EncryptionCertificate = current.Certificate
				test.Config().EncryptionKey = nil
			},
			expected: "samlidp.Config.EncryptionCertificate and EncryptionKey must be set together",
		},
		{
			name: "KeyWithoutCertificate",
			have: func(test *IdentityProviderTest) {
				test.Config().EncryptionKey = current.Key
				test.Config().EncryptionCertificate = nil
			},
			expected: "samlidp.Config.EncryptionCertificate and EncryptionKey must be set together",
		},
		{
			name: "NilKeyInTheInterface",
			have: func(test *IdentityProviderTest) {
				test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, nilKey
			},
			expected: "samlidp.Config.EncryptionCertificate and EncryptionKey must be set together",
		},
		{
			name: "CertificateWithAnECDSAKeyAndAnRSAPrivateKey",
			have: func(test *IdentityProviderTest) {
				test.Config().EncryptionCertificate, test.Config().EncryptionKey = ecdsaCertificate, current.Key
			},
			expected: "samlidp.Config.EncryptionKey: the private key of an elliptic curve certificate must be an *ecdsa.PrivateKey or an xmlenc.KeyAgreer",
		},
		{
			name: "RSACertificateWithAnECDSAPrivateKey",
			have: func(test *IdentityProviderTest) {
				key, _ := newECDSATestKey(t, elliptic.P256())
				test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, key
			},
			expected: "samlidp.Config.EncryptionKey: the private key of an RSA certificate must be a crypto.Decrypter",
		},
		{
			name: "ShortKey",
			have: func(test *IdentityProviderTest) {
				test.Config().SigningKeys[0].Signer, test.Config().SigningKeys[0].Certificate = previous.Key.(crypto.Signer), previous.Certificate
				test.Config().EncryptionCertificate, test.Config().EncryptionKey = test.Certificate, test.Key
			},
			expected: "samlidp.Config.EncryptionCertificate: the RSA key has 1024 bits, which is fewer than 2048",
		},
		{
			name: "KeyOfAnotherCertificate",
			have: func(test *IdentityProviderTest) {
				test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, previous.Key
			},
			expected: "samlidp.Config.EncryptionKey: the private key is not that of the certificate",
		},
		{
			name: "UsageWithoutKeyEncipherment",
			have: func(test *IdentityProviderTest) {
				test.Config().EncryptionCertificate, test.Config().EncryptionKey = usage(x509.KeyUsageDigitalSignature), current.Key
			},
			expected: "samlidp.Config.EncryptionCertificate: the key usage of the certificate does not include key encipherment",
		},
		{
			name: "DecryptionKeyWithoutCertificate",
			have: func(test *IdentityProviderTest) {
				test.Config().DecryptionKeys = []saml.DecryptionKey{previous, {Key: current.Key}}
			},
			expected: "samlidp.Config.DecryptionKeys[1]: the certificate and the key must both be set",
		},
		{
			name: "DecryptionKeyWithoutKey",
			have: func(test *IdentityProviderTest) {
				test.Config().DecryptionKeys = []saml.DecryptionKey{{Certificate: previous.Certificate}}
			},
			expected: "samlidp.Config.DecryptionKeys[0]: the certificate and the key must both be set",
		},
		{
			name: "DecryptionKeyOfAnotherCertificate",
			have: func(test *IdentityProviderTest) {
				test.Config().DecryptionKeys = []saml.DecryptionKey{{Certificate: previous.Certificate, Key: current.Key}}
			},
			expected: "samlidp.Config.DecryptionKeys[0]: the private key is not that of the certificate",
		},
		{
			name: "ShortDecryptionKey",
			have: func(test *IdentityProviderTest) {
				test.Config().DecryptionKeys = []saml.DecryptionKey{{Certificate: test.Certificate, Key: test.Key.(*rsa.PrivateKey)}}
			},
			expected: "samlidp.Config.DecryptionKeys[0]: the RSA key has 1024 bits, which is fewer than 2048",
		},
		{
			name: "TooManyDecryptionKeys",
			have: func(test *IdentityProviderTest) {
				for _, name := range []string{"a", "b", "c", "d", "e"} {
					test.Config().DecryptionKeys = append(test.Config().DecryptionKeys, encryptionTestPair(t, 1, name))
				}
			},
			expected: "samlidp.Config.DecryptionKeys: more than 4 keys",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			tc.have(test)

			err := test.IDP.CheckEncryptionKeys(context.Background())

			w := httptest.NewRecorder()
			test.IDP.ServeMetadata(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/metadata", nil))

			if tc.expected == "" {
				require.NoError(t, err)
				assert.Equal(t, http.StatusOK, w.Code)

				return
			}

			assert.EqualError(t, err, tc.expected)

			assert.Equal(t, http.StatusInternalServerError, w.Code)
			assert.Equal(t, []string{"signing"}, keyDescriptorUses(test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors))

			_, err = test.IDP.elementDecrypter(context.Background())
			assert.EqualError(t, err, tc.expected)
		})
	}
}

func TestIDPCheckEncryptionKeysRefusesKeyOfRolloverCertificate(t *testing.T) {
	current := encryptionTestPair(t, 0, "current")

	test := NewIdentityProviderTest(t, applyKey)
	test.Config().SigningKeys = append(test.Config().SigningKeys, publishOnlyKeys(nil, encryptionTestPair(t, 0, "next signing").Certificate)...)
	test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, current.Key

	assert.EqualError(t, test.IDP.CheckEncryptionKeys(context.Background()),
		"samlidp.Config.EncryptionCertificate: the key is also a signing key, and must be a separate one")
	assert.Len(t, encryptionKeyDescriptors(test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors), 0)
}

func TestServeLogoutRequestWithEncryptedIDToEachKey(t *testing.T) {
	for name, configure := range encryptionKeyConfigurations {
		for binding, send := range encryptedLogoutBindings {
			t.Run(name+"/"+binding, func(t *testing.T) {
				test, provider := encryptedLogoutIDP(t)
				cert := configure(t, test)

				status := send(t, test, func(request *saml.LogoutRequest) {
					encryptedID, err := encrypterToCertificate(t, test, cert).EncryptNameID(&saml.NameID{
						Format:          string(saml.TransientNameIDFormat),
						NameQualifier:   test.IDP.entityID(context.Background()),
						SPNameQualifier: spConfig(&test.SP).MetadataURL.String(),
						Value:           "alice",
					})
					require.NoError(t, err)

					request.NameID, request.EncryptedID = nil, encryptedID
				})
				assert.Equal(t, saml.StatusSuccess, status.StatusCode.Value)

				require.Len(t, provider.lookups, 1)
				assert.True(t, provider.lookups[0].NameIDEncrypted)
				assert.False(t, provider.lookups[0].Unidentified)
				assert.Equal(t, "alice", provider.lookups[0].Request.NameID.Value)
				assert.Len(t, provider.terminated, 1)
			})
		}
	}
}

func TestManageNameIDEncryptedToEachKey(t *testing.T) {
	for name, configure := range encryptionKeyConfigurations {
		for binding, send := range manageNameIDBindings {
			t.Run(name+"/"+binding, func(t *testing.T) {
				test, provider := manageNameIDTestIDP(t)
				cert := configure(t, test)

				result := send(t, test, manageNameIDOptions{mutate: func(request *saml.ManageNameIDRequest) {
					encrypter := encrypterToCertificate(t, test, cert)

					var err error

					request.EncryptedID, err = encrypter.EncryptNameID(request.NameID)
					require.NoError(t, err)
					request.NewEncryptedID, err = encrypter.EncryptNewID("sp-secret-alias")
					require.NoError(t, err)
				}})
				require.True(t, result.Response != nil, "HTTP status %d", result.Code)
				checkStatus(t, result.Response.Status, saml.StatusSuccess, "")

				require.Len(t, provider.calls, 1)
				assert.Equal(t, provider.calls[0].SPProvidedID, "sp-secret-alias")
				assert.Equal(t, provider.calls[0].NameID, *testNameID(test, &test.SP))
				assert.True(t, provider.calls[0].Request.NameIDEncrypted)
				assert.True(t, provider.calls[0].Request.NewIDEncrypted)
				assert.False(t, provider.calls[0].Request.Unidentified)
			})
		}
	}
}

func TestManagedPersistentNameIDProviderWithDecryptionKey(t *testing.T) {
	allow := true

	t.Run("Mapping", func(t *testing.T) {
		f, provider, issued := managedMappingFixture(t)
		cert := encryptionKeyConfigurations["DecryptionKey"](t, f.test)
		target := spConfig(f.b).MetadataURL.String()

		result := f.send(t, nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) {
			var err error

			request.NameID = issued
			request.NameIDPolicy = &saml.NameIDPolicy{SPNameQualifier: &target, AllowCreate: &allow}
			request.EncryptedID, err = encrypterToCertificate(t, f.test, cert).EncryptNameID(issued)
			require.NoError(t, err)
		}})
		checkStatus(t, result.Response.Status, saml.StatusSuccess, "")

		mapped, err := f.b.DecryptNameID(context.Background(), reparse(t, result.Element.FindElement("./EncryptedID")))
		require.NoError(t, err)

		want, err := provider.NameID(context.Background(), nil, persistentRequest(target, false, f.test.Store().PersistentNameIDStore), &saml.Session{UserName: "alice"})
		require.NoError(t, err)
		assert.Equal(t, mapped, want)
	})

	for binding, send := range manageNameIDBindings {
		t.Run("Management/"+binding, func(t *testing.T) {
			test, provider, _, issued := managedManageNameIDTest(t)
			cert := encryptionKeyConfigurations["DecryptionKey"](t, test)

			result := send(t, test, manageNameIDOptions{mutate: func(request *saml.ManageNameIDRequest) {
				encrypter := encrypterToCertificate(t, test, cert)

				var err error

				request.NameID = issued
				request.EncryptedID, err = encrypter.EncryptNameID(issued)
				require.NoError(t, err)
				request.NewEncryptedID, err = encrypter.EncryptNewID("sp-secret-alias")
				require.NoError(t, err)
			}})
			require.True(t, result.Response != nil, "HTTP status %d", result.Code)
			checkStatus(t, result.Response.Status, saml.StatusSuccess, "")

			alias, err := provider.SPProvidedID(context.Background(), nil, &test.IDP, spConfig(&test.SP).MetadataURL.String(), issued)
			require.NoError(t, err)
			assert.Equal(t, alias, "sp-secret-alias")
		})
	}
}

func encryptionTestCertificate(t *testing.T, key crypto.Signer, commonName string, edit func(*x509.Certificate)) *x509.Certificate {
	t.Helper()

	options := []testcert.Option{testcert.CommonName(commonName)}
	if edit != nil {
		options = append(options, edit)
	}

	return testcert.New(t, key, options...)
}

func encryptionTestPair(t *testing.T, i int, commonName string) saml.DecryptionKey {
	t.Helper()

	key := encryptionTestKeys()[i]

	return saml.DecryptionKey{Certificate: encryptionTestCertificate(t, key, commonName, nil), Key: key}
}

type countingDecrypter struct {
	key   *rsa.PrivateKey
	calls int
}

func (d *countingDecrypter) Public() crypto.PublicKey { return d.key.Public() }

func (d *countingDecrypter) Decrypt(rand io.Reader, msg []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	d.calls++

	return d.key.Decrypt(rand, msg, opts)
}

func encrypterToCertificate(t *testing.T, test *IdentityProviderTest, cert *x509.Certificate) *samlcore.ElementEncrypter {
	t.Helper()

	encrypter := *idpEncrypter(t, test)
	encrypter.Certificate = cert

	return &encrypter
}

func encryptionKeyDescriptors(descriptors []saml.KeyDescriptor) []saml.KeyDescriptor {
	var rv []saml.KeyDescriptor

	for _, descriptor := range descriptors {
		if descriptor.Use == "encryption" {
			rv = append(rv, descriptor)
		}
	}

	return rv
}

func metadataString(t *testing.T, idp *Provider) string {
	t.Helper()

	buf, err := xml.Marshal(idp.Metadata(context.Background()))
	require.NoError(t, err)

	return string(buf)
}
