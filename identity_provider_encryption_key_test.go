package saml

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // The digest of a key hint, which identifies a certificate and protects nothing.
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

	for name, usage := range map[string]x509.KeyUsage{
		"no key usage":     0,
		"key encipherment": x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t)
			test.Config().SigningKeys[0].Signer = key
			test.Config().SigningKeys[0].Certificate = encryptionTestCertificate(t, key, "idp", func(c *x509.Certificate) { c.KeyUsage = usage })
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

	for name, configure := range map[string]func(t *testing.T, test *IdentityProviderTest){
		"ecdsa signing key": func(t *testing.T, test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Signer, test.Config().SigningKeys[0].Certificate = newECDSATestKey(t, elliptic.P256())
		},
		"signer": func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Signer = opaqueSigner{test.Key}
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			configure(t, test)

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

	for name, published := range map[string]bool{"published key": true, "no published key": false} {
		t.Run(name, func(t *testing.T) {
			f := newQueryFixture(t)
			idp := &f.test.IDP
			idpConfig(idp).DecryptionKeys = []DecryptionKey{previous}

			var expected []string

			idpConfig(idp).EncryptionCertificate, idpConfig(idp).EncryptionKey = nil, nil

			if published {
				idpConfig(idp).EncryptionCertificate, idpConfig(idp).EncryptionKey = current.Certificate, current.Key
				expected = []string{encodeCertificate(current.Certificate)}
			}

			require.NoError(t, idp.CheckEncryptionKeys(context.Background()))

			metadata := idp.Metadata(context.Background())

			for _, descriptors := range [][]KeyDescriptor{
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

	for name, tc := range map[string]struct {
		configure func(test *IdentityProviderTest)
		err       string
	}{
		"nothing configured": {configure: func(test *IdentityProviderTest) {
			test.Config().EncryptionCertificate, test.Config().EncryptionKey = nil, nil
		}},
		"retired signing key as a decryption key": {configure: func(test *IdentityProviderTest) {
			test.Config().SigningKeys[0].Signer, test.Config().SigningKeys[0].Certificate = previous.Key.(crypto.Signer), previous.Certificate
			test.Config().DecryptionKeys = []DecryptionKey{previous}
		}},
		"signing key": {
			configure: func(test *IdentityProviderTest) {
				test.Config().SigningKeys[0].Signer, test.Config().SigningKeys[0].Certificate = current.Key.(crypto.Signer), current.Certificate
				test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, current.Key
			},
			err: "IdentityProviderConfig.EncryptionCertificate: the key is also a signing key, and must be a separate one",
		},
		"signing key with another certificate": {
			configure: func(test *IdentityProviderTest) {
				test.Config().SigningKeys[0].Signer, test.Config().SigningKeys[0].Certificate = current.Key.(crypto.Signer), usage(x509.KeyUsageDigitalSignature)
				test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, current.Key
			},
			err: "IdentityProviderConfig.EncryptionCertificate: the key is also a signing key, and must be a separate one",
		},
		"separate key": {configure: func(test *IdentityProviderTest) {
			test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, current.Key
		}},
		"opaque key": {configure: func(test *IdentityProviderTest) {
			test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, &countingDecrypter{key: keys[0]}
		}},
		"key encipherment usage": {configure: func(test *IdentityProviderTest) {
			test.Config().EncryptionCertificate, test.Config().EncryptionKey = usage(x509.KeyUsageKeyEncipherment), current.Key
		}},
		"expired certificate": {configure: func(test *IdentityProviderTest) {
			test.Config().EncryptionCertificate, test.Config().EncryptionKey = expired, current.Key
		}},
		"decryption keys which repeat": {configure: func(test *IdentityProviderTest) {
			test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, current.Key
			test.Config().DecryptionKeys = []DecryptionKey{current, previous, previous, current}
		}},
		"certificate without key": {
			configure: func(test *IdentityProviderTest) {
				test.Config().EncryptionCertificate = current.Certificate
				test.Config().EncryptionKey = nil
			},
			err: "IdentityProviderConfig.EncryptionCertificate and EncryptionKey must be set together",
		},
		"key without certificate": {
			configure: func(test *IdentityProviderTest) {
				test.Config().EncryptionKey = current.Key
				test.Config().EncryptionCertificate = nil
			},
			err: "IdentityProviderConfig.EncryptionCertificate and EncryptionKey must be set together",
		},
		"nil key in the interface": {
			configure: func(test *IdentityProviderTest) {
				test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, nilKey
			},
			err: "IdentityProviderConfig.EncryptionCertificate and EncryptionKey must be set together",
		},
		"certificate with an ecdsa key and an rsa private key": {
			configure: func(test *IdentityProviderTest) {
				test.Config().EncryptionCertificate, test.Config().EncryptionKey = ecdsaCertificate, current.Key
			},
			err: "IdentityProviderConfig.EncryptionKey: the private key of an elliptic curve certificate must be an *ecdsa.PrivateKey or an xmlenc.KeyAgreer",
		},
		"rsa certificate with an ecdsa private key": {
			configure: func(test *IdentityProviderTest) {
				key, _ := newECDSATestKey(t, elliptic.P256())
				test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, key
			},
			err: "IdentityProviderConfig.EncryptionKey: the private key of an RSA certificate must be a crypto.Decrypter",
		},
		"short key": {
			configure: func(test *IdentityProviderTest) {
				test.Config().SigningKeys[0].Signer, test.Config().SigningKeys[0].Certificate = previous.Key.(crypto.Signer), previous.Certificate
				test.Config().EncryptionCertificate, test.Config().EncryptionKey = test.Certificate, test.Key
			},
			err: "IdentityProviderConfig.EncryptionCertificate: the RSA key has 1024 bits, which is fewer than 2048",
		},
		"key of another certificate": {
			configure: func(test *IdentityProviderTest) {
				test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, previous.Key
			},
			err: "IdentityProviderConfig.EncryptionKey: the private key is not that of the certificate",
		},
		"usage without key encipherment": {
			configure: func(test *IdentityProviderTest) {
				test.Config().EncryptionCertificate, test.Config().EncryptionKey = usage(x509.KeyUsageDigitalSignature), current.Key
			},
			err: "IdentityProviderConfig.EncryptionCertificate: the key usage of the certificate does not include key encipherment",
		},
		"decryption key without certificate": {
			configure: func(test *IdentityProviderTest) {
				test.Config().DecryptionKeys = []DecryptionKey{previous, {Key: current.Key}}
			},
			err: "IdentityProviderConfig.DecryptionKeys[1]: the certificate and the key must both be set",
		},
		"decryption key without key": {
			configure: func(test *IdentityProviderTest) {
				test.Config().DecryptionKeys = []DecryptionKey{{Certificate: previous.Certificate}}
			},
			err: "IdentityProviderConfig.DecryptionKeys[0]: the certificate and the key must both be set",
		},
		"decryption key of another certificate": {
			configure: func(test *IdentityProviderTest) {
				test.Config().DecryptionKeys = []DecryptionKey{{Certificate: previous.Certificate, Key: current.Key}}
			},
			err: "IdentityProviderConfig.DecryptionKeys[0]: the private key is not that of the certificate",
		},
		"short decryption key": {
			configure: func(test *IdentityProviderTest) {
				test.Config().DecryptionKeys = []DecryptionKey{{Certificate: test.Certificate, Key: test.Key.(*rsa.PrivateKey)}}
			},
			err: "IdentityProviderConfig.DecryptionKeys[0]: the RSA key has 1024 bits, which is fewer than 2048",
		},
		"too many decryption keys": {
			configure: func(test *IdentityProviderTest) {
				for _, name := range []string{"a", "b", "c", "d", "e"} {
					test.Config().DecryptionKeys = append(test.Config().DecryptionKeys, encryptionTestPair(t, 1, name))
				}
			},
			err: "IdentityProviderConfig.DecryptionKeys: more than 4 keys",
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			tc.configure(test)

			err := test.IDP.CheckEncryptionKeys(context.Background())

			w := httptest.NewRecorder()
			test.IDP.ServeMetadata(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/metadata", nil))

			if tc.err == "" {
				require.NoError(t, err)
				assert.Equal(t, http.StatusOK, w.Code)

				return
			}

			assert.EqualError(t, err, tc.err)

			assert.Equal(t, http.StatusInternalServerError, w.Code)
			assert.Equal(t, []string{"signing"}, keyDescriptorUses(test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors))

			_, err = test.IDP.elementDecrypter(context.Background())
			assert.EqualError(t, err, tc.err)
		})
	}
}

func TestIDPCheckEncryptionKeysRefusesKeyOfRolloverCertificate(t *testing.T) {
	current := encryptionTestPair(t, 0, "current")

	test := NewIdentityProviderTest(t, applyKey)
	test.Config().SigningKeys = append(test.Config().SigningKeys, publishOnlyKeys(nil, encryptionTestPair(t, 0, "next signing").Certificate)...)
	test.Config().EncryptionCertificate, test.Config().EncryptionKey = current.Certificate, current.Key

	assert.EqualError(t, test.IDP.CheckEncryptionKeys(context.Background()),
		"IdentityProviderConfig.EncryptionCertificate: the key is also a signing key, and must be a separate one")
	assert.Len(t, encryptionKeyDescriptors(test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors), 0)
}

func TestServeLogoutRequestWithEncryptedIDToEachKey(t *testing.T) {
	for name, configure := range encryptionKeyConfigurations {
		for binding, send := range encryptedLogoutBindings {
			t.Run(name+"/"+binding, func(t *testing.T) {
				test, provider := encryptedLogoutIDP(t)
				cert := configure(t, test)

				status := send(t, test, func(request *LogoutRequest) {
					encryptedID, err := encrypterToCertificate(t, test, cert).encryptNameID(&NameID{
						Format:          string(TransientNameIDFormat),
						NameQualifier:   test.IDP.entityID(context.Background()),
						SPNameQualifier: test.SP.MetadataURL.String(),
						Value:           "alice",
					})
					require.NoError(t, err)

					request.NameID, request.EncryptedID = nil, encryptedID
				})
				assert.Equal(t, StatusSuccess, status.StatusCode.Value)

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

				result := send(t, test, manageNameIDOptions{mutate: func(request *ManageNameIDRequest) {
					encrypter := encrypterToCertificate(t, test, cert)

					var err error

					request.EncryptedID, err = encrypter.encryptNameID(request.NameID)
					require.NoError(t, err)
					request.NewEncryptedID, err = encrypter.encryptNewID("sp-secret-alias")
					require.NoError(t, err)
				}})
				require.True(t, result.Response != nil, "HTTP status %d", result.Code)
				checkStatus(t, result.Response.Status, StatusSuccess, "")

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

func TestNameIDMappingWithEncryptedIDToEachKey(t *testing.T) {
	for name, configure := range encryptionKeyConfigurations {
		t.Run(name, func(t *testing.T) {
			f := newNameIDMappingFixture(t)
			cert := configure(t, f.test)

			result := f.send(t, nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) {
				var err error

				request.EncryptedID, err = encrypterToCertificate(t, f.test, cert).encryptNameID(request.NameID)
				require.NoError(t, err)
			}})
			checkStatus(t, result.Response.Status, StatusSuccess, "")

			require.Len(t, f.provider.calls, 1)
			assert.True(t, f.provider.calls[0].NameIDEncrypted)
			assert.Equal(t, *f.provider.calls[0].Request.NameID, *testNameID(f.test, f.a))
		})
	}
}

func TestManagedPersistentNameIDProviderWithDecryptionKey(t *testing.T) {
	allow := true

	t.Run("mapping", func(t *testing.T) {
		f, provider, issued := managedMappingFixture(t)
		cert := encryptionKeyConfigurations["decryption key"](t, f.test)
		target := f.b.MetadataURL.String()

		result := f.send(t, nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) {
			var err error

			request.NameID = issued
			request.NameIDPolicy = &NameIDPolicy{SPNameQualifier: &target, AllowCreate: &allow}
			request.EncryptedID, err = encrypterToCertificate(t, f.test, cert).encryptNameID(issued)
			require.NoError(t, err)
		}})
		checkStatus(t, result.Response.Status, StatusSuccess, "")

		mapped, err := f.b.DecryptNameID(reparse(t, result.Element.FindElement("./EncryptedID")))
		require.NoError(t, err)

		want, err := provider.NameID(context.Background(), nil, persistentRequest(target, false, f.test.Store().PersistentNameIDStore), &Session{UserName: "alice"})
		require.NoError(t, err)
		assert.Equal(t, mapped, want)
	})

	for binding, send := range manageNameIDBindings {
		t.Run("management/"+binding, func(t *testing.T) {
			test, provider, _, issued := managedManageNameIDTest(t)
			cert := encryptionKeyConfigurations["decryption key"](t, test)

			result := send(t, test, manageNameIDOptions{mutate: func(request *ManageNameIDRequest) {
				encrypter := encrypterToCertificate(t, test, cert)

				var err error

				request.NameID = issued
				request.EncryptedID, err = encrypter.encryptNameID(issued)
				require.NoError(t, err)
				request.NewEncryptedID, err = encrypter.encryptNewID("sp-secret-alias")
				require.NoError(t, err)
			}})
			require.True(t, result.Response != nil, "HTTP status %d", result.Code)
			checkStatus(t, result.Response.Status, StatusSuccess, "")

			alias, err := provider.SPProvidedID(context.Background(), nil, &test.IDP, test.SP.MetadataURL.String(), issued)
			require.NoError(t, err)
			assert.Equal(t, alias, "sp-secret-alias")
		})
	}
}

func TestServeLogoutRequestUndecryptableWithSeveralKeys(t *testing.T) {
	for name, hint := range map[string]bool{"with the certificate": true, "without a hint": false} {
		for binding, send := range encryptedLogoutBindings {
			t.Run(name+"/"+binding, func(t *testing.T) {
				unknownTest, unknownProvider := soapLogoutTestIDP(t)
				unknownProvider.sessions = nil
				unknown := send(t, unknownTest, nil)

				test, provider := encryptedLogoutIDP(t)
				encryptionKeyConfigurations["decryption key"](t, test)

				stranger := encryptionTestCertificate(t, encryptionTestKeys()[2], "stranger", nil)
				test.Config().DecryptionKeys = test.Config().DecryptionKeys[1:]

				status := send(t, test, func(request *LogoutRequest) {
					encryptedID, err := encrypterToCertificate(t, test, stranger).encryptNameID(&NameID{Value: "alice"})
					require.NoError(t, err)

					if !hint {
						keyInfo := encryptedID.FindElement("./EncryptedData/KeyInfo/EncryptedKey/KeyInfo")
						keyInfo.Parent().RemoveChild(keyInfo)
					}

					request.NameID, request.EncryptedID = nil, encryptedID
				})
				assert.Equal(t, unknown, status)
				assert.True(t, statusSaysNothingOfTheRequest(status))
				assert.Nil(t, status.StatusDetail)

				require.Len(t, provider.lookups, 1)
				assert.True(t, provider.lookups[0].Unidentified)
				assert.Len(t, provider.terminated, 0)
			})
		}
	}
}

func TestElementDecrypterSelectsKeyByKeyInfo(t *testing.T) {
	x509Data := func(tag, text string) func(*etree.Element) {
		return func(parent *etree.Element) {
			parent.CreateElement("ds:X509Data").CreateElement("ds:" + tag).SetText(text)
		}
	}

	for name, tc := range map[string]struct {
		commonNames []string
		keyInfo     func(cert *x509.Certificate) func(*etree.Element)
		expected    []int
	}{
		"certificate": {
			keyInfo: func(cert *x509.Certificate) func(*etree.Element) {
				return x509Data("X509Certificate", encodeCertificate(cert))
			},
			expected: []int{0, 1, 0},
		},
		"subject key identifier": {
			keyInfo: func(cert *x509.Certificate) func(*etree.Element) {
				return x509Data("X509SKI", base64.StdEncoding.EncodeToString(cert.SubjectKeyId))
			},
			expected: []int{0, 1, 0},
		},
		"subject name": {
			keyInfo: func(cert *x509.Certificate) func(*etree.Element) {
				return x509Data("X509SubjectName", cert.Subject.String())
			},
			expected: []int{0, 1, 0},
		},
		"sha-256 digest": {
			keyInfo: func(cert *x509.Certificate) func(*etree.Element) {
				return func(parent *etree.Element) {
					digest := sha256.Sum256(cert.Raw)
					el := parent.CreateElement("ds:X509Data").CreateElement("dsig11:X509Digest")
					el.CreateAttr("xmlns:dsig11", "http://www.w3.org/2009/xmldsig11#")
					el.CreateAttr("Algorithm", "http://www.w3.org/2001/04/xmlenc#sha256")
					el.SetText(base64.StdEncoding.EncodeToString(digest[:]))
				}
			},
			expected: []int{0, 1, 0},
		},
		"sha-1 digest": {
			keyInfo: func(cert *x509.Certificate) func(*etree.Element) {
				return func(parent *etree.Element) {
					digest := sha1.Sum(cert.Raw) //nolint:gosec // See the import.
					el := parent.CreateElement("ds:X509Data").CreateElement("dsig11:X509Digest")
					el.CreateAttr("xmlns:dsig11", "http://www.w3.org/2009/xmldsig11#")
					el.CreateAttr("Algorithm", "http://www.w3.org/2000/09/xmldsig#sha1")
					el.SetText(base64.StdEncoding.EncodeToString(digest[:]))
				}
			},
			expected: []int{0, 1, 0},
		},
		"key name of the common name": {
			keyInfo: func(cert *x509.Certificate) func(*etree.Element) {
				return func(parent *etree.Element) { parent.CreateElement("ds:KeyName").SetText(cert.Subject.CommonName) }
			},
			expected: []int{0, 1, 0},
		},
		"key name of the subject": {
			keyInfo: func(cert *x509.Certificate) func(*etree.Element) {
				return func(parent *etree.Element) { parent.CreateElement("ds:KeyName").SetText(cert.Subject.String()) }
			},
			expected: []int{0, 1, 0},
		},
		"rsa key value": {
			keyInfo: func(cert *x509.Certificate) func(*etree.Element) {
				return func(parent *etree.Element) {
					key := cert.PublicKey.(*rsa.PublicKey)
					el := parent.CreateElement("ds:KeyValue").CreateElement("ds:RSAKeyValue")
					el.CreateElement("ds:Modulus").SetText(base64.StdEncoding.EncodeToString(key.N.Bytes()))
					el.CreateElement("ds:Exponent").SetText(base64.StdEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()))
				}
			},
			expected: []int{0, 1, 0},
		},
		"key name that two certificates share": {
			commonNames: []string{"idp", "idp", "other"},
			keyInfo: func(cert *x509.Certificate) func(*etree.Element) {
				return func(parent *etree.Element) { parent.CreateElement("ds:KeyName").SetText(cert.Subject.CommonName) }
			},
			expected: []int{1, 1, 0},
		},
		"key name of no certificate": {
			keyInfo: func(*x509.Certificate) func(*etree.Element) {
				return func(parent *etree.Element) { parent.CreateElement("ds:KeyName").SetText("somebody else") }
			},
			expected: []int{1, 1, 1},
		},
		"empty key info": {
			keyInfo:  func(*x509.Certificate) func(*etree.Element) { return func(*etree.Element) {} },
			expected: []int{1, 1, 1},
		},
		"no key info": {
			keyInfo:  func(*x509.Certificate) func(*etree.Element) { return nil },
			expected: []int{1, 1, 1},
		},
	} {
		t.Run(name, func(t *testing.T) {
			commonNames := tc.commonNames
			if commonNames == nil {
				commonNames = []string{"first", "second", "third"}
			}

			decrypter, counters, certs := countedKeys(t, commonNames...)

			nameID, err := decrypter.decryptNameID(encryptWithKeyInfo(t, certs[1], tc.keyInfo(certs[1])))
			require.NoError(t, err)
			assert.Equal(t, testEncryptedNameID, *nameID)
			assert.Equal(t, tc.expected, calls(counters))
		})
	}
}

func TestElementDecrypterTriesEveryCandidateKey(t *testing.T) {
	stranger := encryptionTestCertificate(t, encryptionTestKeys()[2], "stranger", nil)

	for name, tc := range map[string]struct {
		recipient int
		err       bool
	}{
		"the first key decrypts": {recipient: 0},
		"the last key decrypts":  {recipient: 1},
		"no key decrypts":        {recipient: -1, err: true},
	} {
		t.Run(name, func(t *testing.T) {
			decrypter, counters, certs := countedKeys(t, "first", "second")

			cert := stranger
			if tc.recipient >= 0 {
				cert = certs[tc.recipient]
			}

			nameID, err := decrypter.decryptNameID(encryptWithKeyInfo(t, cert, nil))
			if tc.err {
				assert.EqualError(t, err, "failed to decrypt key from response: crypto/rsa: decryption error")
			} else {
				require.NoError(t, err)
				assert.Equal(t, testEncryptedNameID, *nameID)
			}

			assert.Equal(t, []int{1, 1}, calls(counters))
		})
	}

	t.Run("certificate of no key", func(t *testing.T) {
		decrypter, counters, _ := countedKeys(t, "first", "second")

		el, err := testElementEncrypter(t, method(aes128GCM)).encryptNameID(&testEncryptedNameID)
		require.NoError(t, err)

		_, err = decrypter.decryptNameID(reparse(t, el))
		assert.EqualError(t, err, "failed to decrypt key from response: certificate does not match provided key")
		assert.Equal(t, []int{0, 0}, calls(counters))
	})
}

func TestIDPEncryptionKeyRollover(t *testing.T) {
	old, next := encryptionTestPair(t, 0, "idp"), encryptionTestPair(t, 1, "idp")

	test, provider := encryptedLogoutIDP(t)
	test.Config().EncryptionCertificate, test.Config().EncryptionKey = old.Certificate, old.Key
	test.SP.IDPMetadata = test.IDP.Metadata(context.Background())

	published := func() string {
		t.Helper()

		require.NoError(t, test.IDP.CheckEncryptionKeys(context.Background()))

		encryption := encryptionKeyDescriptors(test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors)
		require.Len(t, encryption, 1)

		return encryption[0].KeyInfo.X509Data.X509Certificates[0].Data
	}

	logout := func() bool {
		t.Helper()

		before := len(provider.lookups)
		status := encryptedLogoutBindings["post"](t, test, func(request *LogoutRequest) {
			require.NotNil(t, request.EncryptedID)
		})
		assert.Equal(t, StatusSuccess, status.StatusCode.Value)
		require.Len(t, provider.lookups, before+1)

		return !provider.lookups[before].Unidentified
	}

	assert.Equal(t, encodeCertificate(old.Certificate), published())
	assert.True(t, logout())

	test.Config().DecryptionKeys = []DecryptionKey{next}
	stale := test.SP.IDPMetadata

	assert.Equal(t, encodeCertificate(old.Certificate), published())
	assert.False(t, strings.Contains(metadataString(t, &test.IDP), encodeCertificate(next.Certificate)))
	assert.True(t, logout())

	test.Config().EncryptionCertificate, test.Config().EncryptionKey = next.Certificate, next.Key
	test.Config().DecryptionKeys = []DecryptionKey{old}

	assert.Equal(t, encodeCertificate(next.Certificate), published())
	assert.False(t, strings.Contains(metadataString(t, &test.IDP), encodeCertificate(old.Certificate)))
	assert.True(t, logout())

	test.SP.IDPMetadata = test.IDP.Metadata(context.Background())

	assert.True(t, logout())

	test.Config().DecryptionKeys = nil

	assert.Equal(t, encodeCertificate(next.Certificate), published())
	assert.True(t, logout())

	test.SP.IDPMetadata = stale

	assert.False(t, logout())
}

func encryptionTestCertificate(t *testing.T, key crypto.Signer, commonName string, edit func(*x509.Certificate)) *x509.Certificate {
	t.Helper()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	if edit != nil {
		edit(template)
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return cert
}

func encryptionTestPair(t *testing.T, i int, commonName string) DecryptionKey {
	t.Helper()

	key := encryptionTestKeys()[i]

	return DecryptionKey{Certificate: encryptionTestCertificate(t, key, commonName, nil), Key: key}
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

func encrypterToCertificate(t *testing.T, test *IdentityProviderTest, cert *x509.Certificate) *elementEncrypter {
	t.Helper()

	encrypter := *idpEncrypter(t, test)
	encrypter.certificate = cert

	return &encrypter
}

func encryptionKeyDescriptors(descriptors []KeyDescriptor) []KeyDescriptor {
	var rv []KeyDescriptor

	for _, descriptor := range descriptors {
		if descriptor.Use == "encryption" {
			rv = append(rv, descriptor)
		}
	}

	return rv
}

func metadataString(t *testing.T, idp *IdentityProvider) string {
	t.Helper()

	buf, err := xml.Marshal(idp.Metadata(context.Background()))
	require.NoError(t, err)

	return string(buf)
}

func countedKeys(t *testing.T, commonNames ...string) (elementDecrypter, []*countingDecrypter, []*x509.Certificate) {
	t.Helper()

	decrypter := elementDecrypter{recipient: encryptedElementRecipient}
	counters := make([]*countingDecrypter, 0, len(commonNames))
	certs := make([]*x509.Certificate, 0, len(commonNames))

	for i, commonName := range commonNames {
		key := encryptionTestKeys()[i]
		counter := &countingDecrypter{key: key}
		cert := encryptionTestCertificate(t, key, commonName, func(c *x509.Certificate) {
			c.SerialNumber = big.NewInt(int64(i) + 1)
			c.SubjectKeyId = []byte("key " + commonName + strconv.Itoa(i))
		})

		decrypter.keys = append(decrypter.keys, decryptionKey{certificate: cert, key: counter})
		counters = append(counters, counter)
		certs = append(certs, cert)
	}

	return decrypter, counters, certs
}

func encryptWithKeyInfo(t *testing.T, cert *x509.Certificate, keyInfo func(parent *etree.Element)) *etree.Element {
	t.Helper()

	encrypter := testElementEncrypter(t, method(aes128GCM))
	encrypter.certificate = cert

	el, err := encrypter.encryptNameID(&testEncryptedNameID)
	require.NoError(t, err)

	keyInfoEl := el.FindElement("./EncryptedData/KeyInfo/EncryptedKey/KeyInfo")
	require.NotNil(t, keyInfoEl)

	if keyInfo == nil {
		keyInfoEl.Parent().RemoveChild(keyInfoEl)
	} else {
		for _, child := range keyInfoEl.ChildElements() {
			keyInfoEl.RemoveChild(child)
		}

		keyInfo(keyInfoEl)
	}

	return reparse(t, el)
}

func calls(counters []*countingDecrypter) []int {
	rv := make([]int, len(counters))
	for i, counter := range counters {
		rv[i] = counter.calls
	}

	return rv
}
