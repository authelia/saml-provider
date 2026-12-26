// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/xml"
	"io"
	"math/big"
	"strconv"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/testcert"
	"authelia.com/provider/saml/samlidp"
)

func TestNameIDMappingWithEncryptedIDToEachKey(t *testing.T) {
	for name, configure := range encryptionKeyConfigurations {
		t.Run(name, func(t *testing.T) {
			f := newNameIDMappingFixture(t)
			cert := configure(t, f.test)

			result := f.send(t, nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) {
				var err error

				request.EncryptedID, err = encrypterToCertificate(t, f.test, cert).EncryptNameID(request.NameID)
				require.NoError(t, err)
			}})
			checkStatus(t, result.Response.Status, saml.StatusSuccess, "")

			require.Len(t, f.provider.calls, 1)
			assert.True(t, f.provider.calls[0].NameIDEncrypted)
			assert.Equal(t, *f.provider.calls[0].Request.NameID, *testNameID(f.test, f.a))
		})
	}
}

func TestServeLogoutRequestUndecryptableWithSeveralKeys(t *testing.T) {
	testCases := []struct {
		name string
		have bool
	}{{name: "WithTheCertificate", have: true}, {name: "WithoutAHint", have: false}}

	for _, tc := range testCases {
		for binding, send := range encryptedLogoutBindings {
			t.Run(tc.name+"/"+binding, func(t *testing.T) {
				unknownTest, unknownProvider := soapLogoutTestIDP(t)
				unknownProvider.sessions = nil
				unknown := send(t, unknownTest, nil)

				test, provider := encryptedLogoutIDP(t)
				encryptionKeyConfigurations["DecryptionKey"](t, test)

				stranger := encryptionTestCertificate(t, encryptionTestKeys()[2], "stranger", nil)
				test.Config().DecryptionKeys = test.Config().DecryptionKeys[1:]

				status := send(t, test, func(request *saml.LogoutRequest) {
					encryptedID, err := encrypterToCertificate(t, test, stranger).EncryptNameID(&saml.NameID{Value: "alice"})
					require.NoError(t, err)

					if !tc.have {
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

func TestIDPEncryptionKeyRollover(t *testing.T) {
	old, next := encryptionTestPair(t, 0, "idp"), encryptionTestPair(t, 1, "idp")

	test, provider := encryptedLogoutIDP(t)
	test.Config().EncryptionCertificate, test.Config().EncryptionKey = old.Certificate, old.Key
	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())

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
		status := encryptedLogoutBindings["Post"](t, test, func(request *saml.LogoutRequest) {
			require.NotNil(t, request.EncryptedID)
		})
		assert.Equal(t, saml.StatusSuccess, status.StatusCode.Value)
		require.Len(t, provider.lookups, before+1)

		return !provider.lookups[before].Unidentified
	}

	assert.Equal(t, encodeCertificate(old.Certificate), published())
	assert.True(t, logout())

	test.Config().DecryptionKeys = []saml.DecryptionKey{next}
	stale := spStore(&test.SP).IDPMetadata

	assert.Equal(t, encodeCertificate(old.Certificate), published())
	assert.False(t, strings.Contains(metadataString(t, &test.IDP), encodeCertificate(next.Certificate)))
	assert.True(t, logout())

	test.Config().EncryptionCertificate, test.Config().EncryptionKey = next.Certificate, next.Key
	test.Config().DecryptionKeys = []saml.DecryptionKey{old}

	assert.Equal(t, encodeCertificate(next.Certificate), published())
	assert.False(t, strings.Contains(metadataString(t, &test.IDP), encodeCertificate(old.Certificate)))
	assert.True(t, logout())

	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())

	assert.True(t, logout())

	test.Config().DecryptionKeys = nil

	assert.Equal(t, encodeCertificate(next.Certificate), published())
	assert.True(t, logout())

	spStore(&test.SP).IDPMetadata = stale

	assert.False(t, logout())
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

func metadataString(t *testing.T, idp *samlidp.Provider) string {
	t.Helper()

	buf, err := xml.Marshal(idp.Metadata(context.Background()))
	require.NoError(t, err)

	return string(buf)
}

func countedKeys(t *testing.T, commonNames ...string) (samlcore.ElementDecrypter, []*countingDecrypter, []*x509.Certificate) {
	t.Helper()

	decrypter := samlcore.ElementDecrypter{Recipient: encryptedElementRecipient}
	counters := make([]*countingDecrypter, 0, len(commonNames))
	certs := make([]*x509.Certificate, 0, len(commonNames))

	for i, commonName := range commonNames {
		key := encryptionTestKeys()[i]
		counter := &countingDecrypter{key: key}
		cert := encryptionTestCertificate(t, key, commonName, func(c *x509.Certificate) {
			c.SerialNumber = big.NewInt(int64(i) + 1)
			c.SubjectKeyId = []byte("key " + commonName + strconv.Itoa(i))
		})

		decrypter.Keys = append(decrypter.Keys, samlcore.DecryptionKey{Certificate: cert, Key: counter})
		counters = append(counters, counter)
		certs = append(certs, cert)
	}

	return decrypter, counters, certs
}

func encryptWithKeyInfo(t *testing.T, cert *x509.Certificate, keyInfo func(parent *etree.Element)) *etree.Element {
	t.Helper()

	encrypter := testElementEncrypter(t, method(aes128GCM))
	encrypter.Certificate = cert

	el, err := encrypter.EncryptNameID(&testEncryptedNameID)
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
