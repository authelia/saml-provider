// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // The digest of a key hint, which identifies a certificate and protects nothing.
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"io"
	"math/big"
	"strconv"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/testcert"
)

func TestElementDecrypterSelectsKeyByKeyInfo(t *testing.T) {
	x509Data := func(tag, text string) func(*etree.Element) {
		return func(parent *etree.Element) {
			parent.CreateElement("ds:X509Data").CreateElement("ds:" + tag).SetText(text)
		}
	}

	testCases := []struct {
		name        string
		commonNames []string
		keyInfo     func(cert *x509.Certificate) func(*etree.Element)
		expected    []int
	}{
		{
			name: "Certificate",
			keyInfo: func(cert *x509.Certificate) func(*etree.Element) {
				return x509Data("X509Certificate", encodeCertificate(cert))
			},
			expected: []int{0, 1, 0},
		},
		{
			name: "SubjectKeyIdentifier",
			keyInfo: func(cert *x509.Certificate) func(*etree.Element) {
				return x509Data("X509SKI", base64.StdEncoding.EncodeToString(cert.SubjectKeyId))
			},
			expected: []int{0, 1, 0},
		},
		{
			name: "SubjectName",
			keyInfo: func(cert *x509.Certificate) func(*etree.Element) {
				return x509Data("X509SubjectName", cert.Subject.String())
			},
			expected: []int{0, 1, 0},
		},
		{
			name: "SHA256Digest",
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
		{
			name: "SHA1Digest",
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
		{
			name: "KeyNameOfTheCommonName",
			keyInfo: func(cert *x509.Certificate) func(*etree.Element) {
				return func(parent *etree.Element) { parent.CreateElement("ds:KeyName").SetText(cert.Subject.CommonName) }
			},
			expected: []int{0, 1, 0},
		},
		{
			name: "KeyNameOfTheSubject",
			keyInfo: func(cert *x509.Certificate) func(*etree.Element) {
				return func(parent *etree.Element) { parent.CreateElement("ds:KeyName").SetText(cert.Subject.String()) }
			},
			expected: []int{0, 1, 0},
		},
		{
			name: "RSAKeyValue",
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
		{
			name:        "KeyNameThatTwoCertificatesShare",
			commonNames: []string{"idp", "idp", "other"},
			keyInfo: func(cert *x509.Certificate) func(*etree.Element) {
				return func(parent *etree.Element) { parent.CreateElement("ds:KeyName").SetText(cert.Subject.CommonName) }
			},
			expected: []int{1, 1, 0},
		},
		{
			name: "KeyNameOfNoCertificate",
			keyInfo: func(*x509.Certificate) func(*etree.Element) {
				return func(parent *etree.Element) { parent.CreateElement("ds:KeyName").SetText("somebody else") }
			},
			expected: []int{1, 1, 1},
		},
		{
			name:     "EmptyKeyInfo",
			keyInfo:  func(*x509.Certificate) func(*etree.Element) { return func(*etree.Element) {} },
			expected: []int{1, 1, 1},
		},
		{
			name:     "NoKeyInfo",
			keyInfo:  func(*x509.Certificate) func(*etree.Element) { return nil },
			expected: []int{1, 1, 1},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			commonNames := tc.commonNames
			if commonNames == nil {
				commonNames = []string{"first", "second", "third"}
			}

			decrypter, counters, certs := countedKeys(t, commonNames...)

			nameID, err := decrypter.DecryptNameID(encryptWithKeyInfo(t, certs[1], tc.keyInfo(certs[1])))
			require.NoError(t, err)
			assert.Equal(t, testEncryptedNameID, *nameID)
			assert.Equal(t, tc.expected, calls(counters))
		})
	}
}

func TestElementDecrypterTriesEveryCandidateKey(t *testing.T) {
	stranger := encryptionTestCertificate(t, encryptionTestKeys()[2], "stranger", nil)

	testCases := []struct {
		name     string
		have     int
		expected bool
	}{
		{name: "TheFirstKeyDecrypts", have: 0},
		{name: "TheLastKeyDecrypts", have: 1},
		{name: "NoKeyDecrypts", have: -1, expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			decrypter, counters, certs := countedKeys(t, "first", "second")

			cert := stranger
			if tc.have >= 0 {
				cert = certs[tc.have]
			}

			nameID, err := decrypter.DecryptNameID(encryptWithKeyInfo(t, cert, nil))
			if tc.expected {
				assert.EqualError(t, err, "failed to decrypt key from response: crypto/rsa: decryption error")
			} else {
				require.NoError(t, err)
				assert.Equal(t, testEncryptedNameID, *nameID)
			}

			assert.Equal(t, []int{1, 1}, calls(counters))
		})
	}

	t.Run("CertificateOfNoKey", func(t *testing.T) {
		decrypter, counters, _ := countedKeys(t, "first", "second")

		el, err := testElementEncrypter(t, method(aes128GCM)).EncryptNameID(&testEncryptedNameID)
		require.NoError(t, err)

		_, err = decrypter.DecryptNameID(reparse(t, el))
		assert.EqualError(t, err, "failed to decrypt key from response: certificate does not match provided key")
		assert.Equal(t, []int{0, 0}, calls(counters))
	})
}

func encryptionTestCertificate(t *testing.T, key crypto.Signer, commonName string, edit func(*x509.Certificate)) *x509.Certificate {
	t.Helper()

	options := []testcert.Option{testcert.CommonName(commonName)}
	if edit != nil {
		options = append(options, edit)
	}

	return testcert.New(t, key, options...)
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

func countedKeys(t *testing.T, commonNames ...string) (ElementDecrypter, []*countingDecrypter, []*x509.Certificate) {
	t.Helper()

	decrypter := ElementDecrypter{Recipient: encryptedElementRecipient}
	counters := make([]*countingDecrypter, 0, len(commonNames))
	certs := make([]*x509.Certificate, 0, len(commonNames))

	for i, commonName := range commonNames {
		key := encryptionTestKeys()[i]
		counter := &countingDecrypter{key: key}
		cert := encryptionTestCertificate(t, key, commonName, func(c *x509.Certificate) {
			c.SerialNumber = big.NewInt(int64(i) + 1)
			c.SubjectKeyId = []byte("key " + commonName + strconv.Itoa(i))
		})

		decrypter.Keys = append(decrypter.Keys, DecryptionKey{Certificate: cert, Key: counter})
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
