// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/xmlenc"
)

func TestIDPNegotiatesECDHWithServiceProvider(t *testing.T) {
	testCases := []struct {
		name                             string
		haveMethods                      []saml.EncryptionMethod
		expectedContent, expectedKeyWrap string
	}{
		{"NothingListed", nil, aes128GCM, kwAES256},
		{"KeyAgreementListed", []saml.EncryptionMethod{method(ecdhES)}, aes128GCM, kwAES256},
		{"KeyWrapListed", []saml.EncryptionMethod{method(kwAES128)}, aes128GCM, kwAES128},
		{"EverythingListed", []saml.EncryptionMethod{method(aes256GCM), method(ecdhES), method(kwAES192)}, aes256GCM, kwAES192},
		{"FirstKeyWrapThatIsAllowed", []saml.EncryptionMethod{method(kwTripleDES), method(kwAES128), method(kwAES256)}, aes128GCM, kwAES128},
		{"KeyAgreementAmongTransports", []saml.EncryptionMethod{method(rsaOAEP), method(ecdhES)}, aes128GCM, kwAES256},
		{"KeySizeOfTheKeyWrap", []saml.EncryptionMethod{{Algorithm: kwAES256, KeySize: 256}}, aes128GCM, kwAES256},
		{"ContentAndKeyWrapInAnyOrder", []saml.EncryptionMethod{method(kwAES128), method(aes256CBC)}, aes256CBC, kwAES128},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encryptedData, err := ecdhNegotiatedAssertion(t, nil, nil, tc.haveMethods...)
			require.NoError(t, err)
			checkECDHNegotiated(t, encryptedData, tc.expectedContent, tc.expectedKeyWrap)
		})
	}
}

func TestIDPRefusesECDHWithAnAlgorithmTheServiceProviderDoesNotList(t *testing.T) {
	testCases := []struct {
		name     string
		have     []saml.EncryptionMethod
		expected string
	}{
		{"OnlyKeyTransport", []saml.EncryptionMethod{method(rsaOAEP)}, "lists no key agreement algorithm"},
		{"OnlyAnUnsupportedWrap", []saml.EncryptionMethod{method(kwTripleDES)}, "lists no key wrap algorithm"},
		{"AnotherKeySizeOfAWrap", []saml.EncryptionMethod{{Algorithm: kwAES256, KeySize: 128}}, "lists no key wrap algorithm"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ecdhNegotiatedAssertion(t, nil, nil, tc.have...)
			assert.ErrorContains(t, err, tc.expected)
		})
	}
}

func TestIDPECDHConfiguration(t *testing.T) {
	encryptedData, err := ecdhNegotiatedAssertion(t, func(idp *Provider) { idpConfig(idp).KeyWrapMethods = []string{kwAES128, kwAES256} }, nil)
	require.NoError(t, err)
	checkECDHNegotiated(t, encryptedData, aes128GCM, kwAES128)

	_, err = ecdhNegotiatedAssertion(t, func(idp *Provider) { idpConfig(idp).KeyWrapMethods = []string{kwAES128} }, nil, method(kwAES256))
	assert.ErrorContains(t, err, "lists no key wrap algorithm")

	_, err = ecdhNegotiatedAssertion(t, func(idp *Provider) { idpConfig(idp).KeyWrapMethods = []string{kwTripleDES} }, nil)
	assert.ErrorContains(t, err, "samlidp.Config.KeyWrapMethods")

	encryptedData, err = ecdhNegotiatedAssertion(t, func(idp *Provider) {
		idpConfig(idp).KeyTransportMethods = []string{rsaOAEP11}
		idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA512}
	}, nil)
	require.NoError(t, err)
	checkECDHNegotiated(t, encryptedData, aes128GCM, kwAES256)

	encryptedData, err = ecdhNegotiatedAssertion(t, func(idp *Provider) { idpConfig(idp).ContentEncryptionMethods = []string{aes256CBC} }, nil)
	require.NoError(t, err)
	checkECDHNegotiated(t, encryptedData, aes256CBC, kwAES256)
}

func TestIssuanceChoosesECDH(t *testing.T) {
	encryptedData, err := ecdhNegotiatedAssertion(t, nil,
		&ServiceProviderIssuance{KeyTransportMethod: ecdhES, KeyWrapMethod: kwAES128, ContentEncryptionMethod: aes256GCM},
		method(kwAES256), method(aes128CBC))
	require.NoError(t, err)
	checkECDHNegotiated(t, encryptedData, aes256GCM, kwAES128)

	encryptedData, err = ecdhNegotiatedAssertion(t, nil, &ServiceProviderIssuance{KeyWrapMethod: kwAES192}, method(rsaOAEP), method(ecdhES))
	require.NoError(t, err)
	checkECDHNegotiated(t, encryptedData, aes128GCM, kwAES192)

	_, err = ecdhNegotiatedAssertion(t, nil, &ServiceProviderIssuance{KeyTransportMethod: rsaOAEP})
	assert.ErrorContains(t, err, "can't encrypt to an elliptic curve key")

	test := NewIdentityProviderTest(t, applyKey)
	issuanceFor(test, ServiceProviderIssuance{KeyTransportMethod: ecdhES})

	req := issuanceAssertion(t, test, &saml.Session{ID: "f00d", NameID: "alice"})
	assert.ErrorContains(t, req.MakeAssertionEl(), "needs an elliptic curve key")
	assert.Nil(t, req.assertionEl)

	issuanceFor(test, ServiceProviderIssuance{KeyWrapMethod: kwAES128})

	req = issuanceAssertion(t, test, &saml.Session{ID: "f00d", NameID: "alice"})
	require.NoError(t, req.MakeAssertionEl())
	assert.Equal(t, req.assertionEl.Tag, "EncryptedAssertion")
	assert.Nil(t, req.assertionEl.FindElement("./EncryptedData/KeyInfo/EncryptedKey/KeyInfo/AgreementMethod"))
}

func TestElementEncrypterECDH(t *testing.T) {
	key, cert := ecdhKey()

	policy, err := (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}).encryptionPolicy(context.Background())
	require.NoError(t, err)

	encrypter, err := policy.EncrypterFor(nil, samlcore.EncryptionChoice{}, cert.PublicKey)
	require.NoError(t, err)

	e := &samlcore.ElementEncrypter{Certificate: cert, PublicKey: cert.PublicKey, Encrypter: encrypter, Recipient: "https://sp.example.com/saml2/metadata"}

	encryptedID, err := e.EncryptNameID(&testEncryptedNameID)
	require.NoError(t, err)

	plaintext, err := xmlenc.Decrypt(key, encryptedID.FindElement("./EncryptedData"))
	require.NoError(t, err)
	assert.Contains(t, string(plaintext), ">p-1234</saml:NameID>")
}

func TestXMLSec1DecryptsECDHAssertion(t *testing.T) {
	xmlsec1, err := exec.LookPath("xmlsec1")
	if err != nil {
		t.Skip("xmlsec1 is not installed")
	}

	key, cert := ecdhKey()

	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	dir := t.TempDir()
	keyPath, certPath := filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem")
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o600))

	encryptedData, err := ecdhNegotiatedAssertion(t, nil, nil)
	require.NoError(t, err)

	doc := etree.NewDocument()
	doc.SetRoot(encryptedData)

	path := filepath.Join(dir, "encrypted.xml")
	require.NoError(t, doc.WriteToFile(path))

	out, err := exec.Command(xmlsec1, "--decrypt", "--enabled-key-data", "agreement-method,enc-key,key-value,key-name,ec,x509",
		"--max-encrypted-key-level", "3", "--lax-key-search", "--privkey-pem", keyPath+","+certPath, path).CombinedOutput()
	require.NoError(t, err, "xmlsec1: %s", out)
	assert.Contains(t, string(out), sessionFor)
	assert.False(t, strings.Contains(string(out), "EncryptedData"))
}

func ecdhNegotiatedAssertion(t *testing.T, configure func(*Provider), issuance *ServiceProviderIssuance, methods ...saml.EncryptionMethod) (*etree.Element, error) {
	t.Helper()

	_, cert := ecdhKey()

	test := NewIdentityProviderTest(t, applyKey)
	if configure != nil {
		configure(&test.IDP)
	}

	if issuance != nil {
		issuanceFor(test, *issuance)
	}

	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: sessionFor, NameIDFormat: string(saml.EmailAddressNameIDFormat)}))

	descriptor := saml.KeyDescriptor{Use: "encryption", EncryptionMethods: methods}
	descriptor.KeyInfo.X509Data.X509Certificates = []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(cert.Raw)}}

	req.spSSODescriptor.KeyDescriptors = []saml.KeyDescriptor{descriptor}
	if err := req.MakeAssertionEl(); err != nil {
		assert.True(t, req.assertionEl == nil, "no assertion may be sent when negotiation fails")

		return nil, err
	}

	assert.Equal(t, "EncryptedAssertion", req.assertionEl.Tag)

	encryptedData := req.assertionEl.FindElement("./EncryptedData")
	require.NotNil(t, encryptedData)

	return encryptedData, nil
}

func checkECDHNegotiated(t *testing.T, encryptedData *etree.Element, content, keyWrap string) {
	t.Helper()

	assert.Equal(t, encryptedData.FindElement("./EncryptionMethod").SelectAttrValue("Algorithm", ""), content)

	encryptedKey := encryptedData.FindElement("./KeyInfo/EncryptedKey")
	require.NotNil(t, encryptedKey)
	assert.Equal(t, encryptedKey.FindElement("./EncryptionMethod").SelectAttrValue("Algorithm", ""), keyWrap)
	assert.True(t, encryptedKey.SelectAttr("Recipient") == nil, "the assertion is not encrypted to a named recipient")

	agreement := encryptedKey.FindElement("./KeyInfo/AgreementMethod")
	require.NotNil(t, agreement)
	assert.Equal(t, agreement.SelectAttrValue("Algorithm", ""), ecdhES)
	assert.Equal(t, agreement.FindElement("./KeyDerivationMethod/ConcatKDFParams/DigestMethod").SelectAttrValue("Algorithm", ""), digestSHA256)

	key, _ := ecdhKey()

	plaintext, err := xmlenc.Decrypt(key, encryptedData)
	require.NoError(t, err)
	assert.True(t, strings.Contains(string(plaintext), sessionFor))
}
