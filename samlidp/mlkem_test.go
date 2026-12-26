package samlidp

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/xmlenc"
)

func TestIDPEncryptsToRegisteredMLKEMKey(t *testing.T) {
	key768, err := mlkem.GenerateKey768()
	require.NoError(t, err)

	key1024, err := mlkem.GenerateKey1024()
	require.NoError(t, err)

	rsaDescriptor := keyValueTestRSADescriptor(t)

	testCases := []struct {
		name    string
		haveKey crypto.Decapsulator
		haveArc int
		haveURI string
	}{
		{"MLKEM768", key768, 2, xmlenc.MLKEM768Algorithm},
		{"MLKEM1024", key1024, 3, xmlenc.MLKEM1024Algorithm},
	}

	for _, tc := range testCases {
		spki := mlkemSPKI(t, tc.haveArc, tc.haveKey.Encapsulator().Bytes())

		testCases := []struct {
			name string
			have []saml.KeyDescriptor
		}{
			{name: "Alone", have: []saml.KeyDescriptor{mlkemDescriptor(spki)}},
			{name: "WithItsAlgorithms", have: []saml.KeyDescriptor{mlkemDescriptor(spki, tc.haveURI, aes256GCMAlgorithm)}},
			{name: "AfterAnRSAKey", have: []saml.KeyDescriptor{rsaDescriptor, mlkemDescriptor(spki)}},
			{name: "BeforeAnRSAKey", have: []saml.KeyDescriptor{mlkemDescriptor(spki), rsaDescriptor}},
			{name: "AfterAnUnknownKey", have: []saml.KeyDescriptor{mlkemDescriptor(mlkemSPKI(t, 1, make([]byte, 800))), mlkemDescriptor(spki)}},
		}

		for _, sub := range testCases {
			t.Run(tc.name+"/"+sub.name, func(t *testing.T) {
				req, err := mlkemAssertion(t, nil, nil, sub.have...)
				require.NoError(t, err)
				assert.Equal(t, tc.haveURI, keyAlgorithm(t, req))
				assert.Contains(t, mlkemDecrypt(t, tc.haveKey, req.assertionEl.FindElement("./EncryptedData")), sessionFor)
			})
		}
	}
}

func TestIDPUsesOtherKeyOnlyWhenMLKEMIsNotAllowed(t *testing.T) {
	key, err := mlkem.GenerateKey768()
	require.NoError(t, err)

	descriptor := mlkemDescriptor(mlkemSPKI(t, 2, key.EncapsulationKey().Bytes()))

	testCases := []struct {
		name          string
		haveConfigure func(*Config)
		haveIssuance  *ServiceProviderIssuance
		expected      string
	}{
		{name: "KeyTransportsWithoutMLKEM", haveConfigure: func(c *Config) { c.KeyTransportMethods = []string{samlcore.AlgorithmRSAOAEPMGF1P} }, expected: samlcore.AlgorithmRSAOAEPMGF1P},
		{name: "KeyTransportsWithTheOtherSize", haveConfigure: func(c *Config) {
			c.KeyTransportMethods = []string{samlcore.AlgorithmRSAOAEPMGF1P, xmlenc.MLKEM1024Algorithm}
		}, expected: samlcore.AlgorithmRSAOAEPMGF1P},
		{name: "KeyTransportsWithMLKEM", haveConfigure: func(c *Config) {
			c.KeyTransportMethods = []string{samlcore.AlgorithmRSAOAEPMGF1P, xmlenc.MLKEM768Algorithm}
		}, expected: xmlenc.MLKEM768Algorithm},
		{name: "ContentEncryptionWithoutAES256GCM", haveConfigure: func(c *Config) { c.ContentEncryptionMethods = []string{aes128GCM} }, expected: samlcore.AlgorithmRSAOAEPMGF1P},
		{name: "IssuanceWithRSA", haveIssuance: &ServiceProviderIssuance{KeyTransportMethod: samlcore.AlgorithmRSAOAEP2009}, expected: samlcore.AlgorithmRSAOAEP2009},
		{name: "IssuanceWithAnotherContentEncryption", haveIssuance: &ServiceProviderIssuance{ContentEncryptionMethod: aes128GCM}, expected: samlcore.AlgorithmRSAOAEPMGF1P},
		{name: "IssuanceWithMLKEM", haveIssuance: &ServiceProviderIssuance{KeyTransportMethod: xmlenc.MLKEM768Algorithm}, expected: xmlenc.MLKEM768Algorithm},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := mlkemAssertion(t, tc.haveConfigure, tc.haveIssuance, descriptor, keyValueTestRSADescriptor(t))
			require.NoError(t, err)
			assert.Equal(t, tc.expected, keyAlgorithm(t, req))

			if tc.expected != xmlenc.MLKEM768Algorithm {
				_, err = mlkemAssertion(t, tc.haveConfigure, tc.haveIssuance, descriptor)
				assert.ErrorContains(t, err, "no usable key")
			}
		})
	}
}

func TestIDPMLKEMFailsClosed(t *testing.T) {
	key, err := mlkem.GenerateKey768()
	require.NoError(t, err)

	raw := key.EncapsulationKey().Bytes()
	spki := mlkemSPKI(t, 2, raw)

	// A coefficient that is not reduced modulo q, which FIPS 203 §7.2 has the sender refuse.
	unreduced := append([]byte{0xff, 0xff, 0xff}, raw[3:]...)
	rsaDescriptor := keyValueTestRSADescriptor(t)

	testCases := []struct {
		name            string
		haveIssuance    *ServiceProviderIssuance
		haveDescriptors []saml.KeyDescriptor
		expected        string
	}{
		{name: "MLKEM512", haveDescriptors: []saml.KeyDescriptor{mlkemDescriptor(mlkemSPKI(t, 1, make([]byte, 800)))}, expected: "no usable key"},
		{name: "NotBase64", haveDescriptors: []saml.KeyDescriptor{mlkemDescriptor("!!!")}, expected: "cannot decode DEREncodedKeyValue"},
		{name: "ShortKey", haveDescriptors: []saml.KeyDescriptor{mlkemDescriptor(mlkemSPKI(t, 2, raw[1:]))}, expected: "cannot parse ML-KEM"},
		{name: "KeyOfTheOtherSize", haveDescriptors: []saml.KeyDescriptor{mlkemDescriptor(mlkemSPKI(t, 3, raw))}, expected: "cannot parse ML-KEM"},
		{name: "UnreducedKeyBeforeAnRSAKey", haveDescriptors: []saml.KeyDescriptor{mlkemDescriptor(mlkemSPKI(t, 2, unreduced)), rsaDescriptor}, expected: "cannot parse ML-KEM"},
		{name: "UnreducedKeyAfterAnRSAKey", haveDescriptors: []saml.KeyDescriptor{rsaDescriptor, mlkemDescriptor(mlkemSPKI(t, 2, unreduced))}, expected: "cannot parse ML-KEM"},
		{name: "ListsOnlyRSA", haveDescriptors: []saml.KeyDescriptor{mlkemDescriptor(spki, samlcore.AlgorithmRSAOAEPMGF1P)}, expected: "doesn't list"},
		{name: "ListsOnlyAES128GCM", haveDescriptors: []saml.KeyDescriptor{mlkemDescriptor(spki, xmlenc.MLKEM768Algorithm, aes128GCM)}, expected: "doesn't list"},
		{name: "IssuanceWithMLKEMForAnRSAKey", haveIssuance: &ServiceProviderIssuance{KeyTransportMethod: xmlenc.MLKEM768Algorithm}, haveDescriptors: []saml.KeyDescriptor{rsaDescriptor}, expected: "needs an ML-KEM key"},
		{name: "NotBase64BeforeAnRSAKey", haveDescriptors: []saml.KeyDescriptor{mlkemDescriptor("!!!"), rsaDescriptor}, expected: "cannot decode DEREncodedKeyValue"},
		{name: "NotBase64AfterAnRSAKey", haveDescriptors: []saml.KeyDescriptor{rsaDescriptor, mlkemDescriptor("!!!")}, expected: "cannot decode DEREncodedKeyValue"},
		{name: "TruncatedBeforeAnRSAKey", haveDescriptors: []saml.KeyDescriptor{mlkemDescriptor(spki[:len(spki)/8*4]), rsaDescriptor}, expected: "cannot parse SubjectPublicKeyInfo"},
		{name: "TruncatedAfterAnRSAKey", haveDescriptors: []saml.KeyDescriptor{rsaDescriptor, mlkemDescriptor(spki[:len(spki)/8*4])}, expected: "cannot parse SubjectPublicKeyInfo"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := mlkemAssertion(t, nil, tc.haveIssuance, tc.haveDescriptors...)
			assert.ErrorContains(t, err, tc.expected)
		})
	}
}

func TestIDPPassesOverDEREncodedKeyValueOfOtherKey(t *testing.T) {
	ed25519Key, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	other, err := x509.MarshalPKIXPublicKey(ed25519Key)
	require.NoError(t, err)

	rsaDescriptor := keyValueTestRSADescriptor(t)

	testCases := []struct {
		name string
		have string
	}{
		{name: "MLKEM512", have: mlkemSPKI(t, 1, make([]byte, 800))},
		{name: "Ed25519", have: base64.StdEncoding.EncodeToString(other)},
		{name: "Empty", have: ""},
		{name: "Whitespace", have: " \n"},
	}

	for _, group := range testCases {
		testCases := []struct {
			name string
			have []saml.KeyDescriptor
		}{
			{name: "Before", have: []saml.KeyDescriptor{mlkemDescriptor(group.have), rsaDescriptor}},
			{name: "After", have: []saml.KeyDescriptor{rsaDescriptor, mlkemDescriptor(group.have)}},
		}

		for _, tc := range testCases {
			t.Run(group.name+"/"+tc.name+"AnRSAKey", func(t *testing.T) {
				req, err := mlkemAssertion(t, nil, nil, tc.have...)
				require.NoError(t, err)
				assert.Equal(t, samlcore.AlgorithmRSAOAEPMGF1P, keyAlgorithm(t, req))
			})
		}
	}
}

func TestIDPPolicyErrorIsNotTakenForNoEncryptionKey(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)

	idpConfig(&test.IDP).IssuancePolicy = notExistIssuancePolicy{}

	_, err = req.elementEncrypter()
	require.Error(t, err)
	assert.NotErrorIs(t, err, os.ErrNotExist)
}

func TestIDPMLKEMConfigurationNeedsRSA(t *testing.T) {
	_, err := (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, KeyTransportMethods: []string{xmlenc.MLKEM768Algorithm}}}).encryptionPolicy(context.Background())
	assert.ErrorContains(t, err, "no algorithm for an RSA key")
}

func TestMLKEMCertificate(t *testing.T) {
	buf, err := os.ReadFile(golden.Path("keys/sp_mlkem_768_cert.pem"))
	require.NoError(t, err)

	block, _ := pem.Decode(buf)
	require.NotNil(t, block)

	descriptor := saml.KeyDescriptor{Use: "encryption"}
	descriptor.KeyInfo.X509Data.X509Certificates = []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(block.Bytes)}}

	key, ok, err := keyDescriptorEncryptionKey(&descriptor)
	require.NoError(t, err)
	require.True(t, ok)
	assert.NotNil(t, key.Certificate)
	assert.IsType(t, (*mlkem.EncapsulationKey768)(nil), key.PublicKey)

	enforcer := DefaultEncryptionKeyEnforcer{IgnoreValidityPeriod: true}
	assert.NoError(t, enforcer.EnforceEncryptionKey(context.Background(), nil, key))

	key.Certificate.KeyUsage = x509.KeyUsageKeyAgreement
	assert.ErrorContains(t, enforcer.EnforceEncryptionKey(context.Background(), nil, key), "keyEncipherment")
	assert.NoError(t, DefaultEncryptionKeyEnforcer{IgnoreValidityPeriod: true, IgnoreKeyUsage: true}.EnforceEncryptionKey(context.Background(), nil, key))

	req, err := mlkemAssertion(t, func(c *Config) { c.EncryptionKeyEnforcer = enforcer }, nil, descriptor)
	require.NoError(t, err)
	assert.Equal(t, xmlenc.MLKEM768Algorithm, keyAlgorithm(t, req))
}

func mlkemSPKI(t *testing.T, arc int, raw []byte) string {
	t.Helper()

	der, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{
		pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, arc}},
		asn1.BitString{Bytes: raw, BitLength: 8 * len(raw)},
	})
	require.NoError(t, err)

	return base64.StdEncoding.EncodeToString(der)
}

func mlkemDescriptor(spki string, methods ...string) saml.KeyDescriptor {
	descriptor := saml.KeyDescriptor{Use: "encryption", KeyInfo: saml.KeyInfo{DEREncodedKeyValues: []string{spki}}}
	for _, method := range methods {
		descriptor.EncryptionMethods = append(descriptor.EncryptionMethods, saml.EncryptionMethod{Algorithm: method})
	}

	return descriptor
}

func mlkemAssertion(t *testing.T, configure func(*Config), issuance *ServiceProviderIssuance, descriptors ...saml.KeyDescriptor) (*AuthnRequest, error) {
	t.Helper()

	test := NewIdentityProviderTest(t, applyKey)
	if configure != nil {
		configure(idpConfig(&test.IDP))
	}

	if issuance != nil {
		issuanceFor(test, *issuance)
	}

	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: sessionFor, NameIDFormat: string(saml.EmailAddressNameIDFormat)}))

	req.spSSODescriptor.KeyDescriptors = descriptors

	err = req.MakeAssertionEl()
	if err != nil {
		assert.Nil(t, req.assertionEl, "no assertion may be sent, least of all in plaintext")
	}

	return req, err
}

func keyAlgorithm(t *testing.T, req *AuthnRequest) string {
	t.Helper()

	require.Equal(t, "EncryptedAssertion", req.assertionEl.Tag)

	return req.assertionEl.FindElement("./EncryptedData/KeyInfo/EncryptedKey/EncryptionMethod").SelectAttrValue("Algorithm", "")
}

func mlkemDecrypt(t *testing.T, key crypto.Decapsulator, encryptedDataEl *etree.Element) string {
	t.Helper()

	encryptedDataEl = encryptedDataEl.Copy()
	keyInfoEl := encryptedDataEl.FindElement("./KeyInfo")

	ciphertext, err := base64.StdEncoding.DecodeString(keyInfoEl.FindElement("./EncryptedKey/CipherData/CipherValue").Text())
	require.NoError(t, err)

	info, err := base64.StdEncoding.DecodeString(keyInfoEl.FindElement(".//HKDFParams/Info").Text())
	require.NoError(t, err)

	shared, err := key.Decapsulate(ciphertext)
	require.NoError(t, err)

	contentKey, err := hkdf.Key(sha512.New384, shared, nil, string(info), 32)
	require.NoError(t, err)

	encryptedDataEl.RemoveChild(keyInfoEl)

	plaintext, err := xmlenc.AES256GCM.Decrypt(contentKey, encryptedDataEl)
	require.NoError(t, err)

	return string(plaintext)
}

type notExistIssuancePolicy struct{}

func (notExistIssuancePolicy) Issuance(context.Context, IssuanceRequest) (Issuance, error) {
	return Issuance{}, fmt.Errorf("no policy: %w", os.ErrNotExist)
}

func keyValueTestRSADescriptor(t *testing.T) saml.KeyDescriptor {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	return saml.KeyDescriptor{Use: "encryption", KeyInfo: saml.KeyInfo{KeyValues: []saml.KeyValue{saml.NewRSAKeyValue(&key.PublicKey)}}}
}
