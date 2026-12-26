package saml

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
	"encoding/xml"
	"fmt"
	"os"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/xmlenc"
)

const aes256GCMAlgorithm = "http://www.w3.org/2009/xmlenc11#aes256-gcm"

// mlkemSPKI returns the SubjectPublicKeyInfo of a key with the last arc of its object identifier.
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

func mlkemDescriptor(spki string, methods ...string) KeyDescriptor {
	descriptor := KeyDescriptor{Use: "encryption", KeyInfo: KeyInfo{DEREncodedKeyValues: []string{spki}}}
	for _, method := range methods {
		descriptor.EncryptionMethods = append(descriptor.EncryptionMethods, EncryptionMethod{Algorithm: method})
	}

	return descriptor
}

// mlkemAssertion makes an assertion for a service provider that registered descriptors.
func mlkemAssertion(t *testing.T, configure func(*IdentityProviderConfig), issuance *ServiceProviderIssuance, descriptors ...KeyDescriptor) (*IdpAuthnRequest, error) {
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
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &Session{ID: "f00d", NameID: sessionFor, NameIDFormat: string(EmailAddressNameIDFormat)}))

	req.spSSODescriptor.KeyDescriptors = descriptors

	err = req.MakeAssertionEl()
	if err != nil {
		assert.Nil(t, req.assertionEl, "no assertion may be sent, least of all in plaintext")
	}

	return req, err
}

func keyAlgorithm(t *testing.T, req *IdpAuthnRequest) string {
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

func TestIDPEncryptsToRegisteredMLKEMKey(t *testing.T) {
	key768, err := mlkem.GenerateKey768()
	require.NoError(t, err)

	key1024, err := mlkem.GenerateKey1024()
	require.NoError(t, err)

	rsaDescriptor := keyValueTestRSADescriptor(t)

	for _, tc := range []struct {
		name string
		key  crypto.Decapsulator
		arc  int
		uri  string
	}{
		{"ML-KEM-768", key768, 2, xmlenc.MLKEM768Algorithm},
		{"ML-KEM-1024", key1024, 3, xmlenc.MLKEM1024Algorithm},
	} {
		spki := mlkemSPKI(t, tc.arc, tc.key.Encapsulator().Bytes())

		for name, descriptors := range map[string][]KeyDescriptor{
			"alone":                {mlkemDescriptor(spki)},
			"with its algorithms":  {mlkemDescriptor(spki, tc.uri, aes256GCMAlgorithm)},
			"after an RSA key":     {rsaDescriptor, mlkemDescriptor(spki)},
			"before an RSA key":    {mlkemDescriptor(spki), rsaDescriptor},
			"after an unknown key": {mlkemDescriptor(mlkemSPKI(t, 1, make([]byte, 800))), mlkemDescriptor(spki)},
		} {
			t.Run(tc.name+" "+name, func(t *testing.T) {
				req, err := mlkemAssertion(t, nil, nil, descriptors...)
				require.NoError(t, err)
				assert.Equal(t, tc.uri, keyAlgorithm(t, req))
				assert.Contains(t, mlkemDecrypt(t, tc.key, req.assertionEl.FindElement("./EncryptedData")), sessionFor)
			})
		}
	}
}

func TestIDPUsesOtherKeyOnlyWhenMLKEMIsNotAllowed(t *testing.T) {
	key, err := mlkem.GenerateKey768()
	require.NoError(t, err)

	descriptor := mlkemDescriptor(mlkemSPKI(t, 2, key.EncapsulationKey().Bytes()))

	for _, tc := range []struct {
		name      string
		configure func(*IdentityProviderConfig)
		issuance  *ServiceProviderIssuance
		want      string
	}{
		{name: "key transports without ML-KEM", configure: func(c *IdentityProviderConfig) { c.KeyTransportMethods = []string{algorithmRSAOAEPMGF1P} }, want: algorithmRSAOAEPMGF1P},
		{name: "key transports with the other size", configure: func(c *IdentityProviderConfig) {
			c.KeyTransportMethods = []string{algorithmRSAOAEPMGF1P, xmlenc.MLKEM1024Algorithm}
		}, want: algorithmRSAOAEPMGF1P},
		{name: "key transports with ML-KEM", configure: func(c *IdentityProviderConfig) {
			c.KeyTransportMethods = []string{algorithmRSAOAEPMGF1P, xmlenc.MLKEM768Algorithm}
		}, want: xmlenc.MLKEM768Algorithm},
		{name: "content encryption without AES-256-GCM", configure: func(c *IdentityProviderConfig) { c.ContentEncryptionMethods = []string{aes128GCM} }, want: algorithmRSAOAEPMGF1P},
		{name: "issuance with RSA", issuance: &ServiceProviderIssuance{KeyTransportMethod: algorithmRSAOAEP2009}, want: algorithmRSAOAEP2009},
		{name: "issuance with another content encryption", issuance: &ServiceProviderIssuance{ContentEncryptionMethod: aes128GCM}, want: algorithmRSAOAEPMGF1P},
		{name: "issuance with ML-KEM", issuance: &ServiceProviderIssuance{KeyTransportMethod: xmlenc.MLKEM768Algorithm}, want: xmlenc.MLKEM768Algorithm},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := mlkemAssertion(t, tc.configure, tc.issuance, descriptor, keyValueTestRSADescriptor(t))
			require.NoError(t, err)
			assert.Equal(t, tc.want, keyAlgorithm(t, req))

			if tc.want != xmlenc.MLKEM768Algorithm {
				_, err = mlkemAssertion(t, tc.configure, tc.issuance, descriptor)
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

	for _, tc := range []struct {
		name        string
		issuance    *ServiceProviderIssuance
		descriptors []KeyDescriptor
		err         string
	}{
		{name: "ML-KEM-512", descriptors: []KeyDescriptor{mlkemDescriptor(mlkemSPKI(t, 1, make([]byte, 800)))}, err: "no usable key"},
		{name: "not base64", descriptors: []KeyDescriptor{mlkemDescriptor("!!!")}, err: "cannot decode DEREncodedKeyValue"},
		{name: "short key", descriptors: []KeyDescriptor{mlkemDescriptor(mlkemSPKI(t, 2, raw[1:]))}, err: "cannot parse ML-KEM"},
		{name: "key of the other size", descriptors: []KeyDescriptor{mlkemDescriptor(mlkemSPKI(t, 3, raw))}, err: "cannot parse ML-KEM"},
		{name: "unreduced key before an RSA key", descriptors: []KeyDescriptor{mlkemDescriptor(mlkemSPKI(t, 2, unreduced)), rsaDescriptor}, err: "cannot parse ML-KEM"},
		{name: "unreduced key after an RSA key", descriptors: []KeyDescriptor{rsaDescriptor, mlkemDescriptor(mlkemSPKI(t, 2, unreduced))}, err: "cannot parse ML-KEM"},
		{name: "lists only RSA", descriptors: []KeyDescriptor{mlkemDescriptor(spki, algorithmRSAOAEPMGF1P)}, err: "doesn't list"},
		{name: "lists only AES-128-GCM", descriptors: []KeyDescriptor{mlkemDescriptor(spki, xmlenc.MLKEM768Algorithm, aes128GCM)}, err: "doesn't list"},
		{name: "issuance with ML-KEM for an RSA key", issuance: &ServiceProviderIssuance{KeyTransportMethod: xmlenc.MLKEM768Algorithm}, descriptors: []KeyDescriptor{rsaDescriptor}, err: "needs an ML-KEM key"},
		{name: "not base64 before an RSA key", descriptors: []KeyDescriptor{mlkemDescriptor("!!!"), rsaDescriptor}, err: "cannot decode DEREncodedKeyValue"},
		{name: "not base64 after an RSA key", descriptors: []KeyDescriptor{rsaDescriptor, mlkemDescriptor("!!!")}, err: "cannot decode DEREncodedKeyValue"},
		{name: "truncated before an RSA key", descriptors: []KeyDescriptor{mlkemDescriptor(spki[:len(spki)/8*4]), rsaDescriptor}, err: "cannot parse SubjectPublicKeyInfo"},
		{name: "truncated after an RSA key", descriptors: []KeyDescriptor{rsaDescriptor, mlkemDescriptor(spki[:len(spki)/8*4])}, err: "cannot parse SubjectPublicKeyInfo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := mlkemAssertion(t, nil, tc.issuance, tc.descriptors...)
			assert.ErrorContains(t, err, tc.err)
		})
	}
}

// A key of another type is of no use to the identity provider but not broken, and neither stops a login.
func TestIDPPassesOverDEREncodedKeyValueOfOtherKey(t *testing.T) {
	ed25519Key, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	other, err := x509.MarshalPKIXPublicKey(ed25519Key)
	require.NoError(t, err)

	rsaDescriptor := keyValueTestRSADescriptor(t)

	for name, value := range map[string]string{
		"ML-KEM-512": mlkemSPKI(t, 1, make([]byte, 800)),
		"Ed25519":    base64.StdEncoding.EncodeToString(other),
		"empty":      "",
		"whitespace": " \n",
	} {
		for order, descriptors := range map[string][]KeyDescriptor{
			"before": {mlkemDescriptor(value), rsaDescriptor},
			"after":  {rsaDescriptor, mlkemDescriptor(value)},
		} {
			t.Run(name+" "+order+" an RSA key", func(t *testing.T) {
				req, err := mlkemAssertion(t, nil, nil, descriptors...)
				require.NoError(t, err)
				assert.Equal(t, algorithmRSAOAEPMGF1P, keyAlgorithm(t, req))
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

type notExistIssuancePolicy struct{}

func (notExistIssuancePolicy) Issuance(context.Context, IssuanceRequest) (Issuance, error) {
	return Issuance{}, fmt.Errorf("no policy: %w", os.ErrNotExist)
}

func TestIDPMLKEMConfigurationNeedsRSA(t *testing.T) {
	_, err := (&IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}, KeyTransportMethods: []string{xmlenc.MLKEM768Algorithm}}}).encryptionPolicy(context.Background())
	assert.ErrorContains(t, err, "no algorithm for an RSA key")
}

func TestMLKEMCertificate(t *testing.T) {
	// Made by OpenSSL 4.1.1 with x509 -new -force_pubkey, with keyEncipherment as its key usage.
	buf, err := os.ReadFile(golden.Path("mlkem_768_sp_cert.pem"))
	require.NoError(t, err)

	block, _ := pem.Decode(buf)
	require.NotNil(t, block)

	descriptor := KeyDescriptor{Use: "encryption"}
	descriptor.KeyInfo.X509Data.X509Certificates = []X509Certificate{{Data: base64.StdEncoding.EncodeToString(block.Bytes)}}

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

	req, err := mlkemAssertion(t, func(c *IdentityProviderConfig) { c.EncryptionKeyEnforcer = enforcer }, nil, descriptor)
	require.NoError(t, err)
	assert.Equal(t, xmlenc.MLKEM768Algorithm, keyAlgorithm(t, req))
}

func TestDEREncodedKeyValueRoundTrip(t *testing.T) {
	buf, err := xml.Marshal(KeyInfo{DEREncodedKeyValues: []string{"AAAA"}})
	require.NoError(t, err)
	assert.Equal(t, `<KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><DEREncodedKeyValue xmlns="http://www.w3.org/2009/xmldsig11#">AAAA</DEREncodedKeyValue></KeyInfo>`, string(buf))

	var keyInfo KeyInfo
	require.NoError(t, xml.Unmarshal(buf, &keyInfo))
	assert.Equal(t, []string{"AAAA"}, keyInfo.DEREncodedKeyValues)
}

// keyValueTestRSADescriptor returns the descriptor of an RSA key of 2048 bits.
func keyValueTestRSADescriptor(t *testing.T) KeyDescriptor {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	return KeyDescriptor{Use: "encryption", KeyInfo: KeyInfo{KeyValues: []KeyValue{NewRSAKeyValue(&key.PublicKey)}}}
}
