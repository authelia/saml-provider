package saml

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
)

func TestSPVerifiesIDPSignatureInRawECDSAEncoding(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "idp"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	test := NewIdentityProviderTest(t)
	test.Config().Key = nil
	test.Config().Signer = key
	test.Config().Certificate = cert
	test.Config().SignatureMethod = dsig.ECDSASHA384SignatureMethod

	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &Session{ID: "f00d", NameID: "alice"}))
	require.NoError(t, req.MakeResponse())

	doc := etree.NewDocument()
	doc.SetRoot(req.ResponseEl)
	serialized, err := doc.WriteToBytes()
	require.NoError(t, err)

	parsed := etree.NewDocument()
	require.NoError(t, parsed.ReadFromBytes(serialized))

	value, err := base64.StdEncoding.DecodeString(parsed.Root().FindElement("./Signature/SignatureValue").Text())
	require.NoError(t, err)
	assert.Len(t, value, 96)

	testNow = time.Now

	sp := ServiceProvider{Clock: testClock{}, IDPMetadata: test.IDP.Metadata(context.Background())}
	assert.NoError(t, sp.validateSignature(parsed.Root()))
}

func TestIDPSignsWithECDSAByDefaultForCurve(t *testing.T) {
	for _, tc := range ecdsaTestCurves {
		t.Run(tc.name, func(t *testing.T) {
			key, cert := newECDSATestKey(t, tc.curve)

			for name, apply := range map[string]func(test *IdentityProviderTest){
				"key":           func(test *IdentityProviderTest) { test.Config().Key = key },
				"signer":        func(test *IdentityProviderTest) { test.Config().Signer = key },
				"opaque signer": func(test *IdentityProviderTest) { test.Config().Signer = opaqueSigner{key} },
			} {
				t.Run(name, func(t *testing.T) {
					test := NewIdentityProviderTest(t)
					test.Config().Key = nil
					test.Config().Signer = nil
					test.Config().Certificate = cert
					apply(test)
					signature, _ := interopSignatureMethod(t, test)
					assert.Equal(t, tc.method, signature)
				})
			}
		})
	}
}

func TestIDPRejectsSignatureMethodForOtherKeyType(t *testing.T) {
	key, cert := newECDSATestKey(t, elliptic.P256())
	test := NewIdentityProviderTest(t)
	test.Config().Key = key
	test.Config().Signer = nil
	test.Config().Certificate = cert
	test.Config().SignatureMethod = dsig.RSASHA256SignatureMethod
	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &Session{ID: "f00d", NameID: "alice"}))
	assert.ErrorContains(t, req.MakeResponse(), "incompatible")
}

func TestIDPRejectsKeyWhichCannotSign(t *testing.T) {
	test := NewIdentityProviderTest(t)
	test.Config().Key = "not a key"
	test.Config().Signer = nil
	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &Session{ID: "f00d", NameID: "alice"}))
	assert.ErrorContains(t, req.MakeResponse(), "crypto.Signer")
}

func TestIDPRejectsECDSAKeyShorterThan256Bits(t *testing.T) {
	key, cert := newECDSATestKey(t, elliptic.P224())

	for name, apply := range map[string]func(test *IdentityProviderTest){
		"key":           func(test *IdentityProviderTest) { test.Config().Key = key },
		"opaque signer": func(test *IdentityProviderTest) { test.Config().Signer = opaqueSigner{key} },
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t)
			test.Config().Key = nil
			test.Config().Signer = nil
			test.Config().Certificate = cert
			apply(test)

			req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
			require.NoError(t, err)
			require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &Session{ID: "f00d", NameID: "alice"}))
			assert.ErrorContains(t, req.MakeResponse(), "shorter than 256 bits")

			_, err = test.IDP.SignedMetadata(context.Background())
			assert.ErrorContains(t, err, "shorter than 256 bits")

			w := httptest.NewRecorder()
			test.IDP.ServeMetadata(w, httptest.NewRequest(http.MethodGet, test.Config().MetadataURL.String(), nil))
			assert.Equal(t, w.Code, http.StatusInternalServerError)
		})
	}
}

func TestIDPMetadataOmitsEncryptionForECDSACertificate(t *testing.T) {
	_, cert := newECDSATestKey(t, elliptic.P256())
	test := NewIdentityProviderTest(t)
	test.Config().Certificate = cert
	descriptors := test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors
	assert.Equal(t, []string{"signing"}, keyDescriptorUses(descriptors))
}

func TestIDPMetadataAdvertisesEncryptionForRSACertificate(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	descriptors := test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors
	assert.Equal(t, []string{"signing", "encryption"}, keyDescriptorUses(descriptors))
}

func TestIDPMetadataOmitsEncryptionWithoutDecryptionKey(t *testing.T) {
	for name, opts := range map[string][]idpTestOpts{"no key": nil, "signer": {applySigner}} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, opts...)
			descriptors := test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors
			assert.Equal(t, []string{"signing"}, keyDescriptorUses(descriptors))
		})
	}
}

func TestIDPMetadataListsTheEncryptionMethodsItAccepts(t *testing.T) {
	algorithms := func(test *IdentityProviderTest) []EncryptionMethod {
		return test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors[1].EncryptionMethods
	}

	t.Run("defaults put gcm first", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		assert.Equal(t, []EncryptionMethod{
			method(aes128GCM), method(aes192GCM), method(aes256GCM),
			method(aes128CBC), method(aes192CBC), method(aes256CBC),
			method(rsaOAEP), method(rsaOAEP11),
		}, algorithms(test))
	})

	t.Run("restricted", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().ContentEncryptionMethods = []string{aes256CBC, aes256GCM}
		test.Config().KeyTransportMethods = []string{rsaOAEP11}
		test.Config().KeyTransportDigestMethods = []string{digestSHA256, digestSHA512}
		assert.Equal(t, []EncryptionMethod{
			method(aes256GCM), method(aes256CBC), oaepMethod(rsaOAEP11, digestSHA256, mgf1SHA256),
		}, algorithms(test))
	})

	t.Run("misconfigured", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().ContentEncryptionMethods = []string{tripleDES}
		assert.Equal(t, []string{"signing"}, keyDescriptorUses(test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors))
	})
}

func TestSPAcceptsDERSignatureOnlyWithSignatureVerifier(t *testing.T) {
	key, cert := newECDSATestKey(t, elliptic.P256())
	test := NewIdentityProviderTest(t)
	test.Config().Key = key
	test.Config().Signer = nil
	test.Config().Certificate = cert
	test.Config().SignatureMethod = dsig.ECDSASHA256SignatureMethod
	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &Session{ID: "f00d", NameID: "alice"}))
	require.NoError(t, req.MakeResponse())

	doc := etree.NewDocument()
	doc.SetRoot(req.ResponseEl)
	serialized, err := doc.WriteToBytes()
	require.NoError(t, err)

	parsed := etree.NewDocument()
	require.NoError(t, parsed.ReadFromBytes(serialized))

	value := parsed.Root().FindElement("./Signature/SignatureValue")
	raw, err := base64.StdEncoding.DecodeString(value.Text())
	require.NoError(t, err)
	der, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])})
	require.NoError(t, err)
	value.SetText(base64.StdEncoding.EncodeToString(der))

	testNow = time.Now

	sp := ServiceProvider{Clock: testClock{}, IDPMetadata: test.IDP.Metadata(context.Background())}
	assert.ErrorContains(t, sp.validateSignature(parsed.Root().Copy()), "invalid ECDSA signature length")

	sp.SignatureVerifier = derSignatureVerifier{}
	assert.NoError(t, sp.validateSignature(parsed.Root().Copy()))
}

type derSignatureVerifier struct{}

func (derSignatureVerifier) VerifySignature(validationContext *ValidationContext, el *etree.Element) error {
	certificates, err := validationContext.CertificateStore.Certificates()
	if err != nil {
		return err
	}

	public := certificates[0].PublicKey.(*ecdsa.PublicKey)
	size := (public.Params().N.BitLen() + 7) / 8

	value := el.FindElement("./Signature/SignatureValue")

	der, err := base64.StdEncoding.DecodeString(value.Text())
	if err != nil {
		return err
	}

	var signature struct{ R, S *big.Int }
	if _, err = asn1.Unmarshal(der, &signature); err != nil {
		return err
	}

	raw := make([]byte, 2*size)
	signature.R.FillBytes(raw[:size])
	signature.S.FillBytes(raw[size:])
	value.SetText(base64.StdEncoding.EncodeToString(raw))

	_, err = validationContext.Validate(el)

	return err
}
