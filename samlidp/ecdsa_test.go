// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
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

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/testcert"
	"authelia.com/provider/saml/samlsp"
)

func TestSPVerifiesIDPSignatureInRawECDSAEncoding(t *testing.T) {
	key := testcert.ECDSA(t, elliptic.P384())
	cert := testcert.New(t, key, testcert.CommonName("idp"))

	test := NewIdentityProviderTest(t)
	test.Config().SigningKeys[0].Signer = key
	test.Config().SigningKeys[0].Certificate = cert
	test.Config().SigningKeys[0].SignatureMethods = []string{dsig.ECDSASHA384SignatureMethod}

	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: "alice"}))
	require.NoError(t, req.MakeResponse())

	doc := etree.NewDocument()
	doc.SetRoot(req.responseEl)
	serialized, err := doc.WriteToBytes()
	require.NoError(t, err)

	parsed := etree.NewDocument()
	require.NoError(t, parsed.ReadFromBytes(serialized))

	value, err := base64.StdEncoding.DecodeString(parsed.Root().FindElement("./Signature/SignatureValue").Text())
	require.NoError(t, err)
	assert.Len(t, value, 96)

	setTestClock(t, time.Now)

	sp := samlsp.Provider{Store: &samlsp.Store{IDPMetadata: test.IDP.Metadata(context.Background())}, Config: &samlsp.Config{Clock: testClock{}}}
	assert.NoError(t, spValidateSignature(context.Background(), &sp, parsed.Root()))
}

func TestIDPSignsWithECDSAByDefaultForCurve(t *testing.T) {
	for _, tc := range ecdsaTestCurves {
		t.Run(tc.name, func(t *testing.T) {
			key, cert := newECDSATestKey(t, tc.curve)

			testCases := []struct {
				name string
				have func(test *IdentityProviderTest)
			}{
				{name: "Key", have: func(test *IdentityProviderTest) { test.Config().SigningKeys[0].Signer = key }},
				{name: "Signer", have: func(test *IdentityProviderTest) { test.Config().SigningKeys[0].Signer = key }},
				{name: "OpaqueSigner", have: func(test *IdentityProviderTest) { test.Config().SigningKeys[0].Signer = opaqueSigner{key} }},
			}

			for _, sub := range testCases {
				t.Run(sub.name, func(t *testing.T) {
					test := NewIdentityProviderTest(t)
					test.Config().SigningKeys[0].Signer = nil
					test.Config().SigningKeys[0].Certificate = cert
					sub.have(test)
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
	test.Config().SigningKeys[0].Signer = key
	test.Config().SigningKeys[0].Certificate = cert
	test.Config().SigningKeys[0].SignatureMethods = []string{dsig.RSASHA256SignatureMethod}
	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: "alice"}))
	assert.ErrorContains(t, req.MakeResponse(), "is not a signature method of an ECDSA key")
}

func TestIDPRejectsECDSAKeyShorterThan256Bits(t *testing.T) {
	key, cert := newECDSATestKey(t, elliptic.P224())

	testCases := []struct {
		name string
		have func(test *IdentityProviderTest)
	}{
		{name: "Key", have: func(test *IdentityProviderTest) { test.Config().SigningKeys[0].Signer = key }},
		{name: "OpaqueSigner", have: func(test *IdentityProviderTest) { test.Config().SigningKeys[0].Signer = opaqueSigner{key} }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t)
			test.Config().SigningKeys[0].Signer = nil
			test.Config().SigningKeys[0].Certificate = cert
			tc.have(test)

			req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
			require.NoError(t, err)
			require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: "alice"}))
			assert.ErrorContains(t, req.MakeResponse(), "shorter than 256 bits")

			_, err = test.IDP.SignedMetadata(context.Background())
			assert.ErrorContains(t, err, "shorter than 256 bits")

			w := httptest.NewRecorder()
			test.IDP.ServeMetadata(w, httptest.NewRequest(http.MethodGet, test.Config().MetadataURL.String(), nil))
			assert.Equal(t, w.Code, http.StatusInternalServerError)
		})
	}
}

func TestIDPMetadataAdvertisesEncryptionForEncryptionKey(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	descriptors := test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors
	assert.Equal(t, []string{"signing", "encryption"}, keyDescriptorUses(descriptors))
}

func TestIDPMetadataListsTheEncryptionMethodsItAccepts(t *testing.T) {
	algorithms := func(test *IdentityProviderTest) []saml.EncryptionMethod {
		return test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors[1].EncryptionMethods
	}

	t.Run("DefaultsPutGCMFirst", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		assert.Equal(t, []saml.EncryptionMethod{
			method(aes128GCM), method(aes192GCM), method(aes256GCM),
			method(aes128CBC), method(aes192CBC), method(aes256CBC),
			method(rsaOAEP), method(rsaOAEP11),
		}, algorithms(test))
	})

	t.Run("Restricted", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().ContentEncryptionMethods = []string{aes256CBC, aes256GCM}
		test.Config().KeyTransportMethods = []string{rsaOAEP11}
		test.Config().KeyTransportDigestMethods = []string{digestSHA256, digestSHA512}
		assert.Equal(t, []saml.EncryptionMethod{
			method(aes256GCM), method(aes256CBC), oaepMethod(rsaOAEP11, digestSHA256, mgf1SHA256),
		}, algorithms(test))
	})

	t.Run("Misconfigured", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().ContentEncryptionMethods = []string{tripleDES}
		assert.Equal(t, []string{"signing"}, keyDescriptorUses(test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors))
	})
}

func TestSPAcceptsDERSignatureOnlyWhenConfigured(t *testing.T) {
	key, cert := newECDSATestKey(t, elliptic.P256())
	test := NewIdentityProviderTest(t)
	test.Config().SigningKeys[0].Signer = key
	test.Config().SigningKeys[0].Certificate = cert
	test.Config().SigningKeys[0].SignatureMethods = []string{dsig.ECDSASHA256SignatureMethod}
	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: "alice"}))
	require.NoError(t, req.MakeResponse())

	doc := etree.NewDocument()
	doc.SetRoot(req.responseEl)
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

	setTestClock(t, time.Now)

	sp := samlsp.Provider{Store: &samlsp.Store{IDPMetadata: test.IDP.Metadata(context.Background())}, Config: &samlsp.Config{Clock: testClock{}}}
	assert.ErrorContains(t, spValidateSignature(context.Background(), &sp, parsed.Root().Copy()), "invalid ECDSA signature length")

	spConfig(&sp).AcceptDERSignatures = true
	assert.NoError(t, spValidateSignature(context.Background(), &sp, parsed.Root().Copy()))

	spConfig(&sp).AcceptDERSignatures = false
	spConfig(&sp).SignatureVerifier = derSignatureVerifier{}
	assert.NoError(t, spValidateSignature(context.Background(), &sp, parsed.Root().Copy()))
}

type derSignatureVerifier struct{}

func (derSignatureVerifier) VerifySignature(validationContext *samlsp.ValidationContext, el *etree.Element) (*etree.Element, error) {
	certificates, err := validationContext.CertificateStore.Certificates()
	if err != nil {
		return nil, err
	}

	public := certificates[0].PublicKey.(*ecdsa.PublicKey)
	size := (public.Params().N.BitLen() + 7) / 8

	value := el.FindElement("./Signature/SignatureValue")

	der, err := base64.StdEncoding.DecodeString(value.Text())
	if err != nil {
		return nil, err
	}

	var signature struct{ R, S *big.Int }
	if _, err = asn1.Unmarshal(der, &signature); err != nil {
		return nil, err
	}

	raw := make([]byte, 2*size)
	signature.R.FillBytes(raw[:size])
	signature.S.FillBytes(raw[size:])
	value.SetText(base64.StdEncoding.EncodeToString(raw))

	return validationContext.Validate(el)
}
