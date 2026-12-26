// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlenc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/testcert"
)

func TestAESKeyWrapVectors(t *testing.T) {
	testCases := []struct {
		name               string
		wrap               AESKeyWrap
		kek, key, expected string
	}{
		{
			"N128BitKeyWithA128BitKek",
			AES128KW, "000102030405060708090A0B0C0D0E0F", "00112233445566778899AABBCCDDEEFF",
			"1FA68B0A8112B447 AEF34BD8FB5A7B82 9D3E862371D2CFE5",
		},
		{
			"N128BitKeyWithA256BitKek",
			AES256KW, "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "00112233445566778899AABBCCDDEEFF",
			"64E8C3F9CE0F5BA2 63E9777905818A2A 93C8191E7D6E8AE7",
		},
		{
			"N256BitKeyWithA256BitKek",
			AES256KW, "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
			"00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F",
			"28C9F404C4B810F4 CBCCB35CFB87F826 3F5786E2D80ED326 CBC7F0E71A99F43B FB988B9B7A02DD21",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			kek, key, expected := mustHex(t, tc.kek), mustHex(t, tc.key), mustHex(t, tc.expected)

			wrapped, err := tc.wrap.Wrap(kek, key)
			require.NoError(t, err)
			assert.Equal(t, wrapped, expected)

			unwrapped, err := tc.wrap.Unwrap(kek, wrapped)
			require.NoError(t, err)
			assert.Equal(t, unwrapped, key)

			wrapped[len(wrapped)-1] ^= 1
			_, err = tc.wrap.Unwrap(kek, wrapped)
			assert.ErrorContains(t, err, "integrity")
		})
	}
}

func TestAESKeyWrapRefusesBadLengths(t *testing.T) {
	kek := make([]byte, 16)

	_, err := AES128KW.Wrap(kek, make([]byte, 12))
	assert.ErrorContains(t, err, "multiple of 8")

	_, err = AES128KW.Wrap(make([]byte, 32), make([]byte, 16))
	assert.ErrorContains(t, err, "16 bytes")

	_, err = AES128KW.Unwrap(kek, make([]byte, 16))
	assert.ErrorContains(t, err, "at least 24")
}

func TestKDFParamEncoding(t *testing.T) {
	assert.Equal(t, encodeKDFParam(nil), "00")
	assert.Equal(t, encodeKDFParam([]byte{0xD8}), "00D8")

	testCases := []struct {
		name     string
		have     string
		expected []byte
	}{
		{"Empty", "", nil},
		{"Space", " ", nil},
		{"Whitespace", "\t\r\n ", nil},
		{"NoOctets", "00", []byte{}},
		{"Octet", "00d8", []byte{0xD8}},
		{"SurroundingWhitespace", " 00d8\n", []byte{0xD8}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeKDFParam("AlgorithmID", tc.have)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, got)
		})
	}

	_, err := decodeKDFParam("PartyUInfo", "03D8")
	assert.ErrorContains(t, err, "whole number of octets")

	_, err = decodeKDFParam("PartyUInfo", "zz")
	assert.ErrorContains(t, err, "hexBinary")
}

func TestECDHESRoundTrip(t *testing.T) {
	RandReader = rand.Reader

	plaintext := []byte(`<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">alice</saml:NameID>`)

	testCases := []struct {
		name string
		have elliptic.Curve
	}{{name: "P256", have: elliptic.P256()}, {name: "P384", have: elliptic.P384()}, {name: "P521", have: elliptic.P521()}}

	for _, tc := range testCases {
		for _, wrap := range []AESKeyWrap{AES128KW, AES192KW, AES256KW} {
			for _, cipher := range []BlockCipher{AES128GCM, AES256GCM, AES256CBC} {
				t.Run(tc.name+"/"+wrap.Algorithm()+"/"+cipher.Algorithm(), func(t *testing.T) {
					key, cert := ecTestCertificate(t, tc.have)

					e := ECDHES{BlockCipher: cipher, KeyWrap: wrap}

					el, err := e.Encrypt(cert, plaintext, nil)
					require.NoError(t, err)

					decrypted, err := Decrypt(key, el)
					require.NoError(t, err)
					assert.Equal(t, decrypted, plaintext)

					ecdhKey, err := key.ECDH()
					require.NoError(t, err)

					decrypted, err = Decrypt(ecdhKey, el)
					require.NoError(t, err)
					assert.Equal(t, decrypted, plaintext)
				})
			}
		}
	}
}

func TestECDHESStructure(t *testing.T) {
	RandReader = rand.Reader

	key, cert := ecTestCertificate(t, elliptic.P256())

	el, err := ECDH_ES().Encrypt(cert, []byte("<a/>"), nil)
	require.NoError(t, err)

	assert.Equal(t, el.FindElement("./EncryptionMethod").SelectAttrValue("Algorithm", ""), AES128GCM.Algorithm())

	encryptedKey := el.FindElement("./KeyInfo/EncryptedKey")
	require.NotNil(t, encryptedKey)
	assert.Equal(t, encryptedKey.FindElement("./EncryptionMethod").SelectAttrValue("Algorithm", ""), AES256KW.Algorithm())

	agreement := encryptedKey.FindElement("./KeyInfo/AgreementMethod")
	require.NotNil(t, agreement)
	assert.Equal(t, agreement.SelectAttrValue("Algorithm", ""), "http://www.w3.org/2009/xmlenc11#ECDH-ES")

	params := agreement.FindElement("./KeyDerivationMethod/ConcatKDFParams")
	require.NotNil(t, params)
	assert.Equal(t, params.SelectAttrValue("AlgorithmID", ""), encodeKDFParam([]byte(AES256KW.Algorithm())))
	assert.Equal(t, params.SelectAttrValue("PartyUInfo", ""), "00")
	assert.Equal(t, params.FindElement("./DigestMethod").SelectAttrValue("Algorithm", ""), SHA256.Algorithm())

	assert.Equal(t, agreement.FindElement("./OriginatorKeyInfo/KeyValue/ECKeyValue/NamedCurve").SelectAttrValue("URI", ""), "urn:oid:1.2.840.10045.3.1.7")
	assert.Equal(t, agreement.FindElement("./RecipientKeyInfo/X509Data/X509Certificate").Text(), base64.StdEncoding.EncodeToString(cert.Raw))

	el, err = ECDH_ES().Encrypt(&key.PublicKey, []byte("<a/>"), nil)
	require.NoError(t, err)

	recipient := el.FindElement("./KeyInfo/EncryptedKey/KeyInfo/AgreementMethod/RecipientKeyInfo/KeyValue/ECKeyValue/PublicKey")
	require.NotNil(t, recipient)

	ecdhKey, err := key.PublicKey.ECDH()
	require.NoError(t, err)
	assert.Equal(t, recipient.Text(), base64.StdEncoding.EncodeToString(ecdhKey.Bytes()))
}

func TestECDHESRefusesUnsupportedKeys(t *testing.T) {
	RandReader = rand.Reader

	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)

	_, err = ECDH_ES().Encrypt(&p224.PublicKey, []byte("<a/>"), nil)
	assert.ErrorContains(t, err, "P-256, P-384 or P-521")

	_, rsaCert := ecTestCertificate(t, elliptic.P256())
	rsaCert.PublicKey = nil

	_, err = ECDH_ES().Encrypt(rsaCert, []byte("<a/>"), nil)
	assert.ErrorContains(t, err, "elliptic curve")

	_, err = ECDHES{BlockCipher: AES128GCM}.Encrypt(rsaCert, []byte("<a/>"), nil)
	assert.ErrorContains(t, err, "KeyWrap")
}

func TestECDHESDecryptFailures(t *testing.T) {
	RandReader = rand.Reader

	key, _ := ecTestCertificate(t, elliptic.P256())
	other, _ := ecTestCertificate(t, elliptic.P256())
	p384, _ := ecTestCertificate(t, elliptic.P384())

	testCases := []struct {
		name       string
		haveKey    any
		haveMutate func(el, encryptedKey *etree.Element)
		expected   string
	}{
		{"AnotherKey", other, func(_, _ *etree.Element) {}, "integrity"},
		{"AnotherCurve", p384, func(_, _ *etree.Element) {}, "not that of the private key"},
		{"RSAKey", &rsa.PrivateKey{}, func(_, _ *etree.Element) {}, "expected key"},
		{"UnsupportedKey", "key", func(_, _ *etree.Element) {}, "expected key"},
		{"NoAgreementMethod", key, func(_, k *etree.Element) { k.RemoveChild(k.FindElement("./KeyInfo")) }, "AgreementMethod"},
		{"OtherAgreement", key, func(_, k *etree.Element) {
			k.FindElement("./KeyInfo/AgreementMethod").CreateAttr("Algorithm", "http://www.w3.org/2009/xmlenc11#dh-es")
		}, "not implemented"},
		{"OtherDerivation", key, func(_, k *etree.Element) {
			k.FindElement("./KeyInfo/AgreementMethod/KeyDerivationMethod").CreateAttr("Algorithm", "http://www.w3.org/2009/xmlenc11#pbkdf2")
		}, "not implemented"},
		{"SupplementaryInfo", key, func(_, k *etree.Element) {
			k.FindElement("./KeyInfo/AgreementMethod/KeyDerivationMethod/ConcatKDFParams").CreateAttr("SuppPubInfo", "00")
		}, "SuppPubInfo"},
		{"ChangedAlgorithmID", key, func(_, k *etree.Element) {
			k.FindElement("./KeyInfo/AgreementMethod/KeyDerivationMethod/ConcatKDFParams").CreateAttr("AlgorithmID", "00")
		}, "integrity"},
		{"UnknownDigest", key, func(_, k *etree.Element) {
			k.FindElement("./KeyInfo/AgreementMethod/KeyDerivationMethod/ConcatKDFParams/DigestMethod").CreateAttr("Algorithm", "urn:example:digest")
		}, "not implemented"},
		{"UnknownCurve", key, func(_, k *etree.Element) {
			k.FindElement("./KeyInfo/AgreementMethod/OriginatorKeyInfo/KeyValue/ECKeyValue/NamedCurve").CreateAttr("URI", "urn:oid:1.3.132.0.33")
		}, "not implemented"},
		{"PointOffTheCurve", key, func(_, k *etree.Element) {
			publicKey := k.FindElement("./KeyInfo/AgreementMethod/OriginatorKeyInfo/KeyValue/ECKeyValue/PublicKey")
			point, _ := base64.StdEncoding.DecodeString(publicKey.Text())
			point[len(point)-1] ^= 1
			publicKey.SetText(base64.StdEncoding.EncodeToString(point))
		}, "not on curve"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			el, encryptedKey := ecdhesEncrypted(t, key)
			tc.haveMutate(el, encryptedKey)

			_, err := Decrypt(tc.haveKey, el)
			assert.ErrorContains(t, err, tc.expected)
		})
	}
}

func TestAESKeyWrapDecryptWithKeyEncryptionKey(t *testing.T) {
	cek := make([]byte, 16)
	kek := make([]byte, 32)

	wrapped, err := AES256KW.Wrap(kek, cek)
	require.NoError(t, err)

	el := etree.NewElement("xenc:EncryptedKey")
	el.CreateElement("xenc:EncryptionMethod").CreateAttr("Algorithm", AES256KW.Algorithm())
	el.CreateElement("xenc:CipherData").CreateElement("xenc:CipherValue").SetText(base64.StdEncoding.EncodeToString(wrapped))

	got, err := Decrypt(kek, el)
	require.NoError(t, err)
	assert.Equal(t, got, cek)
}

func TestECDHESDecryptsBlankPartyInfoAsEmpty(t *testing.T) {
	RandReader = rand.Reader

	key, cert := ecTestCertificate(t, elliptic.P256())

	for _, name := range []string{"PartyUInfo", "PartyVInfo"} {
		t.Run(name, func(t *testing.T) {
			el, err := ECDH_ES().Encrypt(cert, []byte("<a/>"), nil)
			require.NoError(t, err)

			params := el.FindElement(".//ConcatKDFParams")
			params.CreateAttr(name, " ")

			plaintext, err := Decrypt(key, el)
			require.NoError(t, err)
			assert.Equal(t, plaintext, []byte("<a/>"))
		})
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	require.NoError(t, err)

	return b
}

func ecTestCertificate(t *testing.T, curve elliptic.Curve) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()

	key := testcert.ECDSA(t, curve)

	return key, testcert.New(t, key, testcert.CommonName("sp.example.com"), testcert.KeyUsage(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyAgreement))
}

func ecdhesEncrypted(t *testing.T, key *ecdsa.PrivateKey) (*etree.Element, *etree.Element) {
	t.Helper()

	el, err := ECDH_ES().Encrypt(&key.PublicKey, []byte("<a/>"), nil)
	require.NoError(t, err)

	return el, el.FindElement("./KeyInfo/EncryptedKey")
}
