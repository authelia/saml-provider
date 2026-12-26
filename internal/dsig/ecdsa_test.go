// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/testcert"
)

func TestValidateECDSAAcceptsXmlsec1Signature(t *testing.T) {
	for _, name := range []string{"P-256", "P-384", "P-521"} {
		t.Run(name, func(t *testing.T) {
			assert.NoError(t, validateXmlsec1Fixture(t, name, name, func(signed string) string { return signed }))
		})
	}
}

func TestValidateECDSARejectsTamperedXmlsec1Signature(t *testing.T) {
	for _, name := range []string{"P-256", "P-384", "P-521"} {
		t.Run(name, func(t *testing.T) {
			err := validateXmlsec1Fixture(t, name, name, func(signed string) string {
				require.Contains(t, signed, "alice")
				return strings.Replace(signed, "alice", "mallory", 1)
			})
			assert.Error(t, err)
		})
	}
}

func TestValidateECDSARejectsOtherEncodings(t *testing.T) {
	testCases := []struct {
		name string
		have func([]byte) []byte
	}{
		{"DER", func(der []byte) []byte { return der }},
		{"Truncated", func(der []byte) []byte { return derToRawForTest(t, 32)(der)[:63] }},
		{"OddLength", func(der []byte) []byte { return append(derToRawForTest(t, 32)(der), 0) }},
		{"Padded", func(der []byte) []byte { return derToRawForTest(t, 33)(der) }},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.ErrorContains(t, validateECDSAFixture(t, tc.have), "invalid ECDSA signature length")
		})
	}
}

func TestSignStringECDSAWritesRawSignatureVerifiedByStdlib(t *testing.T) {
	testCases := []struct {
		name string
		have elliptic.Curve
	}{{name: "P256", have: elliptic.P256()}, {name: "P384", have: elliptic.P384()}, {name: "P521", have: elliptic.P521()}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.have, rand.Reader)
			require.NoError(t, err)
			ctx, err := NewSigningContext(key, nil)
			require.NoError(t, err)
			require.NoError(t, ctx.SetSignatureMethod(ECDSASHA256SignatureMethod))

			signature, err := ctx.SignString("content")
			require.NoError(t, err)

			size := (tc.have.Params().N.BitLen() + 7) / 8
			require.Len(t, signature, 2*size)
			digest := sha256.Sum256([]byte("content"))
			r := new(big.Int).SetBytes(signature[:size])
			s := new(big.Int).SetBytes(signature[size:])
			assert.True(t, ecdsa.Verify(&key.PublicKey, digest[:], r, s))
		})
	}
}

func TestSignECDSAPadsToCurveSize(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ctx, err := NewSigningContext(fixedSigner{key.Public(), mustDER(t, big.NewInt(1), big.NewInt(2))}, nil)
	require.NoError(t, err)
	require.NoError(t, ctx.SetSignatureMethod(ECDSASHA256SignatureMethod))

	signature, err := ctx.SignString("content")
	require.NoError(t, err)

	expected := make([]byte, 64)
	expected[31], expected[63] = 1, 2
	assert.Equal(t, expected, signature)
}

func TestSignECDSARejectsInvalidSignerOutput(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tooLarge := new(big.Int).Lsh(big.NewInt(1), 256)
	valid := mustDER(t, big.NewInt(1), big.NewInt(2))

	testCases := []struct {
		name string
		have []byte
	}{
		{name: "NotDER", have: []byte("not der")},
		{name: "TrailingData", have: append(append([]byte{}, valid...), 0)},
		{name: "RTooLarge", have: mustDER(t, tooLarge, big.NewInt(1))},
		{name: "STooLarge", have: mustDER(t, big.NewInt(1), tooLarge)},
		{name: "Negative", have: mustDER(t, big.NewInt(-1), big.NewInt(1))},
		{name: "Zero", have: mustDER(t, big.NewInt(0), big.NewInt(1))},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, err := NewSigningContext(fixedSigner{key.Public(), tc.have}, nil)
			require.NoError(t, err)
			require.NoError(t, ctx.SetSignatureMethod(ECDSASHA256SignatureMethod))
			_, err = ctx.SignString("content")
			assert.Error(t, err)
		})
	}
}

func TestSignAndValidateECDSARoundTrip(t *testing.T) {
	testCases := []struct {
		name string
		have elliptic.Curve
	}{{name: "P256", have: elliptic.P256()}, {name: "P384", have: elliptic.P384()}, {name: "P521", have: elliptic.P521()}}
	methods := []string{ECDSASHA1SignatureMethod, ECDSASHA256SignatureMethod, ECDSASHA384SignatureMethod, ECDSASHA512SignatureMethod}
	for _, tc := range testCases {
		for _, method := range methods {
			t.Run(tc.name+"/"+method, func(t *testing.T) {
				key := testcert.ECDSA(t, tc.have)
				cert := testcert.New(t, key)

				ctx, err := NewSigningContext(key, [][]byte{cert.Raw})
				require.NoError(t, err)
				ctx.Canonicalizer = MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
				require.NoError(t, ctx.SetSignatureMethod(method))

				el := etree.NewElement("Root")
				el.CreateAttr("ID", "_id")
				el.CreateElement("Child")
				signed, err := ctx.SignEnveloped(el)
				require.NoError(t, err)

				doc := etree.NewDocument()
				doc.SetRoot(signed)
				serialized, err := doc.WriteToBytes()
				require.NoError(t, err)
				parsed := etree.NewDocument()
				require.NoError(t, parsed.ReadFromBytes(serialized))

				vc := NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
				_, err = vc.Validate(parsed.Root())
				assert.NoError(t, err)
			})
		}
	}
}

func TestValidateECDSAAcceptsDEROnlyWhenAsked(t *testing.T) {
	sign := func(t *testing.T, curve elliptic.Curve) (*ecdsa.PrivateKey, []byte, []byte) {
		t.Helper()

		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		require.NoError(t, err)

		digest := make([]byte, 32)
		_, err = rand.Read(digest)
		require.NoError(t, err)

		der, err := ecdsa.SignASN1(rand.Reader, key, digest)
		require.NoError(t, err)

		return key, digest, der
	}

	for _, curve := range []elliptic.Curve{elliptic.P224(), elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		t.Run(curve.Params().Name, func(t *testing.T) {
			key, digest, der := sign(t, curve)
			other, _, _ := sign(t, curve)

			raw, err := ecdsaDERToRaw(&key.PublicKey, der)
			require.NoError(t, err)

			assert.NoError(t, VerifyECDSA(&key.PublicKey, digest, raw, false))
			assert.NoError(t, VerifyECDSA(&key.PublicKey, digest, raw, true))
			assert.NoError(t, VerifyECDSA(&key.PublicKey, digest, der, true))
			assert.ErrorContains(t, VerifyECDSA(&key.PublicKey, digest, der, false), "invalid ECDSA signature length")

			signatureTestCases := []struct {
				name string
				have []byte
			}{
				{"Nothing", nil},
				{"TrailingData", append(slices.Clone(der), 0)},
				{"TruncatedDER", der[:len(der)-1]},
				{"TruncatedRaw", raw[:len(raw)-1]},
				{"RawZeros", make([]byte, len(raw))},
				{"DERZeros", mustDER(t, new(big.Int), new(big.Int))},
				{"DERNegative", mustDER(t, big.NewInt(-1), big.NewInt(1))},
			}

			for _, sub := range signatureTestCases {
				t.Run(sub.name, func(t *testing.T) {
					assert.Error(t, VerifyECDSA(&key.PublicKey, digest, sub.have, true))
				})
			}

			assert.Error(t, VerifyECDSA(&other.PublicKey, digest, der, true))
			assert.Error(t, VerifyECDSA(&key.PublicKey, append([]byte{digest[0] ^ 1}, digest[1:]...), der, true))
		})
	}
}

type fixedSigner struct {
	public    crypto.PublicKey
	signature []byte
}

func (s fixedSigner) Public() crypto.PublicKey { return s.public }

func (s fixedSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return s.signature, nil
}

func mustDER(t *testing.T, r, s *big.Int) []byte {
	t.Helper()
	der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	require.NoError(t, err)
	return der
}

func rewriteRootSignatureValue(t *testing.T, doc *etree.Document, fn func([]byte) []byte) {
	t.Helper()
	value := doc.Root().FindElement("./Signature/SignatureValue")
	require.NotNil(t, value)
	decoded, err := base64.StdEncoding.DecodeString(value.Text())
	require.NoError(t, err)
	value.SetText(base64.StdEncoding.EncodeToString(fn(decoded)))
}

func derToRawForTest(t *testing.T, size int) func([]byte) []byte {
	return func(der []byte) []byte {
		var parsed struct{ R, S *big.Int }
		_, err := asn1.Unmarshal(der, &parsed)
		require.NoError(t, err)
		raw := make([]byte, 2*size)
		parsed.R.FillBytes(raw[:size])
		parsed.S.FillBytes(raw[size:])
		return raw
	}
}

func validateECDSAFixture(t *testing.T, fn func([]byte) []byte) error {
	t.Helper()
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes([]byte(ecdsaResponse)))
	rewriteRootSignatureValue(t, doc, fn)

	block, _ := pem.Decode([]byte(ecdsaCert))
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	vc := NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
	vc.Clock = NewFakeClockAt(cert.NotBefore)
	_, err = vc.Validate(doc.Root())
	return err
}

func validateXmlsec1Fixture(t *testing.T, name, certName string, modify func(string) string) error {
	t.Helper()
	certPEM, err := os.ReadFile(filepath.Join("testdata", "xmlsec1", certName+".cert.pem"))
	require.NoError(t, err)
	block, _ := pem.Decode(certPEM)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	signed, err := os.ReadFile(filepath.Join("testdata", "xmlsec1", name+".xml"))
	require.NoError(t, err)
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(modify(string(signed))))

	vc := NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
	vc.Clock = NewFakeClockAt(cert.NotBefore)
	_, err = vc.Validate(doc.Root())
	return err
}
