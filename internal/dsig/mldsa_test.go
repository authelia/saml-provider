package dsig

import (
	"crypto"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/testcert"
)

var mldsaMethods = []struct {
	parameters mldsa.Parameters
	method     string
	digest     string
}{
	{mldsa.MLDSA44(), MLDSA44SignatureMethod, SHA256DigestMethod},
	{mldsa.MLDSA65(), MLDSA65SignatureMethod, SHA384DigestMethod},
	{mldsa.MLDSA87(), MLDSA87SignatureMethod, SHA512DigestMethod},
}

func mldsaKey(t *testing.T, parameters mldsa.Parameters) (*mldsa.PrivateKey, *x509.Certificate) {
	t.Helper()

	key, err := mldsa.GenerateKey(parameters)
	require.NoError(t, err)

	return key, testcert.New(t, key)
}

func openSSLVector(t *testing.T, name string) (*etree.Document, *ValidationContext) {
	t.Helper()

	encoded, err := os.ReadFile(filepath.Join("testdata", "openssl", name+".cert.pem"))
	require.NoError(t, err)

	block, _ := pem.Decode(encoded)
	require.NotNil(t, block)

	certificate, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromFile(filepath.Join("testdata", "openssl", name+".xml")))

	validationContext := NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: []*x509.Certificate{certificate}})
	validationContext.Clock = NewFakeClockAt(certificate.NotBefore)

	return doc, validationContext
}

// The vectors are made with OpenSSL and xmllint, by testdata/openssl/generate.sh.
func TestValidateMLDSAAcceptsOpenSSLSignature(t *testing.T) {
	for _, name := range []string{"ml-dsa-44", "ml-dsa-65", "ml-dsa-87"} {
		t.Run(name, func(t *testing.T) {
			doc, validationContext := openSSLVector(t, name)

			_, err := validationContext.Validate(doc.Root())
			assert.NoError(t, err)

			validationContext.SignatureMethods = []string{RSASHA256SignatureMethod}
			_, err = validationContext.Validate(doc.Root())
			assert.ErrorContains(t, err, "is not allowed")

			validationContext.SignatureMethods = nil
			doc.Root().FindElement("./Issuer").SetText("https://other.example.com")
			_, err = validationContext.Validate(doc.Root())
			assert.ErrorContains(t, err, "Signature could not be verified")
		})
	}
}

// A verifier must not take the context string that the signature carries.
func TestValidateMLDSARefusesOpenSSLSignatureWithContext(t *testing.T) {
	doc, validationContext := openSSLVector(t, "ml-dsa-65-context")

	_, err := validationContext.Validate(doc.Root())
	assert.Error(t, err)
	assert.ErrorContains(t, validationContext.CheckSignatureProfile(doc.Root()), "the SignatureContext of the SignatureMethod is not empty")
}

func TestSignAndValidateMLDSA(t *testing.T) {
	for _, tc := range mldsaMethods {
		t.Run(tc.parameters.String(), func(t *testing.T) {
			key, certificate := mldsaKey(t, tc.parameters)

			signingContext, err := NewSigningContext(key, [][]byte{certificate.Raw})
			require.NoError(t, err)

			signingContext.Canonicalizer = MakeC14N10ExclusiveCanonicalizerWithPrefixList("")

			for _, other := range signatureMethods {
				if other.Identifier != tc.method {
					assert.ErrorContains(t, signingContext.SetSignatureMethod(other.Identifier), "is incompatible with ML-DSA key")
				}
			}

			require.NoError(t, signingContext.SetSignatureMethod(tc.method))
			assert.Equal(t, tc.method, signingContext.GetSignatureMethodIdentifier())
			assert.Equal(t, tc.digest, signingContext.GetDigestAlgorithmIdentifier())

			el := etree.NewElement("a")
			el.CreateAttr("ID", "_1")

			signed, err := signingContext.SignEnveloped(el)
			require.NoError(t, err)

			value, err := base64.StdEncoding.DecodeString(signed.FindElement("./Signature/SignatureValue").Text())
			require.NoError(t, err)
			assert.Len(t, value, tc.parameters.SignatureSize())

			_, err = NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: []*x509.Certificate{certificate}}).Validate(signed)
			require.NoError(t, err)

			_, other := mldsaKey(t, tc.parameters)
			_, err = NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: []*x509.Certificate{other}}).Validate(signed)
			assert.Error(t, err)

			require.NoError(t, signingContext.SetDigestMethod(SHA256DigestMethod))
			assert.Equal(t, SHA256DigestMethod, signingContext.GetDigestAlgorithmIdentifier())
			assert.Equal(t, tc.method, signingContext.GetSignatureMethodIdentifier())

			signature, err := signingContext.SignString("SAMLRequest=a")
			require.NoError(t, err)

			method, ok := LookupSignatureMethod(tc.method)
			require.True(t, ok)
			assert.NoError(t, Verify(key.Public(), method, []byte("SAMLRequest=a"), signature, false))
			assert.Error(t, Verify(key.Public(), method, []byte("SAMLRequest=b"), signature, false))
			assert.Error(t, Verify(key.Public(), method, []byte("SAMLRequest=a"), signature[1:], false))
		})
	}
}

// The algorithm that a signature names must be the one of the key, for every pair of the two.
func TestVerifyRefusesMethodOfAnotherKey(t *testing.T) {
	keys := map[string]crypto.PublicKey{
		"RSA":   testcert.RSA(t).Public(),
		"ECDSA": testcert.ECDSA(t, elliptic.P256()).Public(),
	}

	for _, tc := range mldsaMethods {
		key, _ := mldsaKey(t, tc.parameters)
		keys[tc.method] = key.Public()
	}

	for name, public := range keys {
		for _, method := range signatureMethods {
			suits := name == method.Identifier || (method.PublicKeyAlgorithm.String() == name)
			assert.Equal(t, suits, method.IsFor(public), "%s with %s", name, method.Identifier)

			err := Verify(public, method, []byte("a"), []byte("b"), true)
			if suits {
				assert.NotContains(t, err.Error(), "is not", "%s with %s", name, method.Identifier)
			} else {
				assert.ErrorContains(t, err, "is not", "%s with %s", name, method.Identifier)
			}
		}
	}

	assert.False(t, signatureMethods[0].IsFor(nil))
	assert.False(t, signatureMethods[len(signatureMethods)-1].IsFor((*mldsa.PublicKey)(nil)))
}

func TestCheckSignatureContext(t *testing.T) {
	const (
		open  = `<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:m="http://www.w3.org/2026/08/xmldsig-more#"><ds:SignatureMethod Algorithm="`
		end   = `</ds:SignatureMethod></ds:SignedInfo>`
		empty = `<m:SignatureContext/>`
	)

	for name, tc := range map[string]struct {
		algorithm, content, err string
	}{
		"none":                      {MLDSA65SignatureMethod, "", ""},
		"empty":                     {MLDSA65SignatureMethod, empty, ""},
		"not empty":                 {MLDSA65SignatureMethod, `<m:SignatureContext>YQ==</m:SignatureContext>`, "is not empty"},
		"not base64":                {MLDSA65SignatureMethod, `<m:SignatureContext>?</m:SignatureContext>`, "is not empty"},
		"hidden by an element":      {MLDSA65SignatureMethod, `<m:SignatureContext><m:a/>YQ==</m:SignatureContext>`, "is not empty"},
		"repeated":                  {MLDSA65SignatureMethod, empty + empty, "more than one"},
		"with RSA":                  {RSASHA256SignatureMethod, empty, "doesn't allow"},
		"of another namespace":      {RSASHA256SignatureMethod, `<ds:SignatureContext/>`, ""},
		"with an unknown algorithm": {"urn:a", empty, "doesn't allow"},
	} {
		t.Run(name, func(t *testing.T) {
			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromString(open+tc.algorithm+`">`+tc.content+end))

			err := checkSignatureContext(doc.Root())
			if tc.err == "" {
				assert.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, ErrInvalidSignature)
			assert.ErrorContains(t, err, tc.err)
		})
	}
}
