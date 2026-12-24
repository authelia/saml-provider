// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSignatureMethodsAreConsistent(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	signers := map[x509.PublicKeyAlgorithm]crypto.Signer{x509.RSA: rsaKey, x509.ECDSA: ecdsaKey}

	for _, method := range signatureMethods {
		t.Run(method.Identifier, func(t *testing.T) {
			looked, ok := LookupSignatureMethod(method.Identifier)
			require.True(t, ok)
			assert.Equal(t, method, looked)

			signer := signers[method.PublicKeyAlgorithm]
			if parameters, ok := mldsaParameters[method.Identifier]; ok {
				signer, _ = mldsaKey(t, parameters)
			}

			ctx, err := NewSigningContext(signer, nil)
			require.NoError(t, err)
			require.NoError(t, ctx.SetSignatureMethod(method.Identifier))
			assert.Equal(t, method.Identifier, ctx.GetSignatureMethodIdentifier())
		})
	}

	_, ok := LookupSignatureMethod("http://www.w3.org/2000/09/xmldsig#dsa-sha1")
	assert.False(t, ok)
}

func TestSignatureMethodsFilter(t *testing.T) {
	assert.Equal(t, []string{RSASHA1SignatureMethod, ECDSASHA1SignatureMethod},
		SignatureMethods(func(method SignatureMethod) bool { return method.Hash == crypto.SHA1 }))
	assert.Equal(t, []string{ECDSASHA256SignatureMethod, ECDSASHA384SignatureMethod, ECDSASHA512SignatureMethod},
		SignatureMethods(func(method SignatureMethod) bool {
			return method.PublicKeyAlgorithm == x509.ECDSA && method.Hash != crypto.SHA1
		}))
	assert.Nil(t, SignatureMethods(func(SignatureMethod) bool { return false }))
}

func TestDefaultSignatureMethod(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	edKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	assert.Equal(t, RSASHA256SignatureMethod, DefaultSignatureMethod(rsaKey.Public()))
	assert.Equal(t, ECDSASHA384SignatureMethod, DefaultSignatureMethod(ecdsaKey.Public()))
	assert.Empty(t, DefaultSignatureMethod(edKey))

	mldsaPrivate, _ := mldsaKey(t, mldsa.MLDSA65())
	assert.Empty(t, DefaultSignatureMethod(mldsaPrivate.Public()))
	assert.Equal(t, x509.UnknownPublicKeyAlgorithm, PublicKeyAlgorithm(edKey))
}
