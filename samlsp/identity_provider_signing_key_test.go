// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlidp"
)

func TestIDPSignsAResponseWithOneKeyWhileKeysChange(t *testing.T) {
	test := signingKeysTestIDP(t)
	test.IDP.Config = &rotatingConfig{Config: test.Config()}

	seen := map[string]bool{}

	for range 4 {
		responseEl, _, _ := issuanceSSO(t, test)
		response, assertion, _ := issuanceSignatures(t, &test.SP, responseEl)

		assert.Equal(t, signatureCertificate(t, response), signatureCertificate(t, assertion))

		seen[signatureCertificate(t, response)] = true
	}

	assert.Len(t, seen, 2)
}

func signingKeysTestIDP(t *testing.T) *IdentityProviderTest {
	t.Helper()

	test := issuanceTestIDP(t)
	ecdsaKey, ecdsaCertificate := newECDSATestKey(t, elliptic.P256())
	next := encryptionTestPair(t, 1, "idp next")

	test.Config().SigningKeys = []saml.SigningKey{
		{ID: "rsa", Signer: test.Key, Certificate: test.Certificate},
		{ID: "ecdsa", Signer: ecdsaKey, Certificate: ecdsaCertificate},
		{ID: "next", Signer: next.Key.(*rsa.PrivateKey), Certificate: next.Certificate, PublishOnly: true},
	}

	return test
}

func signingKeyCertificate(t *testing.T, test *IdentityProviderTest, id string) *x509.Certificate {
	t.Helper()

	for _, key := range test.Config().SigningKeys {
		if key.ID == id {
			return key.Certificate
		}
	}

	require.Fail(t, "no such key")

	return nil
}

func signatureCertificate(t *testing.T, signature *etree.Element) string {
	t.Helper()

	require.NotNil(t, signature)

	certificate := signature.FindElement("./KeyInfo/X509Data/X509Certificate")
	require.NotNil(t, certificate)

	return certificate.Text()
}

type rotatingConfig struct {
	*samlidp.Config
	reads int
}

func (c *rotatingConfig) GetSigningKeys(_ context.Context) []saml.SigningKey {
	c.reads++

	return c.SigningKeys[c.reads%2 : c.reads%2+1]
}
