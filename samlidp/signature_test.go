// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

func TestIDPDefaultSignatureMethod(t *testing.T) {
	const sha256Digest = "http://www.w3.org/2001/04/xmlenc#sha256"

	t.Run("rsa key", func(t *testing.T) {
		signature, digest := interopSignatureMethod(t, NewIdentityProviderTest(t, applyKey))
		assert.Equal(t, dsig.RSASHA256SignatureMethod, signature)
		assert.Equal(t, sha256Digest, digest)
	})

	t.Run("rsa signer", func(t *testing.T) {
		signature, _ := interopSignatureMethod(t, NewIdentityProviderTest(t, applySigner))
		assert.Equal(t, dsig.RSASHA256SignatureMethod, signature)
	})

	t.Run("explicit method is kept", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().SigningKeys[0].SignatureMethods = []string{dsig.RSASHA512SignatureMethod}
		signature, _ := interopSignatureMethod(t, test)
		assert.Equal(t, dsig.RSASHA512SignatureMethod, signature)
	})
}

func interopSignatureMethod(t *testing.T, test *IdentityProviderTest) (signature, digest string) {
	t.Helper()

	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: "alice"}))
	require.NoError(t, req.MakeResponse())
	signature = req.responseEl.FindElement(".//SignatureMethod").SelectAttrValue("Algorithm", "")
	digest = req.responseEl.FindElement(".//DigestMethod").SelectAttrValue("Algorithm", "")

	return signature, digest
}
