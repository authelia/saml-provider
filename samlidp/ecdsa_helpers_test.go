// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/testcert"
)

type opaqueSigner struct {
	crypto.Signer
}

func newECDSATestKey(t *testing.T, curve elliptic.Curve) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()

	key := testcert.ECDSA(t, curve)

	return key, testcert.New(t, key)
}

func keyDescriptorUses(descriptors []saml.KeyDescriptor) []string {
	uses := make([]string, 0, len(descriptors))
	for _, descriptor := range descriptors {
		uses = append(uses, descriptor.Use)
	}

	return uses
}
