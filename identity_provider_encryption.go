// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"crypto"
	"crypto/x509"
)

// DecryptionKey is a key pair that an identity provider or a service provider decrypts with: an RSA key of at least
// 2048 bits, or for an identity provider also an elliptic curve key on P-256, P-384 or P-521, and the certificate that
// its peer encrypted to. See samlidp.Config.DecryptionKeys and samlsp.Config.DecryptionKeys.
type DecryptionKey struct {
	// Certificate is the certificate of Key. Nothing but its key and, if it has the extension, its key usage is
	// looked at, so it may have expired.
	Certificate *x509.Certificate

	// Key is the private key: an *rsa.PrivateKey or another crypto.Decrypter for an RSA key, and an *ecdsa.PrivateKey,
	// an *ecdh.PrivateKey or another xmlenc.KeyAgreer for an elliptic curve key. See samlidp.Config.EncryptionKey.
	//
	// ASVS v5.0.0-13.3.3: cryptographic operations must be performed in an isolated security module. A crypto.Decrypter
	// or an xmlenc.KeyAgreer lets the key stay in one, but nothing requires it.
	Key crypto.PrivateKey
}
