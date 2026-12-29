// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlenc

import (
	"crypto"
	"hash"
)

type digestMethod struct {
	algorithm string
	hash      func() hash.Hash
	id        crypto.Hash
}

func (dm digestMethod) Algorithm() string {
	return dm.algorithm
}

func (dm digestMethod) Hash() hash.Hash {
	return dm.hash()
}

// CryptoHash implements CryptoHasher.
func (dm digestMethod) CryptoHash() crypto.Hash {
	return dm.id
}

// init registers the digests that an EncryptedKey may name.
//
// MISS ASVS v5.0.0-11.4.1: only approved hash functions are to be used, and SHA-1 and RIPEMD-160 are accepted for
// RSA-OAEP and ConcatKDF by Decrypt, as nothing unregisters them. The providers restrict them with their
// EncryptionPolicy.
func init() {
	RegisterDigestMethod(SHA1)
	RegisterDigestMethod(SHA256)
	RegisterDigestMethod(SHA384)
	RegisterDigestMethod(XMLEncSHA384)
	RegisterDigestMethod(SHA512)
	RegisterDigestMethod(RIPEMD160)
	RegisterDigestMethod(LegacySHA256)
	RegisterDigestMethod(LegacySHA512)
}
