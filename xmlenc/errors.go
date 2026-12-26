// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlenc

import (
	"errors"
	"fmt"
)

// ErrDecryptionFailed is returned for a ciphertext which does not decrypt to an acceptable plaintext: one in CBC
// mode whose padding is not valid, or one in GCM mode which fails authentication. It carries no detail, so that a
// caller which also rejects plaintext it can't parse, as the saml package does for CBC, can report that with the
// same error, and a sender of modified ciphertexts can't tell the failures apart.
//
// CBC doesn't protect the integrity of what it encrypts, and remains malleable whatever the padding check: the
// attacks on XML Encryption of Jager and Somorovsky (2011) need only learn whether a modified ciphertext decrypts
// to well-formed XML. A CBC ciphertext must only be decrypted when a signature or the peer vouches for it, and
// GCM should be used wherever the sender supports it.
var ErrDecryptionFailed = errors.New("xmlenc: decryption failed")

// ErrIncorrectTag is returned when Decrypt is passed an element which
// is neither an EncryptedType nor an EncryptedKey.
var ErrIncorrectTag = fmt.Errorf("tag must be an EncryptedType or EncryptedKey")
