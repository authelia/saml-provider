// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlenc

import (
	"crypto"
	"hash"

	"github.com/beevik/etree"
)

// Encrypter is an interface that encrypts things. Given a plaintext it returns an
// XML EncryptedData or EncryptedKey element. The required type of `key` varies
// depending on the implementation.
type Encrypter interface {
	Encrypt(key any, plaintext []byte, nonce []byte) (*etree.Element, error)
}

// Decrypter is an interface that decrypts things. The Decrypt() method returns the
// plaintext version of the EncryptedData or EncryptedKey element passed.
//
// You probably don't have to use this interface directly, instead you may call
// Decrypt() and it will examine the element to determine which Decrypter to use.
type Decrypter interface {
	Algorithm() string
	Decrypt(key any, ciphertextEl *etree.Element) ([]byte, error)
}

// DigestMethod represents a digest method such as SHA1, etc.
type DigestMethod interface {
	Algorithm() string
	Hash() hash.Hash
}

// CryptoHasher may be implemented by a DigestMethod to identify its hash function, which crypto/rsa needs for
// RSA-OAEP to use a hash for MGF1 that differs from the digest. A DigestMethod which does not implement it can only
// be used for RSA-OAEP if its Algorithm is a standard digest identifier, such as SHA-224's
// http://www.w3.org/2001/04/xmldsig-more#sha224.
type CryptoHasher interface {
	CryptoHash() crypto.Hash
}

// decrypterFor returns the decrypter registered for the algorithm.
//
// ASVS v5.0.0-15.4.1: what several goroutines share has to be accessed safely, so the registries are only used while
// registryMutex is held.
func decrypterFor(algorithm string) (Decrypter, bool) {
	registryMutex.RLock()
	defer registryMutex.RUnlock()

	decrypter, ok := decrypters[algorithm]

	return decrypter, ok
}

// digestMethodFor returns the digest method registered for the algorithm.
func digestMethodFor(algorithm string) (DigestMethod, bool) {
	registryMutex.RLock()
	defer registryMutex.RUnlock()

	method, ok := digestMethods[algorithm]

	return method, ok
}

// RegisterDecrypter registers the specified decrypter to that it can be
// used with Decrypt().
func RegisterDecrypter(d Decrypter) {
	registryMutex.Lock()
	defer registryMutex.Unlock()

	decrypters[d.Algorithm()] = d
}

// RegisterDigestMethod registers the specified digest method to that it can be
// used with Decrypt().
func RegisterDigestMethod(dm DigestMethod) {
	registryMutex.Lock()
	defer registryMutex.Unlock()

	digestMethods[dm.Algorithm()] = dm
}

// BlockCipher implements a cipher with a fixed size key like AES or 3DES.
type BlockCipher interface {
	Encrypter
	Decrypter
	KeySize() int
}

// embedEncryptedKey inserts keyInfoEl, a ds:KeyInfo which holds the EncryptedKey that encryptedDataEl is encrypted with,
// into encryptedDataEl. The EncryptedKey gets a ReferenceList which refers back to it, as errata E43 of SAMLCore §6.2 says
// it SHOULD have.
func embedEncryptedKey(encryptedDataEl, keyInfoEl *etree.Element) {
	if id := encryptedDataEl.SelectAttrValue("Id", ""); id != "" {
		referenceEl := keyInfoEl.FindElement("./EncryptedKey").CreateElement("xenc:ReferenceList").CreateElement("xenc:DataReference")
		referenceEl.CreateAttr("URI", "#"+id)
	}

	encryptedDataEl.InsertChildAt(encryptedDataEl.FindElement("./CipherData").Index(), keyInfoEl)
}
