// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// Package xmlenc is a partial implementation of XML Encryption, as described in
// https://www.w3.org/TR/2002/REC-xmlenc-core-20021210/Overview.html and in XML Encryption 1.1,
// https://www.w3.org/TR/xmlenc-core1/. The purpose of this implementation is to support encrypted SAML assertions,
// and the EncryptedID and EncryptedAttribute elements of SAML.
//
// It has the block ciphers AES-128/192/256-CBC and -GCM ([CBC] and [GCM]), and 3DES ([TripleDES]), the key transports
// RSA-OAEP-MGF1P and the RSA-OAEP of XML Encryption 1.1 with the SHA-1, SHA-256, SHA-384 and SHA-512 digests ([RSA]),
// and RSA PKCS#1 v1.5 ([PKCS1v15]), the ephemeral-static ECDH-ES key agreement with ConcatKDF on P-256, P-384 and
// P-521 ([ECDHES]), and the AES key wraps ([AESKeyWrap]). [Decrypt] decrypts with the [Decrypter] that is registered for
// the algorithm of an element, with an RSA private key, or with the private key of the recipient of a key agreement,
// which is an *[ecdsa.PrivateKey], an *[ecdh.PrivateKey] or a [KeyAgreer] for a key in an HSM.
//
// Package [authelia.com/provider/saml] only encrypts and decrypts with the algorithms that its settings allow, whatever is
// registered here. It never encrypts with 3DES or RSA PKCS#1 v1.5, and only decrypts with them if a service provider lists them.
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
	Encrypt(key interface{}, plaintext []byte, nonce []byte) (*etree.Element, error)
}

// Decrypter is an interface that decrypts things. The Decrypt() method returns the
// plaintext version of the EncryptedData or EncryptedKey element passed.
//
// You probably don't have to use this interface directly, instead you may call
// Decrypt() and it will examine the element to determine which Decrypter to use.
type Decrypter interface {
	Algorithm() string
	Decrypt(key interface{}, ciphertextEl *etree.Element) ([]byte, error)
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
