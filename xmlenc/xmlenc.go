// Package xmlenc is a partial implementation of the xmlenc standard
// as described in https://www.w3.org/TR/2002/REC-xmlenc-core-20021210/Overview.html.
// The purpose of this implementation is to support encrypted SAML assertions.
package xmlenc

import (
	"crypto"
	"crypto/rand"
	"hash"
	"sync"

	"github.com/beevik/etree"
)

// RandReader is a thunk that allows test to replace the source of randomness used by
// this package. By default it is Reader from crypto/rand.
var RandReader = rand.Reader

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
// be used for RSA-OAEP if its Algorithm is a standard digest identifier, such as SHA-384's
// http://www.w3.org/2001/04/xmldsig-more#sha384.
type CryptoHasher interface {
	CryptoHash() crypto.Hash
}

// The registries are guarded by registryMutex, as something may be registered while something else is decrypted.
var (
	registryMutex sync.RWMutex
	decrypters    = map[string]Decrypter{}
	digestMethods = map[string]DigestMethod{}
)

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
