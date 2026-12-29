// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlenc

import (
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"github.com/beevik/etree"
)

// GCM implements Decrypter and Encrypter for block ciphers in struct mode.
type GCM struct {
	keySize   int
	algorithm string
	cipher    func([]byte) (cipher.Block, error)
}

// KeySize returns the length of the key required.
func (e GCM) KeySize() int {
	return e.keySize
}

// Algorithm returns the name of the algorithm, as will be found
// in an xenc:EncryptionMethod element.
func (e GCM) Algorithm() string {
	return e.algorithm
}

// Encrypt encrypts plaintext with key and nonce.
func (e GCM) Encrypt(key any, plaintext []byte, nonce []byte) (*etree.Element, error) {
	keyBuf, ok := key.([]byte)
	if !ok {
		return nil, ErrIncorrectKeyType("[]byte")
	}

	if len(keyBuf) != e.keySize {
		return nil, ErrIncorrectKeyLength(e.keySize)
	}

	block, err := e.cipher(keyBuf)
	if err != nil {
		return nil, err
	}

	encryptedDataEl := etree.NewElement("xenc:EncryptedData")
	encryptedDataEl.CreateAttr("xmlns:xenc", "http://www.w3.org/2001/04/xmlenc#")
	{
		randBuf := make([]byte, 16)
		if _, err := io.ReadFull(RandReader, randBuf); err != nil {
			return nil, err
		}

		encryptedDataEl.CreateAttr("Id", fmt.Sprintf("_%x", randBuf))
	}

	em := encryptedDataEl.CreateElement("xenc:EncryptionMethod")
	em.CreateAttr("Algorithm", e.algorithm)
	em.CreateAttr("xmlns:xenc", "http://www.w3.org/2001/04/xmlenc#")

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	if nonce == nil {
		// ASVS v5.0.0-11.3.4: a nonce must not be used twice with a key. It is random, and each caller here generates a
		// new key for each message.
		//
		// generate random nonce when it's nil.
		nonce = make([]byte, aesgcm.NonceSize())
		if _, err := io.ReadFull(RandReader, nonce); err != nil {
			return nil, err
		}
	}

	if len(nonce) != aesgcm.NonceSize() {
		return nil, fmt.Errorf("nonce must be %d bytes", aesgcm.NonceSize())
	}

	// XML Encryption 1.1 §5.2.4: the cipher value is the nonce followed by the ciphertext and tag.
	//
	// ASVS v5.0.0-11.3.2, v5.0.0-11.3.3: data is to be encrypted with an approved cipher and mode that also protects
	// its integrity, which AES-GCM does.
	text := aesgcm.Seal(nonce[:len(nonce):len(nonce)], nonce, plaintext, nil)

	cd := encryptedDataEl.CreateElement("xenc:CipherData")
	cd.CreateAttr("xmlns:xenc", "http://www.w3.org/2001/04/xmlenc#")
	cd.CreateElement("xenc:CipherValue").SetText(base64.StdEncoding.EncodeToString(text))

	return encryptedDataEl, nil
}

// Decrypt decrypts an encrypted element with key. If the ciphertext contains an
// EncryptedKey element, then the type of `key` is determined by the registered
// Decryptor for the EncryptedKey element. Otherwise, `key` must be a []byte of
// length KeySize().
func (e GCM) Decrypt(key any, ciphertextEl *etree.Element) ([]byte, error) {
	if encryptedKeyEl := ciphertextEl.FindElement("./KeyInfo/EncryptedKey"); encryptedKeyEl != nil {
		var err error

		key, err = Decrypt(key, encryptedKeyEl)
		if err != nil {
			return nil, err
		}
	}

	keyBuf, ok := key.([]byte)

	if !ok {
		return nil, ErrIncorrectKeyType("[]byte")
	}

	if len(keyBuf) != e.KeySize() {
		return nil, ErrIncorrectKeyLength(e.KeySize())
	}

	block, err := e.cipher(keyBuf)
	if err != nil {
		return nil, err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	ciphertext, err := getCiphertext(ciphertextEl)
	if err != nil {
		return nil, err
	}

	if len(ciphertext) < aesgcm.NonceSize()+aesgcm.Overhead() {
		return nil, errors.New("ciphertext too short")
	}

	nonce := ciphertext[:aesgcm.NonceSize()]
	text := ciphertext[aesgcm.NonceSize():]

	// The error of crypto/cipher says no more than that the ciphertext failed authentication, which is what
	// ErrDecryptionFailed says for every mode.
	//
	// ASVS v5.0.0-11.3.3, v5.0.0-11.2.5: modified data has to be refused, and without saying why. GCM authenticates the
	// ciphertext before any plaintext is returned.
	plainText, err := aesgcm.Open(nil, nonce, text, nil)
	if err != nil {
		return nil, ErrDecryptionFailed
	}

	return plainText, nil
}

// The GCM ciphers of XML Encryption 1.1 §5.2.4 are all registered, as they are authenticated and differ only in key
// size, so accepting the larger keys adds no risk which AES-128-GCM does not already carry.
func init() {
	RegisterDecrypter(AES128GCM)
	RegisterDecrypter(AES192GCM)
	RegisterDecrypter(AES256GCM)
}
