// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlenc

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"github.com/beevik/etree"
)

// CBC implements Decrypter and Encrypter for block ciphers in CBC mode.
type CBC struct {
	keySize   int
	algorithm string
	cipher    func([]byte) (cipher.Block, error)
}

// KeySize returns the length of the key required.
func (e CBC) KeySize() int {
	return e.keySize
}

// Algorithm returns the name of the algorithm, as will be found
// in an xenc:EncryptionMethod element.
func (e CBC) Algorithm() string {
	return e.algorithm
}

// Encrypt encrypts plaintext with key, which should be a []byte of length KeySize().
// It returns an xenc:EncryptedData element.
//
// MISS ASVS v5.0.0-11.3.3: encrypted data has to be protected against modification, and CBC has no MAC here, as XML
// Encryption defines none for it. GCM is the authenticated alternative.
func (e CBC) Encrypt(key any, plaintext []byte, _ []byte) (*etree.Element, error) {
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

	plaintext = appendPadding(plaintext, block.BlockSize())

	ciphertext := make([]byte, block.BlockSize()+len(plaintext))
	iv := ciphertext[:block.BlockSize()]

	// ASVS v5.0.0-11.3.4: an IV must not be used twice with a key and has to be generated as its mode needs, which for
	// CBC is at random.
	if _, err := io.ReadFull(RandReader, iv); err != nil {
		return nil, err
	}

	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext[block.BlockSize():], plaintext)

	cd := encryptedDataEl.CreateElement("xenc:CipherData")
	cd.CreateAttr("xmlns:xenc", "http://www.w3.org/2001/04/xmlenc#")
	cd.CreateElement("xenc:CipherValue").SetText(base64.StdEncoding.EncodeToString(ciphertext))

	return encryptedDataEl, nil
}

// Decrypt decrypts an encrypted element with key. If the ciphertext contains an
// EncryptedKey element, then the type of `key` is determined by the registered
// Decryptor for the EncryptedKey element. Otherwise, `key` must be a []byte of
// length KeySize().
func (e CBC) Decrypt(key any, ciphertextEl *etree.Element) ([]byte, error) {
	// If the key is encrypted, decrypt it.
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

	ciphertext, err := getCiphertext(ciphertextEl)
	if err != nil {
		return nil, err
	}

	// The length of the ciphertext is public, so it is checked first and reported on its own. An IV alone holds
	// no padding.
	if len(ciphertext) < 2*block.BlockSize() {
		return nil, errors.New("ciphertext too short")
	}

	if len(ciphertext)%block.BlockSize() != 0 {
		return nil, errors.New("ciphertext is not a whole number of blocks")
	}

	iv := ciphertext[:block.BlockSize()]
	ciphertext = ciphertext[block.BlockSize():]

	mode := cipher.NewCBCDecrypter(block, iv)
	plaintext := make([]byte, len(ciphertext))
	mode.CryptBlocks(plaintext, ciphertext) // decrypt in place.

	plaintext, err = stripPadding(plaintext, block.BlockSize())
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

// init registers the block ciphers in CBC mode.
//
// MISS ASVS v5.0.0-11.3.2, v5.0.0-11.3.3: only approved ciphers and modes, with authentication, are to be used. Decrypt
// accepts CBC, which has no MAC, AES-128, which is legacy, and 3DES, which is disallowed, as nothing unregisters them.
// The providers restrict them with their EncryptionPolicy.
func init() {
	RegisterDecrypter(AES128CBC)
	RegisterDecrypter(AES192CBC)
	RegisterDecrypter(AES256CBC)
	RegisterDecrypter(TripleDES)
}

func appendPadding(buf []byte, blockSize int) []byte {
	paddingBytes := blockSize - (len(buf) % blockSize)
	padding := make([]byte, paddingBytes)
	padding[len(padding)-1] = byte(paddingBytes) //nolint:gosec // paddingBytes is at most blockSize which is at most 16.

	return append(buf, padding...)
}

// stripPadding removes the padding of XML Encryption §5.2 from buf: the last byte is the number of bytes of
// padding, which is from one to blockSize, and the bytes before it are arbitrary. They aren't checked, because
// unlike PKCS #7 XML Encryption lets them take any value, and common senders such as Apache Santuario and .NET's
// EncryptedXml pad with random bytes (ISO 10126). A plaintext that is a whole number of blocks has a whole block
// of padding, so an empty one is a single block of it.
//
// The last byte is secret, so the check doesn't branch on it: whether it is in range is computed with constant
// time comparisons, and only that one bit, which the error reveals anyway, is branched on. Every failure returns
// ErrDecryptionFailed.
//
// ASVS v5.0.0-11.2.4, v5.0.0-11.2.5: a comparison must not short-circuit on a secret, and a failure must not become a
// padding oracle. The padding is checked in constant time, and every failure is the same error.
func stripPadding(buf []byte, blockSize int) ([]byte, error) {
	// The length of buf and blockSize are public, so branching on them reveals nothing.
	if len(buf) == 0 || len(buf)%blockSize != 0 {
		return nil, ErrDecryptionFailed
	}

	// buf holds at least one block, so a count of at most blockSize is never more than its length.
	paddingBytes := int(buf[len(buf)-1])

	valid := subtle.ConstantTimeLessOrEq(1, paddingBytes) & subtle.ConstantTimeLessOrEq(paddingBytes, blockSize)
	if valid != 1 {
		return nil, ErrDecryptionFailed
	}

	return buf[:len(buf)-paddingBytes], nil
}
