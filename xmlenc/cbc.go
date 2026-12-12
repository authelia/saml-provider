package xmlenc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" //nolint: gosec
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
func (e CBC) Encrypt(key interface{}, plaintext []byte, _ []byte) (*etree.Element, error) {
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
func (e CBC) Decrypt(key interface{}, ciphertextEl *etree.Element) ([]byte, error) {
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

var (
	// AES128CBC implements AES128-CBC symetric key mode for encryption and decryption.
	AES128CBC BlockCipher = CBC{
		keySize:   16,
		algorithm: "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
		cipher:    aes.NewCipher,
	}

	// AES192CBC implements AES192-CBC symetric key mode for encryption and decryption.
	AES192CBC BlockCipher = CBC{
		keySize:   24,
		algorithm: "http://www.w3.org/2001/04/xmlenc#aes192-cbc",
		cipher:    aes.NewCipher,
	}

	// AES256CBC implements AES256-CBC symetric key mode for encryption and decryption.
	AES256CBC BlockCipher = CBC{
		keySize:   32,
		algorithm: "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
		cipher:    aes.NewCipher,
	}

	// TripleDES implements 3DES in CBC mode for encryption and decryption.
	TripleDES BlockCipher = CBC{
		keySize:   24,
		algorithm: "http://www.w3.org/2001/04/xmlenc#tripledes-cbc",
		cipher:    des.NewTripleDESCipher,
	}
)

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

// stripPadding removes the padding of XML Encryption §5.2 from buf: the last byte is the number of bytes of
// padding, which is from one to blockSize, and the bytes before it are arbitrary. They aren't checked, because
// unlike PKCS #7 XML Encryption lets them take any value, and common senders such as Apache Santuario and .NET's
// EncryptedXml pad with random bytes (ISO 10126). A plaintext that is a whole number of blocks has a whole block
// of padding, so an empty one is a single block of it.
//
// The last byte is secret, so the check doesn't branch on it: whether it is in range is computed with constant
// time comparisons, and only that one bit, which the error reveals anyway, is branched on. Every failure returns
// ErrDecryptionFailed.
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
