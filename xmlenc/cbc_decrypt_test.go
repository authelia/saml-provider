package xmlenc

import (
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func cbcElement(cipher BlockCipher, ciphertext []byte) *etree.Element {
	el := etree.NewElement("EncryptedData")
	el.CreateElement("EncryptionMethod").CreateAttr("Algorithm", cipher.Algorithm())
	el.CreateElement("CipherData").CreateElement("CipherValue").SetText(base64.StdEncoding.EncodeToString(ciphertext))

	return el
}

func TestCBCDecryptRejectsCiphertextOfInvalidLength(t *testing.T) {
	for _, tc := range []struct {
		name      string
		cipher    BlockCipher
		blockSize int
	}{
		{"aes-128", AES128CBC, 16},
		{"aes-192", AES192CBC, 16},
		{"aes-256", AES256CBC, 16},
		{"3des", TripleDES, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := make([]byte, tc.cipher.KeySize())
			for size := 0; size < 3*tc.blockSize+2; size++ {
				plaintext, err := tc.cipher.Decrypt(key, cbcElement(tc.cipher, make([]byte, size)))
				assert.True(t, err != nil || size%tc.blockSize == 0 && size > tc.blockSize, "size %d: %q", size, plaintext)
			}
		})
	}
}

func TestTripleDESIsThreeKeyTripleDES(t *testing.T) {
	assert.Equal(t, 24, TripleDES.KeySize())
	assert.Equal(t, "http://www.w3.org/2001/04/xmlenc#tripledes-cbc", TripleDES.Algorithm())

	_, err := TripleDES.Decrypt(make([]byte, 8), cbcElement(TripleDES, make([]byte, 16)))
	assert.ErrorContains(t, err, "expected key to be 24 bytes")
}

// The ciphertext was produced by OpenSSL, independently of this package:
//
//	openssl enc -des-ede3-cbc -provider legacy -provider default -nopad -K <key> -iv <iv> -in <padded plaintext>
func TestTripleDESDecryptsOpenSSLCiphertext(t *testing.T) {
	key, err := hex.DecodeString("0123456789abcdeffedcba9876543210f0e1d2c3b4a59687")
	require.NoError(t, err)
	ciphertext, err := hex.DecodeString("a1b2c3d4e5f60718" + "37b247b7d79271079ff107be5f49009ab7fde1abe673e918")
	require.NoError(t, err)

	plaintext, err := TripleDES.Decrypt(key, cbcElement(TripleDES, ciphertext))
	require.NoError(t, err)
	assert.Equal(t, "<saml:Assertion/>", string(plaintext))
}

func TestTripleDESRoundTrip(t *testing.T) {
	key := make([]byte, TripleDES.KeySize())
	for i := range key {
		key[i] = byte(i * 7)
	}

	el, err := TripleDES.Encrypt(key, []byte("hello world"), nil)
	require.NoError(t, err)
	plaintext, err := TripleDES.Decrypt(key, el)
	require.NoError(t, err)
	assert.Equal(t, "hello world", string(plaintext))
}

// XML Encryption §5.2: the last byte of the plaintext is the number of bytes of padding, which is at least one and
// at most a block. A larger number would otherwise remove that many bytes of the content, up to 255 of them.
func TestCBCDecryptRejectsPaddingLongerThanABlock(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cipher CBC
	}{
		{"aes-128", AES128CBC.(CBC)},
		{"aes-192", AES192CBC.(CBC)},
		{"aes-256", AES256CBC.(CBC)},
		{"3des", TripleDES.(CBC)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := make([]byte, tc.cipher.KeySize())
			for i := range key {
				key[i] = byte(i * 7)
			}

			block, err := tc.cipher.cipher(key)
			require.NoError(t, err)

			blockSize := block.BlockSize()
			content := strings.Repeat("<saml:Assertion/>", 16)[:17*blockSize]

			for last := range 256 {
				// The last block is all padding, whatever its last byte claims.
				padded := append([]byte(content), make([]byte, blockSize)...)
				padded[len(padded)-1] = byte(last)

				ciphertext := make([]byte, blockSize+len(padded))
				cipher.NewCBCEncrypter(block, ciphertext[:blockSize]).CryptBlocks(ciphertext[blockSize:], padded) //nolint:gosec // A fixed IV makes the test deterministic.

				plaintext, err := tc.cipher.Decrypt(key, cbcElement(tc.cipher, ciphertext))

				switch {
				case last == 0, last > blockSize:
					assert.ErrorIs(t, err, ErrDecryptionFailed, "padding of %d bytes: %q", last, plaintext)
					assert.EqualError(t, err, ErrDecryptionFailed.Error())
				default:
					require.NoError(t, err)
					assert.Equal(t, content+string(make([]byte, blockSize-last)), string(plaintext))
				}
			}
		})
	}
}

// Every padding that is not valid gives the same error, whatever is wrong with it, so that the error tells a
// sender of modified ciphertexts nothing about the byte that was decrypted.
func TestStripPaddingReportsOneError(t *testing.T) {
	block := func(blockSize int, last byte) []byte {
		buf := make([]byte, blockSize)
		buf[blockSize-1] = last

		return buf
	}

	for _, tc := range []struct {
		name      string
		buf       []byte
		blockSize int
	}{
		{"empty", nil, 16},
		{"not a whole number of blocks", []byte{1}, 16},
		{"zero", block(16, 0), 16},
		{"one more than a block", block(16, 17), 16},
		{"two blocks", block(16, 32), 16},
		{"largest", block(16, 255), 16},
		{"zero in two blocks", append(block(16, 16), block(16, 0)...), 16},
		{"one more than a block in two blocks", append(block(16, 16), block(16, 17)...), 16},
		{"3des zero", block(8, 0), 8},
		{"3des one more than a block", block(8, 9), 8},
		{"3des one more than a block in two blocks", append(block(8, 8), block(8, 9)...), 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plaintext, err := stripPadding(tc.buf, tc.blockSize)
			assert.Nil(t, plaintext)
			assert.True(t, errors.Is(err, ErrDecryptionFailed), "%v", err)
			assert.EqualError(t, err, ErrDecryptionFailed.Error())
		})
	}
}

// XML Encryption §5.2: the bytes of padding before the last are arbitrary, and the padding may be a whole block,
// which it is when the plaintext is a whole number of blocks.
func TestStripPaddingAcceptsEveryValidCount(t *testing.T) {
	for _, blockSize := range []int{8, 16} {
		for blocks := 1; blocks <= 3; blocks++ {
			for n := 1; n <= blockSize; n++ {
				buf := make([]byte, blocks*blockSize)
				// The padding bytes before the last are arbitrary.
				for i := range buf {
					buf[i] = 0xa5
				}

				buf[len(buf)-1] = byte(n)

				plaintext, err := stripPadding(buf, blockSize)
				require.NoError(t, err)
				assert.Equal(t, buf[:len(buf)-n], plaintext)
			}
		}
	}
}

// An empty plaintext is padded to one whole block of padding, which XML Encryption §5.2 allows.
func TestCBCRoundTripEmptyPlaintext(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cipher BlockCipher
	}{
		{"aes-128", AES128CBC},
		{"aes-192", AES192CBC},
		{"aes-256", AES256CBC},
		{"3des", TripleDES},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := make([]byte, tc.cipher.KeySize())
			for i := range key {
				key[i] = byte(i * 7)
			}

			el, err := tc.cipher.Encrypt(key, []byte{}, nil)
			require.NoError(t, err)

			plaintext, err := tc.cipher.Decrypt(key, el)
			require.NoError(t, err)
			assert.Empty(t, plaintext)
		})
	}
}

// A ciphertext of only the IV holds no padding, which is told from its length and not from what it decrypts to.
func TestCBCDecryptRejectsCiphertextOfOnlyTheIV(t *testing.T) {
	_, err := AES128CBC.Decrypt(make([]byte, 16), cbcElement(AES128CBC, make([]byte, 16)))
	assert.EqualError(t, err, "ciphertext too short")
}

// A GCM ciphertext which fails authentication gives the same error as a CBC ciphertext whose padding is not
// valid.
func TestGCMDecryptAuthenticationFailureIsDecryptionFailed(t *testing.T) {
	key := make([]byte, AES128GCM.KeySize())

	el, err := AES128GCM.Encrypt(key, []byte("<a/>"), nil)
	require.NoError(t, err)

	value := el.FindElement("./CipherData/CipherValue")
	buf, err := base64.StdEncoding.DecodeString(value.Text())
	require.NoError(t, err)

	buf[len(buf)-1] ^= 1
	value.SetText(base64.StdEncoding.EncodeToString(buf))

	_, err = AES128GCM.Decrypt(key, el)
	assert.ErrorIs(t, err, ErrDecryptionFailed)
	assert.EqualError(t, err, ErrDecryptionFailed.Error())
}
