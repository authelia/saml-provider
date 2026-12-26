// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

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

func TestCBCDecryptRejectsCiphertextOfInvalidLength(t *testing.T) {
	testCases := []struct {
		name          string
		haveCipher    BlockCipher
		haveBlockSize int
	}{
		{"AES128", AES128CBC, 16},
		{"AES192", AES192CBC, 16},
		{"AES256", AES256CBC, 16},
		{"N3des", TripleDES, 8},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key := make([]byte, tc.haveCipher.KeySize())
			for size := 0; size < 3*tc.haveBlockSize+2; size++ {
				plaintext, err := tc.haveCipher.Decrypt(key, cbcElement(tc.haveCipher, make([]byte, size)))
				assert.True(t, err != nil || size%tc.haveBlockSize == 0 && size > tc.haveBlockSize, "size %d: %q", size, plaintext)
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

func TestCBCDecryptRejectsPaddingLongerThanABlock(t *testing.T) {
	testCases := []struct {
		name string
		have CBC
	}{
		{"AES128", AES128CBC.(CBC)},
		{"AES192", AES192CBC.(CBC)},
		{"AES256", AES256CBC.(CBC)},
		{"N3des", TripleDES.(CBC)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key := make([]byte, tc.have.KeySize())
			for i := range key {
				key[i] = byte(i * 7)
			}

			block, err := tc.have.cipher(key)
			require.NoError(t, err)

			blockSize := block.BlockSize()
			content := strings.Repeat("<saml:Assertion/>", 16)[:17*blockSize]

			for last := range 256 {
				padded := append([]byte(content), make([]byte, blockSize)...)
				padded[len(padded)-1] = byte(last)

				ciphertext := make([]byte, blockSize+len(padded))
				cipher.NewCBCEncrypter(block, ciphertext[:blockSize]).CryptBlocks(ciphertext[blockSize:], padded) //nolint:gosec // A fixed IV makes the test deterministic.

				plaintext, err := tc.have.Decrypt(key, cbcElement(tc.have, ciphertext))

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

func TestStripPaddingReportsOneError(t *testing.T) {
	block := func(blockSize int, last byte) []byte {
		buf := make([]byte, blockSize)
		buf[blockSize-1] = last

		return buf
	}

	testCases := []struct {
		name          string
		haveBuf       []byte
		haveBlockSize int
	}{
		{"Empty", nil, 16},
		{"NotAWholeNumberOfBlocks", []byte{1}, 16},
		{"Zero", block(16, 0), 16},
		{"OneMoreThanABlock", block(16, 17), 16},
		{"TwoBlocks", block(16, 32), 16},
		{"Largest", block(16, 255), 16},
		{"ZeroInTwoBlocks", append(block(16, 16), block(16, 0)...), 16},
		{"OneMoreThanABlockInTwoBlocks", append(block(16, 16), block(16, 17)...), 16},
		{"N3desZero", block(8, 0), 8},
		{"N3desOneMoreThanABlock", block(8, 9), 8},
		{"N3desOneMoreThanABlockInTwoBlocks", append(block(8, 8), block(8, 9)...), 8},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			plaintext, err := stripPadding(tc.haveBuf, tc.haveBlockSize)
			assert.Nil(t, plaintext)
			assert.True(t, errors.Is(err, ErrDecryptionFailed), "%v", err)
			assert.EqualError(t, err, ErrDecryptionFailed.Error())
		})
	}
}

func TestStripPaddingAcceptsEveryValidCount(t *testing.T) {
	for _, blockSize := range []int{8, 16} {
		for blocks := 1; blocks <= 3; blocks++ {
			for n := 1; n <= blockSize; n++ {
				buf := make([]byte, blocks*blockSize)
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

func TestCBCRoundTripEmptyPlaintext(t *testing.T) {
	testCases := []struct {
		name string
		have BlockCipher
	}{
		{"AES128", AES128CBC},
		{"AES192", AES192CBC},
		{"AES256", AES256CBC},
		{"N3des", TripleDES},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key := make([]byte, tc.have.KeySize())
			for i := range key {
				key[i] = byte(i * 7)
			}

			el, err := tc.have.Encrypt(key, []byte{}, nil)
			require.NoError(t, err)

			plaintext, err := tc.have.Decrypt(key, el)
			require.NoError(t, err)
			assert.Empty(t, plaintext)
		})
	}
}

func TestCBCDecryptRejectsCiphertextOfOnlyTheIV(t *testing.T) {
	_, err := AES128CBC.Decrypt(make([]byte, 16), cbcElement(AES128CBC, make([]byte, 16)))
	assert.EqualError(t, err, "ciphertext too short")
}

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

func cbcElement(cipher BlockCipher, ciphertext []byte) *etree.Element {
	el := etree.NewElement("EncryptedData")
	el.CreateElement("EncryptionMethod").CreateAttr("Algorithm", cipher.Algorithm())
	el.CreateElement("CipherData").CreateElement("CipherValue").SetText(base64.StdEncoding.EncodeToString(ciphertext))

	return el
}
