package xmlenc

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"io"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countingReader returns bytes that are never zero, so that one which wasn't read stands out.
type countingReader struct{ next byte }

func (r *countingReader) Read(p []byte) (int, error) {
	for i := range p {
		r.next = r.next%255 + 1
		p[i] = r.next
	}

	return len(p), nil
}

func setRandReader(t *testing.T, r io.Reader) {
	t.Helper()

	before := RandReader
	RandReader = r

	t.Cleanup(func() { RandReader = before })
}

// An io.Reader may return fewer bytes than it was asked for without an error. The rest of a key, an initialization
// vector or an ID must not be left zero then.
func TestShortReadsOfRandReader(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	encrypters := map[string]func() (*etree.Element, error){
		"CBC": func() (*etree.Element, error) { return AES128CBC.Encrypt(make([]byte, 16), []byte("plaintext"), nil) },
		"GCM": func() (*etree.Element, error) { return AES128GCM.Encrypt(make([]byte, 16), []byte("plaintext"), nil) },
		"RSA": func() (*etree.Element, error) { return OAEP().Encrypt(&privateKey.PublicKey, []byte("plaintext"), nil) },
	}

	for name, encrypt := range encrypters {
		t.Run(name, func(t *testing.T) {
			setRandReader(t, iotest.OneByteReader(&countingReader{}))

			el, err := encrypt()
			require.NoError(t, err)

			for _, id := range append(el.FindElements("//[@Id]"), el) {
				if value := id.SelectAttrValue("Id", ""); value != "" {
					assert.NotContains(t, value, "0000", "the ID")
				}
			}

			if name == "CBC" {
				ciphertext, err := base64.StdEncoding.DecodeString(el.FindElement(".//CipherValue").Text())
				require.NoError(t, err)
				assert.NotContains(t, ciphertext[:16], byte(0), "the initialization vector")
			}

			// A source that ends too early is an error.
			RandReader = io.LimitReader(&countingReader{}, 5)

			_, err = encrypt()
			assert.True(t, errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF), "%v", err)
		})
	}
}

// The registries may be written to while something is decrypted.
func TestRegisterWhileDecrypting(t *testing.T) {
	key := make([]byte, 16)

	el, err := AES128GCM.Encrypt(key, []byte("plaintext"), nil)
	require.NoError(t, err)

	var wg sync.WaitGroup

	for range 4 {
		wg.Go(func() {
			for range 100 {
				RegisterDecrypter(AES128GCM)
				RegisterDigestMethod(SHA256)
			}
		})
		wg.Go(func() {
			for range 100 {
				_, err := Decrypt(key, el)
				assert.NoError(t, err)

				_, ok := digestMethodFor(SHA256.Algorithm())
				assert.True(t, ok)
			}
		})
	}

	wg.Wait()
}
