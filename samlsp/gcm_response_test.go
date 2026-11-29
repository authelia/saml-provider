package samlsp

import (
	"crypto/rsa"
	"crypto/x509"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/xmlenc"
)

// withGCMEncryptedAssertion returns response with the EncryptedData of its EncryptedAssertion decrypted with key and
// encrypted again with AES-128-GCM to cert. The response from testshib that the tests use is not signed, and its
// assertion is in AES-128-CBC, which the service provider refuses to decrypt when nothing that verifies covers the
// ciphertext (errata E93). The plaintext is encrypted as it was, so the signature of the assertion still verifies.
func withGCMEncryptedAssertion(t *testing.T, response []byte, key *rsa.PrivateKey, cert *x509.Certificate) []byte {
	t.Helper()

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(response))

	encryptedDataEl := doc.Root().FindElement("./EncryptedAssertion/EncryptedData")
	require.NotNil(t, encryptedDataEl)

	plaintext, err := xmlenc.Decrypt(key, encryptedDataEl)
	require.NoError(t, err)

	encrypter := xmlenc.OAEP()
	encrypter.BlockCipher = xmlenc.AES128GCM

	reencrypted, err := encrypter.Encrypt(cert, plaintext, nil)
	require.NoError(t, err)
	reencrypted.CreateAttr("Type", "http://www.w3.org/2001/04/xmlenc#Element")

	parent := encryptedDataEl.Parent()
	index := encryptedDataEl.Index()
	parent.RemoveChildAt(index)
	parent.InsertChildAt(index, reencrypted)

	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	return buf
}
