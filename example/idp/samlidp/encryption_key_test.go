package samlidp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
)

func TestServerPublishesEncryptionKey(t *testing.T) {
	current, previous := newEncryptionKeyPair(t), newEncryptionKeyPair(t)

	options := Options{
		Certificate: mustParseCertificate(golden.Get(t, "idp_cert.pem")),
		Key:         mustParsePrivateKey(golden.Get(t, "idp_key.pem")),
		Store:       &MemoryStore{},
		URL:         url.URL{Scheme: "https", Host: "idp.example.com"},

		EncryptionCertificate: current.Certificate,
		EncryptionKey:         current.Key,
		DecryptionKeys:        []saml.DecryptionKey{previous},
	}

	server, err := New(options)
	require.NoError(t, err)
	assert.Equal(t, server.Config.DecryptionKeys, []saml.DecryptionKey{previous})

	var encryption []string

	for _, descriptor := range server.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors {
		if descriptor.Use == "encryption" {
			encryption = append(encryption, descriptor.KeyInfo.X509Data.X509Certificates[0].Data)
		}
	}

	assert.Equal(t, []string{base64.StdEncoding.EncodeToString(current.Certificate.Raw)}, encryption)

	options.EncryptionKey = previous.Key
	_, err = New(options)
	assert.EqualError(t, err, "IdentityProviderConfig.EncryptionKey: the private key is not that of the certificate")
}

func newEncryptionKeyPair(t *testing.T) saml.DecryptionKey {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "idp"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return saml.DecryptionKey{Certificate: cert, Key: key}
}
