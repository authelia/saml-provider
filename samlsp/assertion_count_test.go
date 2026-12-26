// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto"
	"crypto/rsa"
	"encoding/xml"
	"io"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestSPRefusesUnsignedResponseWithAssertionsBeforeDecryption(t *testing.T) {
	sp, decryptions := countingSP(t)
	plaintext := []byte(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="id-a" Version="2.0"/>`)
	encrypted := encryptedAssertionTo(t, spConfig(sp).Certificate, plaintext)

	testCases := []struct {
		name     string
		have     []string
		expected string
	}{
		{"TwoEncryptedAssertions", []string{encrypted, encrypted}, "2"},
		{"AnAssertionAndAnEncryptedAssertion", []string{unsignedResponseAssertion, encrypted}, "2"},
		{"TwoAssertions", []string{unsignedResponseAssertion, unsignedResponseAssertion}, "2"},
		{"ManyEncryptedAssertions", []string{encrypted, encrypted, encrypted, encrypted, encrypted}, "5"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			decryptions.Store(0)

			_, err := sp.ParseXMLResponse(context.Background(), unsignedResponseWith(t, sp, tc.have...), []string{"id-1"}, spConfig(sp).AcsURL)
			require.Error(t, err)
			assert.EqualError(t, privateError(err), unsignedResponseAssertionsError+tc.expected)
			assert.Equal(t, int32(0), decryptions.Load())
		})
	}

	t.Run("OneEncryptedAssertion", func(t *testing.T) {
		decryptions.Store(0)

		_, err := sp.ParseXMLResponse(context.Background(), unsignedResponseWith(t, sp, encrypted), []string{"id-1"}, spConfig(sp).AcsURL)
		require.Error(t, err)
		assert.NotContains(t, privateError(err).Error(), unsignedResponseAssertionsError)
		assert.Positive(t, decryptions.Load())
	})
}

type countingKey struct {
	*rsa.PrivateKey

	decryptions *atomic.Int32
}

func (k countingKey) Decrypt(rand io.Reader, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	k.decryptions.Add(1)

	return k.PrivateKey.Decrypt(rand, ciphertext, opts)
}

func countingSP(t *testing.T) (*Provider, *atomic.Int32) {
	t.Helper()

	test := NewServiceProviderTest(t)
	decryptions := &atomic.Int32{}
	sp := &Provider{Store: &Store{
		IDPMetadata: &saml.EntityDescriptor{},
	}, Config: &Config{
		Clock:       testClock{},
		Key:         countingKey{PrivateKey: test.Key, decryptions: decryptions},
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://sp.example.com/saml2/metadata"),
		AcsURL:      mustParseURL("https://sp.example.com/saml2/acs"),
	}}
	require.NoError(t, xml.Unmarshal(test.IDPMetadata, spStore(sp).IDPMetadata))

	return sp, decryptions
}
