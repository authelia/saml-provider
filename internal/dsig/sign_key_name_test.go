// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dsig

import (
	"crypto/x509"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSignWithKeyName(t *testing.T) {
	for _, keyName := range []string{"", "CN=idp.example.com,O=Example"} {
		t.Run(keyName, func(t *testing.T) {
			randomKeyStore := RandomKeyStoreForTest().(*MemoryX509KeyStore)
			ctx, err := NewSigningContext(randomKeyStore.privateKey, [][]byte{randomKeyStore.cert})
			require.NoError(t, err)

			ctx.KeyName = keyName

			el := &etree.Element{Tag: "Root"}
			el.CreateAttr("ID", "id-1")

			signed, err := ctx.SignEnveloped(el)
			require.NoError(t, err)

			keyInfo := signed.FindElement("./Signature/KeyInfo")
			require.NotNil(t, keyInfo)

			var tags []string

			for _, child := range keyInfo.ChildElements() {
				tags = append(tags, child.Space+":"+child.Tag)
			}

			if keyName == "" {
				assert.Equal(t, []string{"ds:X509Data"}, tags)
			} else {
				assert.Equal(t, []string{"ds:KeyName", "ds:X509Data"}, tags)
				assert.Equal(t, keyName, keyInfo.SelectElement("KeyName").Text())
			}

			cert, err := x509.ParseCertificate(randomKeyStore.cert)
			require.NoError(t, err)

			validation := NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
			_, err = validation.Validate(signed)
			require.NoError(t, err)
		})
	}
}
