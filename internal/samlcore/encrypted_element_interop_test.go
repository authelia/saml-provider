// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestXMLSec1DecryptsEncryptedElements(t *testing.T) {
	xmlsec1, keyPath, _ := xmlsec1Keys(t)

	attribute := saml.Attribute{
		Name:       "urn:oid:0.9.2342.19200300.100.1.3",
		NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
		Values:     []saml.AttributeValue{{Type: "xs:string", Value: "alice@example.com"}},
	}

	for name, methods := range interopEncryptionMethods {
		t.Run(name, func(t *testing.T) {
			encrypter := testElementEncrypter(t, methods...)

			encryptedID, err := encrypter.EncryptNameID(&testEncryptedNameID)
			require.NoError(t, err)

			encryptedAttribute, err := encrypter.EncryptAttribute(&attribute)
			require.NoError(t, err)

			for want, el := range map[string]*etree.Element{">p-1234</saml:NameID>": encryptedID, ">alice@example.com</saml:AttributeValue>": encryptedAttribute} {
				doc := etree.NewDocument()
				doc.SetRoot(el)

				path := filepath.Join(t.TempDir(), "encrypted.xml")
				require.NoError(t, doc.WriteToFile(path))

				out, err := exec.Command(xmlsec1, "--decrypt", "--lax-key-search", "--privkey-pem", keyPath, path).CombinedOutput()
				require.NoError(t, err, "xmlsec1: %s", out)

				assert.Contains(t, string(out), want)
				assert.False(t, strings.Contains(string(out), "EncryptedData"))
			}
		})
	}
}

func xmlsec1Keys(t *testing.T) (xmlsec1, keyPath, certPath string) {
	t.Helper()

	xmlsec1, err := exec.LookPath("xmlsec1")
	if err != nil {
		t.Skip("xmlsec1 is not installed")
	}

	key, cert := negotiationKey()
	dir := t.TempDir()

	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	keyPath, certPath = filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem")
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o600))

	return xmlsec1, keyPath, certPath
}
