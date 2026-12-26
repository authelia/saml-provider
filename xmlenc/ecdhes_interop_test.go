// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlenc

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestXMLSec1DecryptsECDHES(t *testing.T) {
	xmlsec1 := xmlsec1Path(t)

	RandReader = rand.Reader

	testCases := []struct {
		name string
		have elliptic.Curve
	}{{name: "P256", have: elliptic.P256()}, {name: "P384", have: elliptic.P384()}, {name: "P521", have: elliptic.P521()}}

	for _, group := range testCases {
		for _, wrap := range []AESKeyWrap{AES128KW, AES192KW, AES256KW} {
			cipherTestCases := []struct {
				name       string
				haveCipher BlockCipher
				haveDigest DigestMethod
			}{{"AES128GCM", AES128GCM, SHA256}, {"AES256GCM", AES256GCM, SHA384}, {"AES256CBC", AES256CBC, SHA512}}

			for _, tc := range cipherTestCases {
				t.Run(fmt.Sprintf("%s/KW%d/%s", group.name, wrap.KeySize()*8, tc.name), func(t *testing.T) {
					key, cert := ecTestCertificate(t, group.have)

					der, err := x509.MarshalPKCS8PrivateKey(key)
					require.NoError(t, err)

					dir := t.TempDir()
					keyPath := writePEM(t, dir, "key.pem", "PRIVATE KEY", der)
					certPath := writePEM(t, dir, "cert.pem", "CERTIFICATE", cert.Raw)

					el, err := ECDHES{BlockCipher: tc.haveCipher, KeyWrap: wrap, DigestMethod: tc.haveDigest}.Encrypt(cert, []byte(`<secret xmlns="urn:example">alice</secret>`), nil)
					require.NoError(t, err)

					el.CreateAttr("Type", "http://www.w3.org/2001/04/xmlenc#Element")

					root := etree.NewElement("root")
					root.AddChild(el)

					doc := etree.NewDocument()
					doc.SetRoot(root)

					path := filepath.Join(dir, "encrypted.xml")
					require.NoError(t, doc.WriteToFile(path))

					args := append([]string{"--decrypt"}, xmlsec1ECDHOptions...)
					args = append(args, "--lax-key-search", "--privkey-pem", keyPath+","+certPath, path)

					out, err := exec.Command(xmlsec1, args...).CombinedOutput()
					require.NoError(t, err, "xmlsec1: %s", out)
					assert.Contains(t, string(out), `>alice</secret>`)
					assert.False(t, strings.Contains(string(out), "EncryptedData"))
				})
			}
		}
	}
}

func TestDecryptsECDHESOfXMLSec1(t *testing.T) {
	xmlsec1 := xmlsec1Path(t)

	recipient, _ := ecTestCertificate(t, elliptic.P256())
	originator, _ := ecTestCertificate(t, elliptic.P256())

	originatorDER, err := x509.MarshalPKCS8PrivateKey(originator)
	require.NoError(t, err)

	recipientDER, err := x509.MarshalPKIXPublicKey(&recipient.PublicKey)
	require.NoError(t, err)

	dir := t.TempDir()
	originatorPath := writePEM(t, dir, "originator.pem", "PRIVATE KEY", originatorDER)
	recipientPath := writePEM(t, dir, "recipient.pem", "PUBLIC KEY", recipientDER)

	templatePath, dataPath, outPath := filepath.Join(dir, "template.xml"), filepath.Join(dir, "data.xml"), filepath.Join(dir, "out.xml")
	require.NoError(t, os.WriteFile(templatePath, []byte(xmlsec1ECDHTemplate), 0o600))
	require.NoError(t, os.WriteFile(dataPath, []byte(`<secret xmlns="urn:example">bob</secret>`), 0o600))

	args := append([]string{"--encrypt"}, xmlsec1ECDHOptions...)
	args = append(args, "--session-key", "aes-128", "--privkey-pem:originator", originatorPath,
		"--pubkey-pem:recipient", recipientPath, "--xml-data", dataPath, "--output", outPath, templatePath)

	out, err := exec.Command(xmlsec1, args...).CombinedOutput()
	require.NoError(t, err, "xmlsec1: %s", out)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromFile(outPath))

	encryptedData := doc.FindElement("//EncryptedData")
	require.NotNil(t, encryptedData)

	plaintext, err := Decrypt(recipient, encryptedData)
	require.NoError(t, err)
	assert.Equal(t, string(plaintext), `<secret xmlns="urn:example">bob</secret>`)

	encryptedData.FindElement(".//ConcatKDFParams").CreateAttr("PartyUInfo", "00")

	_, err = Decrypt(recipient, encryptedData)
	assert.ErrorContains(t, err, "integrity")
}

func xmlsec1Path(t *testing.T) string {
	t.Helper()

	xmlsec1, err := exec.LookPath("xmlsec1")
	if err != nil {
		t.Skip("xmlsec1 is not installed")
	}

	return xmlsec1
}

func writePEM(t *testing.T, dir, name, blockType string, der []byte) string {
	t.Helper()

	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600))

	return path
}
