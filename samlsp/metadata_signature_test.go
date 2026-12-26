// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

func metadataSigningTest(t *testing.T) (*IdentityProviderTest, *saml.MetadataVerifier) {
	t.Helper()

	test := NewIdentityProviderTest(t)
	key, cert := negotiationKey()
	test.Config().SigningKeys[0].Signer = key
	test.Config().SigningKeys[0].Certificate = cert

	return test, &saml.MetadataVerifier{Clock: testClock{}, Certificates: []*x509.Certificate{cert}}
}

func signMetadataXML(t *testing.T, data string) string {
	t.Helper()

	return signMetadataXMLWith(t, data, dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList(""))
}

func signMetadataXMLWith(t *testing.T, data string, canonicalizer dsig.Canonicalizer) string {
	t.Helper()

	key, cert := negotiationKey()

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(data))

	signingContext, err := dsig.NewSigningContext(key, [][]byte{cert.Raw})
	require.NoError(t, err)

	signingContext.Canonicalizer = canonicalizer

	signed, err := signingContext.SignEnveloped(doc.Root())
	require.NoError(t, err)

	last := len(signed.Child) - 1
	signature := signed.Child[last]
	signed.RemoveChildAt(last)
	signed.InsertChildAt(0, signature)
	doc.SetRoot(signed)

	out, err := doc.WriteToString()
	require.NoError(t, err)

	return out
}

func xmlsec1Metadata(t *testing.T, data []byte) (xmlsec1, path, keyPath, certPath string) {
	t.Helper()

	xmlsec1, keyPath, certPath = xmlsec1Keys(t)

	path = filepath.Join(t.TempDir(), "metadata.xml")
	require.NoError(t, os.WriteFile(path, data, 0o600))

	return xmlsec1, path, keyPath, certPath
}
