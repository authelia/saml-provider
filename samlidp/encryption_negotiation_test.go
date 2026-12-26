// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto"
	"crypto/rsa"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
	"authelia.com/provider/saml/xmlenc"
)

func TestIDPNegotiatesEncryptionWithServiceProvider(t *testing.T) {
	defaults := negotiated{content: aes128GCM, keyTransport: rsaOAEP, digest: digestSHA1}
	with := func(change func(*negotiated)) negotiated {
		n := defaults
		change(&n)

		return n
	}

	for _, tc := range []struct {
		name    string
		methods []saml.EncryptionMethod
		want    negotiated
	}{
		{"nothing listed", nil, defaults},
		{"only content listed", []saml.EncryptionMethod{method(aes256CBC)}, with(func(n *negotiated) { n.content = aes256CBC })},
		{"only key transport listed", []saml.EncryptionMethod{method(rsaOAEP)}, defaults},
		{"aes-256-gcm only", []saml.EncryptionMethod{method(aes256GCM)}, with(func(n *negotiated) { n.content = aes256GCM })},
		{"aes-192-gcm preferred", []saml.EncryptionMethod{method(aes192GCM), method(aes128CBC)}, with(func(n *negotiated) { n.content = aes192GCM })},
		{"unsupported content skipped", []saml.EncryptionMethod{method(tripleDES), method(camellia128CBC), method(aes128GCM)}, with(func(n *negotiated) { n.content = aes128GCM })},
		{"unrecognised algorithm ignored", []saml.EncryptionMethod{method("urn:example:unknown"), method(rsaOAEP)}, defaults},
		{"key size that cannot be skipped", []saml.EncryptionMethod{{Algorithm: aes256GCM, KeySize: 128}, method(aes192GCM)}, with(func(n *negotiated) { n.content = aes192GCM })},
		{"key size that matches", []saml.EncryptionMethod{{Algorithm: aes256GCM, KeySize: 256}}, with(func(n *negotiated) { n.content = aes256GCM })},
		{"mgf1p with sha-256", []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestSHA256, "")}, with(func(n *negotiated) { n.digest = digestSHA256 })},
		{"mgf1p with sha-384", []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestSHA384, "")}, with(func(n *negotiated) { n.digest = digestSHA384 })},
		{"mgf1p with the xml encryption identifier of sha-384", []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestXMLEnc384, "")}, with(func(n *negotiated) { n.digest = digestXMLEnc384 })},
		{"mgf1p with sha-512", []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestSHA512, "")}, with(func(n *negotiated) { n.digest = digestSHA512 })},
		{"mgf1p with explicit sha-1", []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestSHA1, "")}, defaults},
		{"legacy digest identifier written as standard", []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestLegacy256, "")}, with(func(n *negotiated) { n.digest = digestSHA256 })},
		{"unsupported digest skipped", []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestRIPEMD160, ""), oaepMethod(rsaOAEP, digestSHA256, "")}, with(func(n *negotiated) { n.digest = digestSHA256 })},
		{"pkcs1 v1.5 skipped", []saml.EncryptionMethod{method(rsaPKCS1v15), method(rsaOAEP)}, defaults},
		{"xmlenc11 rsa-oaep defaults", []saml.EncryptionMethod{method(rsaOAEP11)}, with(func(n *negotiated) { n.keyTransport, n.mgf = rsaOAEP11, mgf1SHA1 })},
		{"xmlenc11 rsa-oaep preferred", []saml.EncryptionMethod{method(rsaOAEP11), method(rsaOAEP)}, with(func(n *negotiated) { n.keyTransport, n.mgf = rsaOAEP11, mgf1SHA1 })},
		{"xmlenc11 rsa-oaep with sha-256", []saml.EncryptionMethod{oaepMethod(rsaOAEP11, digestSHA256, mgf1SHA256)}, with(func(n *negotiated) { n.keyTransport, n.digest, n.mgf = rsaOAEP11, digestSHA256, mgf1SHA256 })},
		{"xmlenc11 rsa-oaep with sha-384", []saml.EncryptionMethod{oaepMethod(rsaOAEP11, digestSHA384, mgf1SHA384)}, with(func(n *negotiated) { n.keyTransport, n.digest, n.mgf = rsaOAEP11, digestSHA384, mgf1SHA384 })},
		{"xmlenc11 rsa-oaep with the xml encryption identifier of sha-384", []saml.EncryptionMethod{oaepMethod(rsaOAEP11, digestXMLEnc384, mgf1SHA384)}, with(func(n *negotiated) { n.keyTransport, n.digest, n.mgf = rsaOAEP11, digestXMLEnc384, mgf1SHA384 })},
		{"xmlenc11 rsa-oaep with distinct mgf", []saml.EncryptionMethod{oaepMethod(rsaOAEP11, digestSHA512, mgf1SHA1)}, with(func(n *negotiated) { n.keyTransport, n.digest, n.mgf = rsaOAEP11, digestSHA512, mgf1SHA1 })},
		{"xmlenc11 rsa-oaep with digest only", []saml.EncryptionMethod{oaepMethod(rsaOAEP11, digestSHA256, "")}, with(func(n *negotiated) { n.keyTransport, n.digest, n.mgf = rsaOAEP11, digestSHA256, mgf1SHA1 })},
		{"unsupported mgf skipped", []saml.EncryptionMethod{oaepMethod(rsaOAEP11, digestSHA256, mgf1SHA224), method(rsaOAEP)}, defaults},
		{"oaep label skipped", []saml.EncryptionMethod{{Algorithm: rsaOAEP11, OAEPParams: "9lWu3Q=="}, method(rsaOAEP)}, defaults},
		{"both listed", []saml.EncryptionMethod{method(aes256GCM), oaepMethod(rsaOAEP11, digestSHA256, mgf1SHA256), method(aes128CBC), method(rsaOAEP)}, negotiated{content: aes256GCM, keyTransport: rsaOAEP11, digest: digestSHA256, mgf: mgf1SHA256}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			el, err := negotiatedAssertion(t, nil, tc.methods...)
			require.NoError(t, err)
			checkNegotiated(t, el, tc.want)
		})
	}
}

func TestIDPRefusesToEncryptWithAnAlgorithmTheServiceProviderDoesNotList(t *testing.T) {
	for _, tc := range []struct {
		name    string
		methods []saml.EncryptionMethod
		err     string
	}{
		{"only 3des", []saml.EncryptionMethod{method(tripleDES), method(rsaOAEP)}, "content encryption"},
		{"only camellia", []saml.EncryptionMethod{method(camellia128CBC)}, "content encryption"},
		{"key size that cannot be", []saml.EncryptionMethod{{Algorithm: aes256GCM, KeySize: 128}}, "content encryption"},
		{"only pkcs1 v1.5", []saml.EncryptionMethod{method(aes128CBC), method(rsaPKCS1v15)}, "key transport"},
		{"only key agreement", []saml.EncryptionMethod{method(ecdhES)}, "key transport"},
		{"only an unsupported digest", []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestRIPEMD160, "")}, "key transport"},
		{"only an unsupported mgf", []saml.EncryptionMethod{oaepMethod(rsaOAEP11, "", mgf1SHA224)}, "key transport"},
		{"mgf1p with another mgf", []saml.EncryptionMethod{oaepMethod(rsaOAEP, "", mgf1SHA256)}, "key transport"},
		{"only an oaep label", []saml.EncryptionMethod{{Algorithm: rsaOAEP, OAEPParams: "9lWu3Q=="}}, "key transport"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := negotiatedAssertion(t, nil, tc.methods...)
			assert.ErrorContains(t, err, tc.err)
			assert.ErrorContains(t, err, "https://sp.example.com/saml2/metadata")
		})
	}
}

func TestIDPEncryptionAlgorithmConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name      string
		configure func(*Provider)
		methods   []saml.EncryptionMethod
		want      negotiated
		err       string
	}{
		{
			name:      "first content method is the default",
			configure: func(idp *Provider) { idpConfig(idp).ContentEncryptionMethods = []string{aes256GCM, aes128CBC} },
			want:      negotiated{content: aes256GCM, keyTransport: rsaOAEP, digest: digestSHA1},
		},
		{
			name:      "service provider order wins",
			configure: func(idp *Provider) { idpConfig(idp).ContentEncryptionMethods = []string{aes128GCM, aes256GCM} },
			methods:   []saml.EncryptionMethod{method(aes256GCM), method(aes128GCM)},
			want:      negotiated{content: aes256GCM, keyTransport: rsaOAEP, digest: digestSHA1},
		},
		{
			name:      "content method not allowed",
			configure: func(idp *Provider) { idpConfig(idp).ContentEncryptionMethods = []string{aes256GCM} },
			methods:   []saml.EncryptionMethod{method(aes128CBC)},
			err:       "content encryption",
		},
		{
			name:      "empty list means the defaults",
			configure: func(idp *Provider) { idpConfig(idp).ContentEncryptionMethods = []string{} },
			want:      negotiated{content: aes128GCM, keyTransport: rsaOAEP, digest: digestSHA1},
		},
		{
			name:      "first key transport is the default",
			configure: func(idp *Provider) { idpConfig(idp).KeyTransportMethods = []string{rsaOAEP11} },
			want:      negotiated{content: aes128GCM, keyTransport: rsaOAEP11, digest: digestSHA1, mgf: mgf1SHA1},
		},
		{
			name:      "key transport not allowed",
			configure: func(idp *Provider) { idpConfig(idp).KeyTransportMethods = []string{rsaOAEP11} },
			methods:   []saml.EncryptionMethod{method(rsaOAEP)},
			err:       "key transport",
		},
		{
			name:      "first digest is the default",
			configure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA256} },
			want:      negotiated{content: aes128GCM, keyTransport: rsaOAEP, digest: digestSHA256},
		},
		{
			name: "first digest is the default mgf",
			configure: func(idp *Provider) {
				idpConfig(idp).KeyTransportMethods = []string{rsaOAEP11}
				idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA256}
			},
			want: negotiated{content: aes128GCM, keyTransport: rsaOAEP11, digest: digestSHA256, mgf: mgf1SHA256},
		},
		{
			name: "listed key transport without a digest means sha-1",
			configure: func(idp *Provider) {
				idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA256, digestSHA1}
			},
			methods: []saml.EncryptionMethod{method(rsaOAEP11)},
			want:    negotiated{content: aes128GCM, keyTransport: rsaOAEP11, digest: digestSHA1, mgf: mgf1SHA1},
		},
		{
			name:      "listed key transport without a digest when sha-1 is not allowed",
			configure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA256} },
			methods:   []saml.EncryptionMethod{method(rsaOAEP)},
			err:       "key transport",
		},
		{
			name:      "listed key transport without an mgf when sha-1 is not allowed",
			configure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA256} },
			methods:   []saml.EncryptionMethod{oaepMethod(rsaOAEP11, digestSHA256, "")},
			err:       "key transport",
		},
		{
			name:      "legacy digest identifier in configuration",
			configure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestLegacy256} },
			want:      negotiated{content: aes128GCM, keyTransport: rsaOAEP, digest: digestSHA256},
		},
		{
			name:      "xml encryption identifier of sha-384 in configuration",
			configure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestXMLEnc384} },
			want:      negotiated{content: aes128GCM, keyTransport: rsaOAEP, digest: digestSHA384},
		},
		{
			name:      "one identifier of sha-384 in configuration allows the other",
			configure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA384} },
			methods:   []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestXMLEnc384, "")},
			want:      negotiated{content: aes128GCM, keyTransport: rsaOAEP, digest: digestXMLEnc384},
		},
		{
			name:      "sha-384 not allowed",
			configure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA256} },
			methods:   []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestXMLEnc384, "")},
			err:       "key transport",
		},
		{
			name:      "digest not allowed",
			configure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA256} },
			methods:   []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestSHA1, "")},
			err:       "key transport",
		},
		{
			name:      "mgf not allowed",
			configure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA256} },
			methods:   []saml.EncryptionMethod{oaepMethod(rsaOAEP11, digestSHA256, mgf1SHA1)},
			err:       "key transport",
		},
		{
			name:      "unsupported content method configured",
			configure: func(idp *Provider) { idpConfig(idp).ContentEncryptionMethods = []string{tripleDES} },
			err:       "ContentEncryptionMethods",
		},
		{
			name:      "unsupported key transport configured",
			configure: func(idp *Provider) { idpConfig(idp).KeyTransportMethods = []string{rsaPKCS1v15} },
			err:       "KeyTransportMethods",
		},
		{
			name:      "unsupported digest configured",
			configure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestRIPEMD160} },
			err:       "KeyTransportDigestMethods",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			el, err := negotiatedAssertion(t, tc.configure, tc.methods...)
			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)
				return
			}

			require.NoError(t, err)
			checkNegotiated(t, el, tc.want)
		})
	}
}

func TestIDPEncryptionNegotiationLeavesPlaintextServiceProvidersAlone(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().ContentEncryptionMethods = []string{tripleDES}
	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: sessionFor, NameIDFormat: string(saml.EmailAddressNameIDFormat)}))
	req.spSSODescriptor.KeyDescriptors = nil
	req.serviceProviderMetadata = &saml.EntityDescriptor{
		EntityID:         req.serviceProviderMetadata.EntityID,
		SPSSODescriptors: []saml.SPSSODescriptor{*req.spSSODescriptor},
	}
	require.NoError(t, req.MakeAssertionEl())
	assert.Equal(t, "Assertion", req.assertionEl.Tag)
}

func TestSPOfThisLibraryNegotiatesWithIDPOfThisLibrary(t *testing.T) {
	key, cert := negotiationKey()
	sp := samlsp.Provider{Store: &samlsp.Store{}, Config: &samlsp.Config{
		Clock:       testClock{},
		Key:         key,
		Certificate: cert,
		MetadataURL: mustParseURL("https://sp.example.com/saml2/metadata"),
		AcsURL:      mustParseURL("https://sp.example.com/saml2/acs"),
	}}
	el, err := negotiatedAssertion(t, nil, sp.Metadata(context.Background()).SPSSODescriptors[0].KeyDescriptors[1].EncryptionMethods...)
	require.NoError(t, err)
	checkNegotiated(t, el, negotiated{content: aes128GCM, keyTransport: rsaOAEP, digest: digestSHA1})
}

func method(algorithm string) saml.EncryptionMethod {
	return saml.EncryptionMethod{Algorithm: algorithm}
}

func oaepMethod(algorithm, digest, mgf string) saml.EncryptionMethod {
	m := saml.EncryptionMethod{Algorithm: algorithm}
	if digest != "" {
		m.DigestMethod = &saml.DigestMethod{Algorithm: digest}
	}

	if mgf != "" {
		m.MGF = &saml.MGF{Algorithm: mgf}
	}

	return m
}

func negotiatedAssertion(t *testing.T, configure func(*Provider), methods ...saml.EncryptionMethod) (*etree.Element, error) {
	t.Helper()

	_, cert := negotiationKey()

	test := NewIdentityProviderTest(t, applyKey)
	if configure != nil {
		configure(&test.IDP)
	}

	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: sessionFor, NameIDFormat: string(saml.EmailAddressNameIDFormat)}))

	descriptor := saml.KeyDescriptor{Use: "encryption", EncryptionMethods: methods}
	descriptor.KeyInfo.X509Data.X509Certificates = []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(cert.Raw)}}

	req.spSSODescriptor.KeyDescriptors = []saml.KeyDescriptor{descriptor}
	if err := req.MakeAssertionEl(); err != nil {
		assert.True(t, req.assertionEl == nil, "no assertion may be sent when negotiation fails")
		return nil, err
	}

	doc := etree.NewDocument()
	doc.SetRoot(req.assertionEl)
	serialized, err := doc.WriteToBytes()
	require.NoError(t, err)

	parsed := etree.NewDocument()
	require.NoError(t, parsed.ReadFromBytes(serialized))
	assert.Equal(t, "EncryptedAssertion", parsed.Root().Tag)
	encryptedData := parsed.Root().FindElement("./EncryptedData")
	require.NotNil(t, encryptedData)

	return encryptedData, nil
}

type negotiated struct {
	content      string
	keyTransport string
	digest       string
	mgf          string
}

func checkNegotiated(t *testing.T, encryptedData *etree.Element, want negotiated) {
	t.Helper()

	key, _ := negotiationKey()
	keyMethod := encryptedData.FindElement("./KeyInfo/EncryptedKey/EncryptionMethod")
	require.NotNil(t, keyMethod)

	got := negotiated{
		content:      encryptedData.FindElement("./EncryptionMethod").SelectAttrValue("Algorithm", ""),
		keyTransport: keyMethod.SelectAttrValue("Algorithm", ""),
	}
	if el := keyMethod.FindElement("./DigestMethod"); el != nil {
		got.digest = el.SelectAttrValue("Algorithm", "")
	}

	if el := keyMethod.FindElement("./MGF"); el != nil {
		assert.Equal(t, "http://www.w3.org/2009/xmlenc11#", el.NamespaceURI())
		got.mgf = el.SelectAttrValue("Algorithm", "")
	}

	assert.Equal(t, want, got)

	hashes := map[string]crypto.Hash{digestSHA1: crypto.SHA1, digestSHA256: crypto.SHA256, digestSHA512: crypto.SHA512,
		digestSHA384: crypto.SHA384, digestXMLEnc384: crypto.SHA384, mgf1SHA384: crypto.SHA384,
		mgf1SHA1: crypto.SHA1, mgf1SHA256: crypto.SHA256, mgf1SHA512: crypto.SHA512}

	mgfHash := crypto.SHA1
	if want.mgf != "" {
		mgfHash = hashes[want.mgf]
	}

	value := encryptedData.FindElement("./KeyInfo/EncryptedKey/CipherData/CipherValue")
	require.NotNil(t, value)
	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value.Text()))
	require.NoError(t, err)
	_, err = key.Decrypt(nil, ciphertext, &rsa.OAEPOptions{Hash: hashes[want.digest], MGFHash: mgfHash})
	assert.NoError(t, err, "the key transport must be what the EncryptedKey states")

	plaintext, err := xmlenc.Decrypt(key, encryptedData)
	require.NoError(t, err)
	assert.True(t, strings.Contains(string(plaintext), sessionFor))
}
