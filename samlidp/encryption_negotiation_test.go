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

	testCases := []struct {
		name     string
		have     []saml.EncryptionMethod
		expected negotiated
	}{
		{"NothingListed", nil, defaults},
		{"OnlyContentListed", []saml.EncryptionMethod{method(aes256CBC)}, with(func(n *negotiated) { n.content = aes256CBC })},
		{"OnlyKeyTransportListed", []saml.EncryptionMethod{method(rsaOAEP)}, defaults},
		{"AES256GCMOnly", []saml.EncryptionMethod{method(aes256GCM)}, with(func(n *negotiated) { n.content = aes256GCM })},
		{"AES192GCMPreferred", []saml.EncryptionMethod{method(aes192GCM), method(aes128CBC)}, with(func(n *negotiated) { n.content = aes192GCM })},
		{"GCMListedAfterCBC", []saml.EncryptionMethod{method(aes256CBC), method(aes128CBC), method(aes256GCM), method(aes128GCM)}, with(func(n *negotiated) { n.content = aes256GCM })},
		{"CBCInTheListedOrder", []saml.EncryptionMethod{method(aes256CBC), method(aes128CBC)}, with(func(n *negotiated) { n.content = aes256CBC })},
		{"CBCAfterAGCMThatCannotBe", []saml.EncryptionMethod{method(aes128CBC), {Algorithm: aes256GCM, KeySize: 128}}, with(func(n *negotiated) { n.content = aes128CBC })},
		{"UnsupportedContentSkipped", []saml.EncryptionMethod{method(tripleDES), method(camellia128CBC), method(aes128GCM)}, with(func(n *negotiated) { n.content = aes128GCM })},
		{"UnrecognisedAlgorithmIgnored", []saml.EncryptionMethod{method("urn:example:unknown"), method(rsaOAEP)}, defaults},
		{"KeySizeThatCannotBeSkipped", []saml.EncryptionMethod{{Algorithm: aes256GCM, KeySize: 128}, method(aes192GCM)}, with(func(n *negotiated) { n.content = aes192GCM })},
		{"KeySizeThatMatches", []saml.EncryptionMethod{{Algorithm: aes256GCM, KeySize: 256}}, with(func(n *negotiated) { n.content = aes256GCM })},
		{"Mgf1pWithSHA256", []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestSHA256, "")}, with(func(n *negotiated) { n.digest = digestSHA256 })},
		{"Mgf1pWithSHA384", []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestSHA384, "")}, with(func(n *negotiated) { n.digest = digestSHA384 })},
		{"Mgf1pWithTheXMLEncryptionIdentifierOfSHA384", []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestXMLEnc384, "")}, with(func(n *negotiated) { n.digest = digestXMLEnc384 })},
		{"Mgf1pWithSHA512", []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestSHA512, "")}, with(func(n *negotiated) { n.digest = digestSHA512 })},
		{"Mgf1pWithExplicitSHA1", []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestSHA1, "")}, defaults},
		{"LegacyDigestIdentifierWrittenAsStandard", []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestLegacy256, "")}, with(func(n *negotiated) { n.digest = digestSHA256 })},
		{"UnsupportedDigestSkipped", []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestRIPEMD160, ""), oaepMethod(rsaOAEP, digestSHA256, "")}, with(func(n *negotiated) { n.digest = digestSHA256 })},
		{"Pkcs1V15Skipped", []saml.EncryptionMethod{method(rsaPKCS1v15), method(rsaOAEP)}, defaults},
		{"Xmlenc11RSAOAEPDefaults", []saml.EncryptionMethod{method(rsaOAEP11)}, with(func(n *negotiated) { n.keyTransport, n.mgf = rsaOAEP11, mgf1SHA1 })},
		{"Xmlenc11RSAOAEPPreferred", []saml.EncryptionMethod{method(rsaOAEP11), method(rsaOAEP)}, with(func(n *negotiated) { n.keyTransport, n.mgf = rsaOAEP11, mgf1SHA1 })},
		{"Xmlenc11RSAOAEPWithSHA256", []saml.EncryptionMethod{oaepMethod(rsaOAEP11, digestSHA256, mgf1SHA256)}, with(func(n *negotiated) { n.keyTransport, n.digest, n.mgf = rsaOAEP11, digestSHA256, mgf1SHA256 })},
		{"Xmlenc11RSAOAEPWithSHA384", []saml.EncryptionMethod{oaepMethod(rsaOAEP11, digestSHA384, mgf1SHA384)}, with(func(n *negotiated) { n.keyTransport, n.digest, n.mgf = rsaOAEP11, digestSHA384, mgf1SHA384 })},
		{"Xmlenc11RSAOAEPWithTheXMLEncryptionIdentifierOfSHA384", []saml.EncryptionMethod{oaepMethod(rsaOAEP11, digestXMLEnc384, mgf1SHA384)}, with(func(n *negotiated) { n.keyTransport, n.digest, n.mgf = rsaOAEP11, digestXMLEnc384, mgf1SHA384 })},
		{"Xmlenc11RSAOAEPWithDistinctMgf", []saml.EncryptionMethod{oaepMethod(rsaOAEP11, digestSHA512, mgf1SHA1)}, with(func(n *negotiated) { n.keyTransport, n.digest, n.mgf = rsaOAEP11, digestSHA512, mgf1SHA1 })},
		{"Xmlenc11RSAOAEPWithDigestOnly", []saml.EncryptionMethod{oaepMethod(rsaOAEP11, digestSHA256, "")}, with(func(n *negotiated) { n.keyTransport, n.digest, n.mgf = rsaOAEP11, digestSHA256, mgf1SHA1 })},
		{"UnsupportedMgfSkipped", []saml.EncryptionMethod{oaepMethod(rsaOAEP11, digestSHA256, mgf1SHA224), method(rsaOAEP)}, defaults},
		{"OAEPLabelSkipped", []saml.EncryptionMethod{{Algorithm: rsaOAEP11, OAEPParams: "9lWu3Q=="}, method(rsaOAEP)}, defaults},
		{"BothListed", []saml.EncryptionMethod{method(aes256GCM), oaepMethod(rsaOAEP11, digestSHA256, mgf1SHA256), method(aes128CBC), method(rsaOAEP)}, negotiated{content: aes256GCM, keyTransport: rsaOAEP11, digest: digestSHA256, mgf: mgf1SHA256}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			el, err := negotiatedAssertion(t, nil, tc.have...)
			require.NoError(t, err)
			checkNegotiated(t, el, tc.expected)
		})
	}
}

func TestIDPRefusesToEncryptWithAnAlgorithmTheServiceProviderDoesNotList(t *testing.T) {
	testCases := []struct {
		name     string
		have     []saml.EncryptionMethod
		expected string
	}{
		{"Only3des", []saml.EncryptionMethod{method(tripleDES), method(rsaOAEP)}, "content encryption"},
		{"OnlyCamellia", []saml.EncryptionMethod{method(camellia128CBC)}, "content encryption"},
		{"KeySizeThatCannotBe", []saml.EncryptionMethod{{Algorithm: aes256GCM, KeySize: 128}}, "content encryption"},
		{"OnlyPkcs1V15", []saml.EncryptionMethod{method(aes128CBC), method(rsaPKCS1v15)}, "key transport"},
		{"OnlyKeyAgreement", []saml.EncryptionMethod{method(ecdhES)}, "key transport"},
		{"OnlyAnUnsupportedDigest", []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestRIPEMD160, "")}, "key transport"},
		{"OnlyAnUnsupportedMgf", []saml.EncryptionMethod{oaepMethod(rsaOAEP11, "", mgf1SHA224)}, "key transport"},
		{"Mgf1pWithAnotherMgf", []saml.EncryptionMethod{oaepMethod(rsaOAEP, "", mgf1SHA256)}, "key transport"},
		{"OnlyAnOAEPLabel", []saml.EncryptionMethod{{Algorithm: rsaOAEP, OAEPParams: "9lWu3Q=="}}, "key transport"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := negotiatedAssertion(t, nil, tc.have...)
			assert.ErrorContains(t, err, tc.expected)
			assert.ErrorContains(t, err, "https://sp.example.com/saml2/metadata")
		})
	}
}

func TestIDPEncryptionAlgorithmConfiguration(t *testing.T) {
	testCases := []struct {
		name          string
		haveConfigure func(*Provider)
		haveMethods   []saml.EncryptionMethod
		expected      negotiated
		expectedErr   string
	}{
		{
			name:          "FirstContentMethodIsTheDefault",
			haveConfigure: func(idp *Provider) { idpConfig(idp).ContentEncryptionMethods = []string{aes256GCM, aes128CBC} },
			expected:      negotiated{content: aes256GCM, keyTransport: rsaOAEP, digest: digestSHA1},
		},
		{
			name:          "ServiceProviderOrderWins",
			haveConfigure: func(idp *Provider) { idpConfig(idp).ContentEncryptionMethods = []string{aes128GCM, aes256GCM} },
			haveMethods:   []saml.EncryptionMethod{method(aes256GCM), method(aes128GCM)},
			expected:      negotiated{content: aes256GCM, keyTransport: rsaOAEP, digest: digestSHA1},
		},
		{
			name:          "CBCWhenGCMIsNotAllowed",
			haveConfigure: func(idp *Provider) { idpConfig(idp).ContentEncryptionMethods = []string{aes128CBC} },
			haveMethods:   []saml.EncryptionMethod{method(aes256GCM), method(aes128CBC)},
			expected:      negotiated{content: aes128CBC, keyTransport: rsaOAEP, digest: digestSHA1},
		},
		{
			name:          "ContentMethodNotAllowed",
			haveConfigure: func(idp *Provider) { idpConfig(idp).ContentEncryptionMethods = []string{aes256GCM} },
			haveMethods:   []saml.EncryptionMethod{method(aes128CBC)},
			expectedErr:   "content encryption",
		},
		{
			name:          "EmptyListMeansTheDefaults",
			haveConfigure: func(idp *Provider) { idpConfig(idp).ContentEncryptionMethods = []string{} },
			expected:      negotiated{content: aes128GCM, keyTransport: rsaOAEP, digest: digestSHA1},
		},
		{
			name:          "FirstKeyTransportIsTheDefault",
			haveConfigure: func(idp *Provider) { idpConfig(idp).KeyTransportMethods = []string{rsaOAEP11} },
			expected:      negotiated{content: aes128GCM, keyTransport: rsaOAEP11, digest: digestSHA1, mgf: mgf1SHA1},
		},
		{
			name:          "KeyTransportNotAllowed",
			haveConfigure: func(idp *Provider) { idpConfig(idp).KeyTransportMethods = []string{rsaOAEP11} },
			haveMethods:   []saml.EncryptionMethod{method(rsaOAEP)},
			expectedErr:   "key transport",
		},
		{
			name:          "FirstDigestIsTheDefault",
			haveConfigure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA256} },
			expected:      negotiated{content: aes128GCM, keyTransport: rsaOAEP, digest: digestSHA256},
		},
		{
			name: "FirstDigestIsTheDefaultMgf",
			haveConfigure: func(idp *Provider) {
				idpConfig(idp).KeyTransportMethods = []string{rsaOAEP11}
				idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA256}
			},
			expected: negotiated{content: aes128GCM, keyTransport: rsaOAEP11, digest: digestSHA256, mgf: mgf1SHA256},
		},
		{
			name: "ListedKeyTransportWithoutADigestMeansSHA1",
			haveConfigure: func(idp *Provider) {
				idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA256, digestSHA1}
			},
			haveMethods: []saml.EncryptionMethod{method(rsaOAEP11)},
			expected:    negotiated{content: aes128GCM, keyTransport: rsaOAEP11, digest: digestSHA1, mgf: mgf1SHA1},
		},
		{
			name:          "ListedKeyTransportWithoutADigestWhenSHA1IsNotAllowed",
			haveConfigure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA256} },
			haveMethods:   []saml.EncryptionMethod{method(rsaOAEP)},
			expectedErr:   "key transport",
		},
		{
			name:          "ListedKeyTransportWithoutAnMgfWhenSHA1IsNotAllowed",
			haveConfigure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA256} },
			haveMethods:   []saml.EncryptionMethod{oaepMethod(rsaOAEP11, digestSHA256, "")},
			expectedErr:   "key transport",
		},
		{
			name:          "LegacyDigestIdentifierInConfiguration",
			haveConfigure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestLegacy256} },
			expected:      negotiated{content: aes128GCM, keyTransport: rsaOAEP, digest: digestSHA256},
		},
		{
			name:          "XMLEncryptionIdentifierOfSHA384InConfiguration",
			haveConfigure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestXMLEnc384} },
			expected:      negotiated{content: aes128GCM, keyTransport: rsaOAEP, digest: digestSHA384},
		},
		{
			name:          "OneIdentifierOfSHA384InConfigurationAllowsTheOther",
			haveConfigure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA384} },
			haveMethods:   []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestXMLEnc384, "")},
			expected:      negotiated{content: aes128GCM, keyTransport: rsaOAEP, digest: digestXMLEnc384},
		},
		{
			name:          "SHA384NotAllowed",
			haveConfigure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA256} },
			haveMethods:   []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestXMLEnc384, "")},
			expectedErr:   "key transport",
		},
		{
			name:          "DigestNotAllowed",
			haveConfigure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA256} },
			haveMethods:   []saml.EncryptionMethod{oaepMethod(rsaOAEP, digestSHA1, "")},
			expectedErr:   "key transport",
		},
		{
			name:          "MgfNotAllowed",
			haveConfigure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestSHA256} },
			haveMethods:   []saml.EncryptionMethod{oaepMethod(rsaOAEP11, digestSHA256, mgf1SHA1)},
			expectedErr:   "key transport",
		},
		{
			name:          "UnsupportedContentMethodConfigured",
			haveConfigure: func(idp *Provider) { idpConfig(idp).ContentEncryptionMethods = []string{tripleDES} },
			expectedErr:   "ContentEncryptionMethods",
		},
		{
			name:          "UnsupportedKeyTransportConfigured",
			haveConfigure: func(idp *Provider) { idpConfig(idp).KeyTransportMethods = []string{rsaPKCS1v15} },
			expectedErr:   "KeyTransportMethods",
		},
		{
			name:          "UnsupportedDigestConfigured",
			haveConfigure: func(idp *Provider) { idpConfig(idp).KeyTransportDigestMethods = []string{digestRIPEMD160} },
			expectedErr:   "KeyTransportDigestMethods",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			el, err := negotiatedAssertion(t, tc.haveConfigure, tc.haveMethods...)
			if tc.expectedErr != "" {
				assert.ErrorContains(t, err, tc.expectedErr)
				return
			}

			require.NoError(t, err)
			checkNegotiated(t, el, tc.expected)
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
