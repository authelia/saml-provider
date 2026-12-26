// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/x509"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/timeutil"
)

func TestSignedMetadataIsVerified(t *testing.T) {
	test, verifier := metadataSigningTest(t)

	signed, err := test.IDP.SignedMetadata(context.Background())
	require.NoError(t, err)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(signed))

	id := doc.Root().SelectAttrValue("ID", "")
	assert.True(t, strings.HasPrefix(id, "id-"))
	assert.Equal(t, dsig.SignatureTag, doc.Root().ChildElements()[0].Tag)
	assert.Equal(t, "#"+id, doc.Root().FindElement("./Signature/SignedInfo/Reference").SelectAttrValue("URI", ""))

	verified, err := verifier.Verify(signed)
	require.NoError(t, err)

	var metadata saml.EntityDescriptor
	require.NoError(t, xml.Unmarshal(verified, &metadata))

	expected := test.IDP.Metadata(context.Background())

	assert.Equal(t, id, metadata.ID)
	assert.Equal(t, expected.EntityID, metadata.EntityID)
	assert.Equal(t, expected.ValidUntil, metadata.ValidUntil)
	assert.Equal(t, expected.IDPSSODescriptors[0].SingleSignOnServices, metadata.IDPSSODescriptors[0].SingleSignOnServices)
	assert.Equal(t, expected.IDPSSODescriptors[0].KeyDescriptors[0].KeyInfo.X509Data.X509Certificates[0].Data,
		metadata.IDPSSODescriptors[0].KeyDescriptors[0].KeyInfo.X509Data.X509Certificates[0].Data)
}

func TestSignedMetadataIDIsFreshForEachCall(t *testing.T) {
	test, _ := metadataSigningTest(t)

	first, err := test.IDP.SignedMetadata(context.Background())
	require.NoError(t, err)
	second, err := test.IDP.SignedMetadata(context.Background())
	require.NoError(t, err)

	idOf := func(data []byte) string {
		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromBytes(data))

		return doc.Root().SelectAttrValue("ID", "")
	}

	assert.True(t, idOf(first) != idOf(second))
}

func TestServeMetadataIsSigned(t *testing.T) {
	test, verifier := metadataSigningTest(t)

	w := httptest.NewRecorder()
	test.IDP.ServeMetadata(w, httptest.NewRequest(http.MethodGet, test.Config().MetadataURL.String(), nil))

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "application/samlmetadata+xml", w.Header().Get("Content-Type"))

	_, err := verifier.Verify(w.Body.Bytes())
	assert.NoError(t, err)
}

func TestServeMetadataFailsWithoutAKeyToSignWith(t *testing.T) {
	test, _ := metadataSigningTest(t)
	test.Config().SigningKeys[0].Signer = nil

	w := httptest.NewRecorder()
	test.IDP.ServeMetadata(w, httptest.NewRequest(http.MethodGet, test.Config().MetadataURL.String(), nil))

	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.False(t, strings.Contains(w.Body.String(), "EntityDescriptor"))
}

func TestMetadataVerifierRefuses(t *testing.T) {
	test, verifier := metadataSigningTest(t)

	signed, err := test.IDP.SignedMetadata(context.Background())
	require.NoError(t, err)

	other := mustParseCertificate(golden.Get(t, "keys/sp_cert.pem"))

	unsignedEntity := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" ID="e" entityID="https://sp.example.org/"/>`

	validUntil := func(d time.Duration) string { return testNow().Add(d).UTC().Format(time.RFC3339) }

	testCases := []struct {
		name         string
		haveData     string
		haveVerifier *saml.MetadataVerifier
		expected     string
	}{
		{
			name:     "TamperedContent",
			haveData: strings.Replace(string(signed), "https://idp.example.com/saml/sso", "https://evil.example.com/sso", 1),
			expected: "cannot verify the signature of the metadata",
		},
		{
			name:         "AnotherCertificate",
			haveData:     string(signed),
			haveVerifier: &saml.MetadataVerifier{Clock: testClock{}, Certificates: []*x509.Certificate{other}},
			expected:     "cannot verify the signature of the metadata",
		},
		{
			name:         "NoCertificates",
			haveData:     string(signed),
			haveVerifier: &saml.MetadataVerifier{Clock: testClock{}},
			expected:     "no certificates to verify the metadata with",
		},
		{
			name:     "Unsigned",
			haveData: unsignedEntity,
			expected: "metadata is not signed",
		},
		{
			name:     "NoID",
			haveData: signMetadataXML(t, `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.org/"/>`),
			expected: "the signed element has no ID attribute for its signature to reference",
		},
		{
			name:     "TwoSignatures",
			haveData: strings.Replace(signMetadataXML(t, unsignedEntity), "<ds:Signature", "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"/><ds:Signature", 1),
			expected: "the signed element has more than one signature",
		},
		{
			name:     "ReferenceToTheDocument",
			haveData: strings.Replace(signMetadataXML(t, unsignedEntity), `URI="#e"`, `URI=""`, 1),
			expected: "cannot verify the signature of the metadata: Invalid Signature: the signature has no Reference to \"#e\"",
		},
		{
			name:     "SignedElementWrappedInAnUnsignedGroup",
			haveData: `<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" ID="g">` + string(signed) + `</EntitiesDescriptor>`,
			expected: "metadata is not signed",
		},
		{
			name:     "NotMetadata",
			haveData: signMetadataXML(t, `<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol" ID="r"/>`),
			expected: "metadata must be an EntityDescriptor or an EntitiesDescriptor",
		},
		{
			name:     "Expired",
			haveData: signMetadataXML(t, `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" ID="e" entityID="https://sp.example.org/" validUntil="`+validUntil(-timeutil.DefaultMaxClockSkew)+`"/>`),
			expected: "signed metadata has expired",
		},
		{
			name:         "NoValidUntilWithMaxValidity",
			haveData:     signMetadataXML(t, unsignedEntity),
			haveVerifier: &saml.MetadataVerifier{Clock: testClock{}, Certificates: verifier.Certificates, MaxValidity: 14 * 24 * time.Hour},
			expected:     "signed metadata has no validUntil",
		},
		{
			name:         "ValidUntilBeyondMaxValidity",
			haveData:     signMetadataXML(t, `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" ID="e" entityID="https://sp.example.org/" validUntil="`+validUntil(14*24*time.Hour+timeutil.DefaultMaxClockSkew+time.Second)+`"/>`),
			haveVerifier: &saml.MetadataVerifier{Clock: testClock{}, Certificates: verifier.Certificates, MaxValidity: 14 * 24 * time.Hour},
			expected:     "signed metadata is valid for longer than 336h0m0s",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			v := verifier
			if tc.haveVerifier != nil {
				v = tc.haveVerifier
			}

			_, err := v.Verify([]byte(tc.haveData))
			assert.ErrorContains(t, err, tc.expected)
		})
	}
}

func TestMetadataVerifierAcceptsValidUntilWithinMaxValidity(t *testing.T) {
	_, verifier := metadataSigningTest(t)
	verifier.MaxValidity = 14 * 24 * time.Hour

	_, err := verifier.Verify([]byte(signMetadataXML(t, testAggregate)))
	assert.NoError(t, err)
}

func TestMetadataVerifierReturnsTheSignedContent(t *testing.T) {
	_, verifier := metadataSigningTest(t)

	verified, err := verifier.Verify([]byte(signMetadataXML(t, testAggregate) + "<!-- unsigned -->"))
	require.NoError(t, err)
	assert.False(t, strings.Contains(string(verified), "unsigned"))
	assert.False(t, strings.Contains(string(verified), "Signature"))
}

func TestParseServiceProvidersMetadataOfAVerifiedAggregate(t *testing.T) {
	_, verifier := metadataSigningTest(t)

	verified, err := verifier.Verify([]byte(signMetadataXML(t, testAggregate)))
	require.NoError(t, err)

	entities, err := saml.ParseServiceProvidersMetadata(verified)
	require.NoError(t, err)

	ids := make([]string, 0, len(entities))
	validUntil := map[string]time.Time{}

	for _, entity := range entities {
		ids = append(ids, entity.EntityID)
		validUntil[entity.EntityID] = entity.ValidUntil.Time
	}

	assert.Equal(t, []string{"https://sp1.example.org/", "https://sp2.example.org/", "https://sp3.example.org/"}, ids)
	assert.Equal(t, time.Date(2015, 12, 10, 0, 0, 0, 0, time.UTC), validUntil["https://sp1.example.org/"].UTC())
	assert.Equal(t, time.Date(2015, 12, 4, 0, 0, 0, 0, time.UTC), validUntil["https://sp2.example.org/"].UTC())
	assert.Equal(t, time.Date(2015, 12, 5, 0, 0, 0, 0, time.UTC), validUntil["https://sp3.example.org/"].UTC())

	first, err := ParseServiceProviderMetadata(verified)
	require.NoError(t, err)
	assert.Equal(t, "https://sp1.example.org/", first.EntityID)
}

func TestXMLSec1VerifiesSignedMetadata(t *testing.T) {
	test, _ := metadataSigningTest(t)

	signed, err := test.IDP.SignedMetadata(context.Background())
	require.NoError(t, err)

	xmlsec1, path, _, certPath := xmlsec1Metadata(t, signed)

	out, err := exec.Command(xmlsec1, "--verify", "--id-attr:ID", "urn:oasis:names:tc:SAML:2.0:metadata:EntityDescriptor",
		"--trusted-pem", certPath, path).CombinedOutput()
	require.NoError(t, err, "xmlsec1: %s", out)
}

func TestMetadataVerifierAcceptsXMLSec1Signature(t *testing.T) {
	template := strings.Replace(testAggregate, `validUntil="2015-12-10T00:00:00Z">`, `validUntil="2015-12-10T00:00:00Z">`+
		`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>`+
		`<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>`+
		`<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>`+
		`<ds:Reference URI="#agg"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>`+
		`<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>`+
		`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo>`+
		`<ds:SignatureValue/><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature>`, 1)

	xmlsec1, path, keyPath, certPath := xmlsec1Metadata(t, []byte(template))

	signed, err := exec.Command(xmlsec1, "--sign", "--lax-key-search", "--id-attr:ID", "urn:oasis:names:tc:SAML:2.0:metadata:EntitiesDescriptor",
		"--privkey-pem", keyPath+","+certPath, path).CombinedOutput()
	require.NoError(t, err, "xmlsec1: %s", signed)

	_, verifier := metadataSigningTest(t)

	verified, err := verifier.Verify(signed)
	require.NoError(t, err)

	entities, err := saml.ParseServiceProvidersMetadata(verified)
	require.NoError(t, err)
	assert.Len(t, entities, 3)

	_, err = verifier.Verify([]byte(strings.Replace(string(signed), "https://sp3.example.org/acs", "https://evil.example.org/acs", 1)))
	assert.ErrorContains(t, err, "cannot verify the signature of the metadata")
}

func TestMetadataVerifierAllowsClockSkew(t *testing.T) {
	_, verifier := metadataSigningTest(t)

	const maxValidity = 14 * 24 * time.Hour

	testCases := []struct {
		name            string
		haveValidUntil  time.Duration
		haveMaxValidity time.Duration
		expected        string
	}{
		{name: "ExpiredWithinTheClockSkew", haveValidUntil: -timeutil.DefaultMaxClockSkew + time.Second},
		{name: "ExpiredTheClockSkewAgo", haveValidUntil: -timeutil.DefaultMaxClockSkew, expected: "signed metadata has expired"},
		{name: "AtMaxValidity", haveValidUntil: maxValidity, haveMaxValidity: maxValidity},
		{name: "BeyondMaxValidityWithinTheSkew", haveValidUntil: maxValidity + timeutil.DefaultMaxClockSkew, haveMaxValidity: maxValidity},
		{name: "BeyondMaxValidityAndTheClockSkew", haveValidUntil: maxValidity + timeutil.DefaultMaxClockSkew + time.Second, haveMaxValidity: maxValidity, expected: "signed metadata is valid for longer than 336h0m0s"},
		{name: "ExpiredWithinTheSkewMaxValidity", haveValidUntil: -timeutil.DefaultMaxClockSkew + time.Second, haveMaxValidity: maxValidity},
		{name: "ExpiredTheSkewAgoWithMaxValidity", haveValidUntil: -timeutil.DefaultMaxClockSkew, haveMaxValidity: maxValidity, expected: "signed metadata has expired"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			v := &saml.MetadataVerifier{Clock: testClock{}, Certificates: verifier.Certificates, MaxValidity: tc.haveMaxValidity}

			data := signMetadataXML(t, `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" ID="e" entityID="https://sp.example.org/" validUntil="`+
				testNow().Add(tc.haveValidUntil).UTC().Format(time.RFC3339)+`"/>`)

			_, err := v.Verify([]byte(data))
			if tc.expected == "" {
				assert.NoError(t, err)
				return
			}

			assert.ErrorContains(t, err, tc.expected)
		})
	}
}

func TestMetadataVerifierRequireExclusiveCanonicalization(t *testing.T) {
	_, verifier := metadataSigningTest(t)

	inclusive := []byte(signMetadataXMLWith(t, testAggregate, dsig.MakeC14N11Canonicalizer()))
	exclusive := []byte(signMetadataXML(t, testAggregate))

	_, err := verifier.Verify(inclusive)
	require.NoError(t, err)

	verifier.RequireExclusiveCanonicalization = true

	_, err = verifier.Verify(exclusive)
	require.NoError(t, err)

	_, err = verifier.Verify(inclusive)
	assert.ErrorContains(t, err, "is not exclusive canonicalization")
}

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
