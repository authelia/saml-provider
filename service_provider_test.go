package saml

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/testsaml"
	"authelia.com/provider/saml/xmlenc"
)

type ServiceProviderTest struct {
	AuthnRequest []byte

	// SamlResponse is CapturedSamlResponse with its EncryptedAssertion encrypted again with AES-128-GCM, which the
	// service provider decrypts although the Response is not signed.
	SamlResponse []byte

	// CapturedSamlResponse is a response from testshib, which signs the assertion and not the Response, and
	// encrypts the assertion with AES-128-CBC. Nothing that verifies covers the ciphertext, so the service
	// provider refuses it before it is decrypted (errata E93).
	CapturedSamlResponse []byte

	Key         *rsa.PrivateKey
	Certificate *x509.Certificate
	IDPMetadata []byte
}

// withGCMEncryptedAssertions returns response with each of its EncryptedAssertions decrypted with key and
// encrypted again with AES-128-GCM to cert. The assertion is as it was, so its signature still verifies.
func withGCMEncryptedAssertions(t *testing.T, response []byte, key *rsa.PrivateKey, cert *x509.Certificate) []byte {
	t.Helper()

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(response))

	sp := ServiceProvider{Key: key, Certificate: cert}

	encrypter := xmlenc.OAEP()
	encrypter.BlockCipher = xmlenc.AES128GCM

	for _, encryptedEl := range doc.Root().FindElements("./EncryptedAssertion") {
		assertionEl, err := sp.decryptElement(encryptedEl)
		require.NoError(t, err)

		reencrypted, err := (&elementEncrypter{certificate: cert, encrypter: encrypter}).encrypt("EncryptedAssertion", assertionEl)
		require.NoError(t, err)

		parent := encryptedEl.Parent()
		index := encryptedEl.Index()
		parent.RemoveChildAt(index)
		parent.InsertChildAt(index, reencrypted)
	}

	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	return buf
}

// Helper to decode SAML redirect binding requests
// http://play.golang.org/p/sTlV0pCS2y
//     x1 := "lJJBj9MwEIX%2FSuR7Y4%2FJRisriVS2Qqq0QNUAB27GmbYWiV08E6D%2FHqeA6AnKdfz85nvPbtYzn8Iev8xIXHyfxkCtmFMw0ZInE%2ByEZNiZfv362ehSmXOKHF0cRbEmwsQ%2BhqcYaJ4w9Zi%2Beofv98%2BtODGfyUgJD3UNVVWV4Zji59JHSXYatbSORLHJO32wi8efG344l5wP6OQ%2FlTEdl4HMWw9%2BRLlgaLnHwSd0LPv%2BrSi2m1b4YaWU0qpStXpUVjmFoEBDBTU8ggUHmIVEM24DsQ3cCq3gYQV6peCdAvMCjIaPotj9ivfSh8GHYytE8QETXQlzfNE1V5d0T1X2d0GieBXTZPnv8mWScxyuUoOBPV9E968iJ2Q7WLaN%2FAnWNW%2Byz3azi6N3l%2F980XGM354SWsZWcJpRdPcDc7KBfMZu5C1B18jbL9b9CAAA%2F%2F8%3D"
//     x2, _ := url.QueryUnescape(x1)
//     x3, _ := base64.StdEncoding.DecodeString(x2)
//     x4, _ := io.ReadAll(flate.NewReader(bytes.NewReader(x3)))
//     fmt.Printf("%s\n", x4)

type testRandomReader struct {
	// mu guards Next, as service providers that answer the identity provider at the same time share the reader.
	mu   sync.Mutex
	Next byte
}

func (tr *testRandomReader) Read(p []byte) (n int, err error) {
	tr.mu.Lock()
	defer tr.mu.Unlock()

	for i := 0; i < len(p); i++ {
		p[i] = tr.Next
		tr.Next += 2
	}

	return len(p), nil
}

func NewServiceProviderTest(t *testing.T) *ServiceProviderTest {
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05 MST 2006", "Mon Dec 1 01:57:09 UTC 2015")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())

	RandReader = &testRandomReader{}

	test := ServiceProviderTest{}
	test.AuthnRequest = golden.Get(t, "SP_AuthnRequest")
	test.CapturedSamlResponse = golden.Get(t, "SP_SamlResponse")
	test.Key = mustParsePrivateKey(golden.Get(t, "sp_key.pem")).(*rsa.PrivateKey)
	test.Certificate = mustParseCertificate(golden.Get(t, "sp_cert.pem"))
	test.SamlResponse = withGCMEncryptedAssertions(t, test.CapturedSamlResponse, test.Key, test.Certificate)
	test.IDPMetadata = golden.Get(t, "SP_IDPMetadata")

	return &test
}

func TestSPCanSetAuthenticationNameIDFormat(t *testing.T) {
	test := NewServiceProviderTest(t)

	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
	}

	// defaults to "transient".
	req, err := s.MakeAuthenticationRequest("", HTTPRedirectBinding, HTTPPostBinding)
	assert.NoError(t, err)
	assert.Equal(t, string(TransientNameIDFormat), *req.NameIDPolicy.Format)

	// explicitly set to "transient".
	s.AuthnNameIDFormat = TransientNameIDFormat
	req, err = s.MakeAuthenticationRequest("", HTTPRedirectBinding, HTTPPostBinding)
	assert.NoError(t, err)
	assert.Equal(t, string(TransientNameIDFormat), *req.NameIDPolicy.Format)

	// explicitly set to "unspecified".
	s.AuthnNameIDFormat = UnspecifiedNameIDFormat
	req, err = s.MakeAuthenticationRequest("", HTTPRedirectBinding, HTTPPostBinding)
	assert.NoError(t, err)
	assert.Equal(t, "", *req.NameIDPolicy.Format)

	// explicitly set to "emailAddress".
	s.AuthnNameIDFormat = EmailAddressNameIDFormat
	req, err = s.MakeAuthenticationRequest("", HTTPRedirectBinding, HTTPPostBinding)
	assert.NoError(t, err)
	assert.Equal(t, string(EmailAddressNameIDFormat), *req.NameIDPolicy.Format)
}

func TestSPCanProduceMetadataWithEncryptionCert(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{
		Key:            test.Key,
		Certificate:    test.Certificate,
		MetadataURL:    mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:         mustParseURL("https://example.com/saml2/acs"),
		SloURL:         mustParseURL("https://example.com/saml2/slo"),
		IDPMetadata:    &EntityDescriptor{},
		LogoutBindings: []string{HTTPPostBinding},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	spMetadata, err := xml.MarshalIndent(s.Metadata(), "", "  ")
	assert.NoError(t, err)
	golden.Assert(t, string(spMetadata), t.Name()+"_metadata")
}

func TestSPCanProduceMetadataWithBothCerts(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{
		Key:               test.Key,
		Certificate:       test.Certificate,
		MetadataURL:       mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:            mustParseURL("https://example.com/saml2/acs"),
		SloURL:            mustParseURL("https://example.com/saml2/slo"),
		IDPMetadata:       &EntityDescriptor{},
		AuthnNameIDFormat: TransientNameIDFormat,
		LogoutBindings:    []string{HTTPPostBinding},
		SignatureMethod:   "not-empty",
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	spMetadata, err := xml.MarshalIndent(s.Metadata(), "", "  ")
	assert.NoError(t, err)
	golden.Assert(t, string(spMetadata), t.Name()+"_metadata")
}

func TestCanProduceMetadataNoCerts(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{
		MetadataURL:       mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:            mustParseURL("https://example.com/saml2/acs"),
		IDPMetadata:       &EntityDescriptor{},
		AuthnNameIDFormat: TransientNameIDFormat,
		LogoutBindings:    []string{HTTPPostBinding},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	spMetadata, err := xml.MarshalIndent(s.Metadata(), "", "  ")
	assert.NoError(t, err)
	golden.Assert(t, string(spMetadata), t.Name()+"_metadata")
}

func TestCanProduceMetadataEntityID(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{
		EntityID:       "spn:11111111-2222-3333-4444-555555555555",
		MetadataURL:    mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:         mustParseURL("https://example.com/saml2/acs"),
		IDPMetadata:    &EntityDescriptor{},
		LogoutBindings: []string{HTTPPostBinding},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	spMetadata, err := xml.MarshalIndent(s.Metadata(), "", "  ")
	assert.NoError(t, err)
	golden.Assert(t, string(spMetadata), t.Name()+"_metadata")
}

func TestSPCanProduceMetadataWithNoLougoutBindings(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:      mustParseURL("https://example.com/saml2/acs"),
		SloURL:      mustParseURL("https://example.com/saml2/slo"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	spMetadata, err := xml.MarshalIndent(s.Metadata(), "", "  ")
	assert.NoError(t, err)
	golden.Assert(t, string(spMetadata), t.Name()+"_metadata")
}

func TestSPCanProduceMetadataWithBothLougoutBindings(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{
		Key:            test.Key,
		Certificate:    test.Certificate,
		MetadataURL:    mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:         mustParseURL("https://example.com/saml2/acs"),
		SloURL:         mustParseURL("https://example.com/saml2/slo"),
		IDPMetadata:    &EntityDescriptor{},
		LogoutBindings: []string{HTTPPostBinding, HTTPRedirectBinding},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	spMetadata, err := xml.MarshalIndent(s.Metadata(), "", "  ")
	assert.NoError(t, err)
	golden.Assert(t, string(spMetadata), t.Name()+"_metadata")
}

func TestSPCanProduceRedirectRequest(t *testing.T) {
	test := NewServiceProviderTest(t)
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05.999999999 UTC 2006", "Mon Dec 1 01:31:21.123456789 UTC 2015")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	redirectURL, err := s.MakeRedirectAuthenticationRequest("relayState")
	assert.NoError(t, err)

	decodedRequest, err := testsaml.ParseRedirectRequest(redirectURL)
	assert.NoError(t, err)
	assert.Equal(t, "idp.testshib.org",
		redirectURL.Host)
	assert.Equal(t, "/idp/profile/SAML2/Redirect/SSO",
		redirectURL.Path)
	golden.Assert(t, string(decodedRequest), t.Name()+"_decoded_request")
}

func TestSPCanProducePostRequest(t *testing.T) {
	test := NewServiceProviderTest(t)
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05 UTC 2006", "Mon Dec 1 01:31:21 UTC 2015")
		return rv
	}
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	form, err := s.MakePostAuthenticationRequest("relayState")
	assert.NoError(t, err)
	golden.Assert(t, string(form), t.Name()+"_form")
}

func TestSPCanProduceSignedRequestRedirectBinding(t *testing.T) {
	for _, alg := range []string{
		dsig.RSASHA1SignatureMethod,
		dsig.RSASHA256SignatureMethod,
		dsig.RSASHA384SignatureMethod,
		dsig.RSASHA512SignatureMethod,
	} {
		testName := strings.Split(alg, "#")[1]
		t.Run(testName, func(t *testing.T) {
			test := NewServiceProviderTest(t)
			TimeNow = func() time.Time {
				rv, _ := time.Parse("Mon Jan 2 15:04:05.999999999 UTC 2006", "Mon Dec 1 01:31:21.123456789 UTC 2015")
				return rv
			}
			Clock = dsig.NewFakeClockAt(TimeNow())
			s := ServiceProvider{
				Key:             test.Key,
				Certificate:     test.Certificate,
				MetadataURL:     mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
				AcsURL:          mustParseURL("https://15661444.ngrok.io/saml2/acs"),
				IDPMetadata:     &EntityDescriptor{},
				SignatureMethod: alg,
			}
			err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
			assert.NoError(t, err)

			redirectURL, err := s.MakeRedirectAuthenticationRequest("relayState")
			require.NoError(t, err)
			// Signature we check against in the query string was validated with
			// https://www.samltool.com/validate_authn_req.php . Once we add
			// support for validating signed AuthN requests in the IDP implementation
			// we can switch to testing using that.
			signed, signature := signedRedirectQuery(t, redirectURL.RawQuery)
			assert.NoError(t, test.Certificate.CheckSignature(map[string]x509.SignatureAlgorithm{
				dsig.RSASHA1SignatureMethod:   x509.SHA1WithRSA,
				dsig.RSASHA256SignatureMethod: x509.SHA256WithRSA,
				dsig.RSASHA384SignatureMethod: x509.SHA384WithRSA,
				dsig.RSASHA512SignatureMethod: x509.SHA512WithRSA,
			}[alg], []byte(signed), signature))
			golden.Assert(t, redirectURL.RawQuery, t.Name()+"_queryString")

			decodedRequest, err := testsaml.ParseRedirectRequest(redirectURL)
			assert.NoError(t, err)
			assert.Equal(t, "idp.testshib.org",
				redirectURL.Host)
			assert.Equal(t, "/idp/profile/SAML2/Redirect/SSO",
				redirectURL.Path)
			// Contains no enveloped signature.
			golden.Assert(t, string(decodedRequest), t.Name()+"_decodedRequest")
		})
	}
}

func TestSPCanProduceSignedRequestPostBinding(t *testing.T) {
	test := NewServiceProviderTest(t)
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05.999999999 UTC 2006", "Mon Dec 1 01:31:21.123456789 UTC 2015")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())
	s := ServiceProvider{
		Key:             test.Key,
		Certificate:     test.Certificate,
		MetadataURL:     mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:          mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata:     &EntityDescriptor{},
		SignatureMethod: dsig.RSASHA1SignatureMethod,
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	htmlForm, err := s.MakePostAuthenticationRequest("relayState")
	assert.NoError(t, err)

	rgx := regexp.MustCompile(`\"SAMLRequest\" value=\"(.*?)\" /><input`)
	rs := rgx.FindStringSubmatch(string(htmlForm))
	assert.True(t, len(rs) == 2)

	decodedRequest, err := base64.StdEncoding.DecodeString(html.UnescapeString(rs[1]))
	assert.NoError(t, err)
	golden.Assert(t, string(decodedRequest), t.Name()+"_decodedRequest")
}

func TestSPFailToProduceSignedRequestWithBogusSignatureMethod(t *testing.T) {
	test := NewServiceProviderTest(t)
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05.999999999 UTC 2006", "Mon Dec 1 01:31:21.123456789 UTC 2015")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())
	s := ServiceProvider{
		Key:             test.Key,
		Certificate:     test.Certificate,
		MetadataURL:     mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:          mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata:     &EntityDescriptor{},
		SignatureMethod: "bogus",
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	_, err = s.MakeRedirectAuthenticationRequest("relayState")
	assert.ErrorContains(t, err, "invalid signing method bogus")
}

func TestSPCanProducePostLogoutRequest(t *testing.T) {
	test := NewServiceProviderTest(t)
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05 UTC 2006", "Mon Dec 1 01:31:21 UTC 2015")
		return rv
	}
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	form, err := s.MakePostLogoutRequest("ros@octolabs.io", "relayState")
	assert.NoError(t, err)
	golden.Assert(t, string(form), t.Name()+"_form")
}

func TestSPCanProduceRedirectLogoutRequest(t *testing.T) {
	test := NewServiceProviderTest(t)
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05.999999999 UTC 2006", "Mon Dec 1 01:31:21.123456789 UTC 2015")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	redirectURL, err := s.MakeRedirectLogoutRequest("ross@octolabs.io", "relayState")
	assert.NoError(t, err)

	decodedRequest, err := testsaml.ParseRedirectRequest(redirectURL)
	assert.NoError(t, err)
	assert.Equal(t, "idp.testshib.org",
		redirectURL.Host)
	assert.Equal(t, "/idp/profile/SAML2/Redirect/SLO",
		redirectURL.Path)
	golden.Assert(t, string(decodedRequest), t.Name()+"_decodedRequest")
}

func TestSPCanProducePostLogoutResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05 UTC 2006", "Mon Dec 1 01:31:21 UTC 2015")
		return rv
	}
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	form, err := s.MakePostLogoutResponse("id-d40c15c104b52691eccf0a2a5c8a15595be75423", "relayState")
	assert.NoError(t, err)
	golden.Assert(t, string(form), t.Name()+"_form")
}

func TestSPCanProduceRedirectLogoutResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05.999999999 UTC 2006", "Mon Dec 1 01:31:21.123456789 UTC 2015")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	redirectURL, err := s.MakeRedirectLogoutResponse("id-d40c15c104b52691eccf0a2a5c8a15595be75423", "relayState")
	assert.NoError(t, err)

	decodedResponse, err := testsaml.ParseRedirectResponse(redirectURL)
	assert.NoError(t, err)
	golden.Assert(t, string(decodedResponse), t.Name()+"_decodedResponse")
}

func TestSPCanHandleOneloginResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	// An actual response from onelogin.
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05 UTC 2006", "Tue Jan 5 17:53:12 UTC 2016")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())

	SamlResponse := golden.Get(t, "TestSPCanHandleOneloginResponse_response")
	test.IDPMetadata = golden.Get(t, "TestSPCanHandleOneloginResponse_IDPMetadata")

	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://29ee6d2e.ngrok.io/saml/metadata"),
		AcsURL:      mustParseURL("https://29ee6d2e.ngrok.io/saml/acs"),
		IDPMetadata: &EntityDescriptor{},
		// The identity provider signs with RSA-SHA1, which is only accepted when it is listed.
		SignatureMethods: sha1SignatureFixtureMethods,
		DigestMethods:    sha1DigestFixtureMethods,
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", string(SamlResponse))
	assertion, err := s.ParseResponse(&req, []string{"id-d40c15c104b52691eccf0a2a5c8a15595be75423"})
	assert.NoError(t, err)

	assert.Equal(t, "ross@kndr.org", assertion.Subject.NameID.Value)
	assert.Equal(t, []Attribute{
		{
			Name:       "User.email",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "ross@kndr.org",
				},
			},
		},
		{
			Name:       "memberOf",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "",
				},
			},
		},
		{
			Name:       "User.LastName",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "Kinder",
				},
			},
		},
		{
			Name:       "PersonImmutableID",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "",
				},
			},
		},
		{
			Name:       "User.FirstName",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "Ross",
				},
			},
		},
	},
		assertion.AttributeStatements[0].Attributes)
}

func TestSPCanHandleOktaSignedResponseEncryptedAssertion(t *testing.T) {
	test := NewServiceProviderTest(t)
	// An actual response from okta - captured with trivial.go + test.Key/test.Certificate.
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05 UTC 2006", "Tue Mar 3 19:24:28 UTC 2020")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())
	SamlResponse := golden.Get(t, "TestSPCanHandleOktaSignedResponseEncryptedAssertion_response")
	test.IDPMetadata = golden.Get(t, "TestSPCanHandleOktaSignedResponseEncryptedAssertion_IDPMetadata")
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("http://localhost:8000/saml/metadata"),
		AcsURL:      mustParseURL("http://localhost:8000/saml/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", string(SamlResponse))
	assertion, err := s.ParseResponse(&req, []string{"id-a7364d1e4432aa9085a7a8bd824ea2fa8fa8f684"})
	assert.NoError(t, err)

	assert.Equal(t, "testuser@testrsc.com", assertion.Subject.NameID.Value)
	assert.Equal(t, []Attribute{
		{
			Name:       "Username",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "FixedValue",
				},
			},
		},
	}, assertion.AttributeStatements[0].Attributes)
}

// Okta signs only the assertion here, which is inside an EncryptedAssertion in AES-256-CBC, and doesn't sign the
// Response. Nothing that verifies covers the ciphertext, so it is refused before it is decrypted (errata E93),
// although the assertion in it is signed: an identity provider that signs only the assertion must encrypt with GCM.
func TestSPRefusesOktaResponseEncryptedSignedAssertion(t *testing.T) {
	test := NewServiceProviderTest(t)
	// An actual response from okta - captured with trivial.go + test.Key/test.Certificate.
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05 UTC 2006", "Tue Mar 3 19:31:55 UTC 2020")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())
	SamlResponse := golden.Get(t, "TestSPCanHandleOktaResponseEncryptedSignedAssertion_response")
	test.IDPMetadata = golden.Get(t, "TestSPCanHandleOktaResponseEncryptedSignedAssertion_IDPMetadata")

	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("http://localhost:8000/saml/metadata"),
		AcsURL:      mustParseURL("http://localhost:8000/saml/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	for _, content := range [][]string{nil, {"http://www.w3.org/2001/04/xmlenc#aes256-cbc"}} {
		s.ContentEncryptionMethods = content

		req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
		req.PostForm.Set("SAMLResponse", string(SamlResponse))
		assertion, err := s.ParseResponse(&req, []string{"id-6d976cdde8e76df5df0a8ff58148fc0b7ec6796d"})
		require.Error(t, err)
		assert.Nil(t, assertion)
		assert.ErrorContains(t, err.(*InvalidResponseError).PrivateErr, "not covered by a verified signature")
	}
}

func TestSPCanHandleOktaResponseEncryptedAssertionBothSigned(t *testing.T) {
	test := NewServiceProviderTest(t)
	// An actual response from okta - captured with trivial.go + test.Key/test.Certificate.
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05 UTC 2006", "Tue Mar 3 19:40:54 UTC 2020")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())
	SamlResponse := golden.Get(t, "TestSPCanHandleOktaResponseEncryptedAssertionBothSigned_response")
	test.IDPMetadata = golden.Get(t, "TestSPCanHandleOktaResponseEncryptedAssertionBothSigned_IDPMetadata")

	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("http://localhost:8000/saml/metadata"),
		AcsURL:      mustParseURL("http://localhost:8000/saml/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", string(SamlResponse))
	assertion, err := s.ParseResponse(&req, []string{"id-953d4cab69ff475c5901d12e585b0bb15a7b85fe"})
	assert.NoError(t, err)

	assert.Equal(t, "testuser@testrsc.com", assertion.Subject.NameID.Value)
	assert.Equal(t, []Attribute{
		{
			Name:       "Username",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "FixedValue",
				},
			},
		},
	}, assertion.AttributeStatements[0].Attributes)
}

func TestSPCanHandlePlaintextResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	// An actual response from google.
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05 UTC 2006", "Tue Jan 5 16:55:39 UTC 2016")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())
	SamlResponse := golden.Get(t, "TestSPCanHandlePlaintextResponse_response")
	test.IDPMetadata = golden.Get(t, "TestSPCanHandlePlaintextResponse_IDPMetadata")

	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://29ee6d2e.ngrok.io/saml/metadata"),
		AcsURL:      mustParseURL("https://29ee6d2e.ngrok.io/saml/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", string(SamlResponse))
	assertion, err := s.ParseResponse(&req, []string{"id-fd419a5ab0472645427f8e07d87a3a5dd0b2e9a6"})
	assert.NoError(t, err)

	assert.Equal(t, "ross@octolabs.io", assertion.Subject.NameID.Value)
	assert.Equal(t, []Attribute{
		{
			Name:   "phone",
			Values: nil,
		},
		{
			Name:   "address",
			Values: nil,
		},
		{
			Name:   "jobTitle",
			Values: nil,
		},
		{
			Name: "firstName",
			Values: []AttributeValue{
				{
					Type:  "xs:anyType",
					Value: "Ross",
				},
			},
		},
		{
			Name: "lastName",
			Values: []AttributeValue{
				{
					Type:  "xs:anyType",
					Value: "Kinder",
				},
			},
		},
	}, assertion.AttributeStatements[0].Attributes)
}

func TestSPRejectsInjectedComment(t *testing.T) {
	test := NewServiceProviderTest(t)
	// An actual response from google.
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05 UTC 2006", "Tue Jan 5 16:55:39 UTC 2016")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())

	SamlResponse := golden.Get(t, "TestSPRejectsInjectedComment_response")
	test.IDPMetadata = golden.Get(t, "TestSPRejectsInjectedComment_IDPMetadata")

	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://29ee6d2e.ngrok.io/saml/metadata"),
		AcsURL:      mustParseURL("https://29ee6d2e.ngrok.io/saml/acs"),
		IDPMetadata: &EntityDescriptor{},
		ReplayStore: acceptingReplayStore{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	// this is a valid response.
	{
		req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
		req.PostForm.Set("SAMLResponse", string(SamlResponse))
		assertion, err := s.ParseResponse(&req, []string{"id-fd419a5ab0472645427f8e07d87a3a5dd0b2e9a6"})
		assert.NoError(t, err)
		assert.Equal(t, "ross@octolabs.io", assertion.Subject.NameID.Value)
	}

	// this is a valid response but with a comment injected.
	{
		x, _ := base64.StdEncoding.DecodeString(string(SamlResponse))
		y := strings.Replace(string(x), "ross@octolabs.io", "ross@<!-- and a comment -->octolabs.io", 1)
		SamlResponse = []byte(base64.StdEncoding.EncodeToString([]byte(y)))

		req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
		req.PostForm.Set("SAMLResponse", string(SamlResponse))
		assertion, err := s.ParseResponse(&req, []string{"id-fd419a5ab0472645427f8e07d87a3a5dd0b2e9a6"})

		// Note: I would expect the injected comment to be stripped and for the signature
		// to validate. Less ideal, but not insecure is the case where the comment breaks
		// the signature, perhaps because xml-c18n isn't being implemented correctly by
		// dsig.
		if err == nil {
			assert.Equal(t, "ross@octolabs.io",
				assertion.Subject.NameID.Value)
		}
	}

	// this is an invalid response with a commend injected per CVE-2018-7340
	// ref: https://duo.com/blog/duo-finds-saml-vulnerabilities-affecting-multiple-implementations
	// it *MUST NOT* validate.
	{
		x, _ := base64.StdEncoding.DecodeString(string(SamlResponse))
		y := strings.Replace(string(x), "ross@<!-- and a comment -->octolabs.io", "ross@octolabs.io<!-- and a comment -->.example.com", 1)
		SamlResponse = []byte(base64.StdEncoding.EncodeToString([]byte(y)))

		req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
		req.PostForm.Set("SAMLResponse", string(SamlResponse))
		_, err := s.ParseResponse(&req, []string{"id-fd419a5ab0472645427f8e07d87a3a5dd0b2e9a6"})
		assert.NotNil(t, err)

		realErr := err.(*InvalidResponseError).PrivateErr
		assert.EqualError(t, realErr,
			"cannot validate signature on Response: Signature could not be verified")
	}
}

func TestSPCanParseResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	// The Response as testshib sent it is not signed, and its EncryptedAssertion is in CBC mode, so it is refused
	// before it is decrypted.
	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.CapturedSamlResponse))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	require.Error(t, err)
	assert.ErrorContains(t, err.(*InvalidResponseError).PrivateErr, "not covered by a verified signature")

	// The same assertion in GCM mode is decrypted, and its signature verified.
	req = http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	assertion, err := s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.NoError(t, err)

	assert.Equal(t, []Attribute{
		{
			FriendlyName: "uid",
			Name:         "urn:oid:0.9.2342.19200300.100.1.1",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "myself",
				},
			},
		},
		{
			FriendlyName: "eduPersonAffiliation",
			Name:         "urn:oid:1.3.6.1.4.1.5923.1.1.1.1",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "Member",
				},
				{
					Type:  "xs:string",
					Value: "Staff",
				},
			},
		},
		{
			FriendlyName: "eduPersonPrincipalName",
			Name:         "urn:oid:1.3.6.1.4.1.5923.1.1.1.6",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "myself@testshib.org",
				},
			},
		},
		{
			FriendlyName: "sn",
			Name:         "urn:oid:2.5.4.4",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "And I",
				},
			},
		},
		{
			FriendlyName: "eduPersonScopedAffiliation",
			Name:         "urn:oid:1.3.6.1.4.1.5923.1.1.1.9",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "Member@testshib.org",
				},
				{
					Type:  "xs:string",
					Value: "Staff@testshib.org",
				},
			},
		},
		{
			FriendlyName: "givenName",
			Name:         "urn:oid:2.5.4.42",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "Me Myself",
				},
			},
		},
		{
			FriendlyName: "eduPersonEntitlement",
			Name:         "urn:oid:1.3.6.1.4.1.5923.1.1.1.7",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "urn:mace:dir:entitlement:common-lib-terms",
				},
			},
		},
		{
			FriendlyName: "cn",
			Name:         "urn:oid:2.5.4.3",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "Me Myself And I",
				},
			},
		},
		{
			FriendlyName: "eduPersonTargetedID",
			Name:         "urn:oid:1.3.6.1.4.1.5923.1.1.1.10",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []AttributeValue{
				{
					NameID: &NameID{Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", NameQualifier: "https://idp.testshib.org/idp/shibboleth", SPNameQualifier: "https://15661444.ngrok.io/saml2/metadata", Value: "8F+M9ovyaYNwCId0pVkVsnZYRDo="},
				},
			},
		},
		{
			FriendlyName: "telephoneNumber",
			Name:         "urn:oid:2.5.4.20",
			NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "555-5555",
				},
			},
		},
	}, assertion.AttributeStatements[0].Attributes)
}

func (test *ServiceProviderTest) replaceDestination(newDestination string) {
	newStr := ""
	if newDestination != "" {
		newStr = `Destination="` + newDestination + `"`
	}

	test.SamlResponse = bytes.Replace(test.SamlResponse,
		[]byte(`Destination="https://15661444.ngrok.io/saml2/acs"`), []byte(newStr), 1)
}

func TestSPCanProcessResponseWithoutDestination(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}

	test.replaceDestination("")
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.NoError(t, err)
}

func (test *ServiceProviderTest) responseDom(t *testing.T) (doc *etree.Document) {
	doc = etree.NewDocument()
	err := doc.ReadFromBytes(test.SamlResponse)
	assert.NoError(t, err)

	return doc
}

func addSignatureToDocument(doc *etree.Document) *etree.Document {
	responseEl := doc.FindElement("//Response")
	signatureEl := doc.CreateElement("xmldsig:Signature")
	signatureEl.CreateAttr("xmlns:xmldsig", "http://www.w3.org/2000/09/xmldsig#")
	responseEl.AddChild(signatureEl)

	return doc
}

func removeDestinationFromDocument(doc *etree.Document) *etree.Document {
	responseEl := doc.FindElement("//Response")
	responseEl.RemoveAttr("Destination")

	return doc
}

func overrideDestinationFromDocument(doc *etree.Document, newDestination string) *etree.Document {
	responseEl := doc.FindElement("//Response")
	destAttr := responseEl.SelectAttr("Destination")
	destAttr.Value = newDestination

	return doc
}

func TestServiceProviderMismatchedDestinationsWithSignaturePresent(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	s.AcsURL = mustParseURL("https://wrong/saml2/acs")
	bytes, _ := test.responseDom(t).WriteToBytes()
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(bytes))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"`Destination` does not match requested URL or AcsURL (destination \"https://15661444.ngrok.io/saml2/acs\", requested \"https://wrong/saml2/acs\", acs \"https://wrong/saml2/acs\")")
}

func TestDestinationMatchesCurrentUrlButNotAcsUrlWithSignaturePresent(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	currentURL := mustParseURL("https://15661444.ngrok.io/saml2/acs?current=true")
	req := http.Request{PostForm: url.Values{}, URL: &currentURL}
	bytes, _ := overrideDestinationFromDocument(test.responseDom(t), "https://15661444.ngrok.io/saml2/acs?current=true").WriteToBytes()
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(bytes))

	assertion, err := s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	if err != nil {
		t.Logf("%s", err.(*InvalidResponseError).PrivateErr)
	}

	assert.NoError(t, err)
	assert.Equal(t, "_41bd295976dadd70e1480f318e772841", assertion.Subject.NameID.Value)
}

func TestDestinationMatchesAcsUrlButNotCurrentUrlWithSignaturePresent(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	currentURL := mustParseURL("https://15661444.ngrok.io/saml2/acs?query=param")
	req := http.Request{PostForm: url.Values{}, URL: &currentURL}
	bytes, _ := test.responseDom(t).WriteToBytes()
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(bytes))

	assertion, err := s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	if err != nil {
		t.Logf("%s", err.(*InvalidResponseError).PrivateErr)
	}

	assert.NoError(t, err)
	assert.Equal(t, "_41bd295976dadd70e1480f318e772841", assertion.Subject.NameID.Value)
}

func TestServiceProviderMissingDestinationWithSignaturePresent(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	bytes, _ := removeDestinationFromDocument(addSignatureToDocument(test.responseDom(t))).WriteToBytes()
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(bytes))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"`Destination` does not match requested URL or AcsURL (destination \"\", requested \"https://15661444.ngrok.io/saml2/acs\", acs \"https://15661444.ngrok.io/saml2/acs\")")
}

func TestSPMismatchedDestinationsWithSignaturePresent(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}

	test.replaceDestination("https://wrong/saml2/acs")
	bytes, _ := addSignatureToDocument(test.responseDom(t)).WriteToBytes()
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(bytes))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"`Destination` does not match requested URL or AcsURL (destination \"https://wrong/saml2/acs\", requested \"https://15661444.ngrok.io/saml2/acs\", acs \"https://15661444.ngrok.io/saml2/acs\")")
}

func TestSPMismatchedDestinationsWithNoSignaturePresent(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}

	test.replaceDestination("https://wrong/saml2/acs")
	bytes, _ := test.responseDom(t).WriteToBytes()
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(bytes))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"`Destination` does not match requested URL or AcsURL (destination \"https://wrong/saml2/acs\", requested \"https://15661444.ngrok.io/saml2/acs\", acs \"https://15661444.ngrok.io/saml2/acs\")")
}

func TestSPMissingDestinationWithSignaturePresent(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}

	test.replaceDestination("")
	bytes, _ := addSignatureToDocument(test.responseDom(t)).WriteToBytes()
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(bytes))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"`Destination` does not match requested URL or AcsURL (destination \"\", requested \"https://15661444.ngrok.io/saml2/acs\", acs \"https://15661444.ngrok.io/saml2/acs\")")
}

func TestSPInvalidAssertions(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	// HACK: decrypt response without verifying assertions.
	var assertionBuf []byte
	{
		doc := etree.NewDocument()
		assert.NoError(t, doc.ReadFromBytes(test.SamlResponse))
		encryptedEL := doc.Root().FindElement("//EncryptedAssertion")
		assertionEl, err := s.decryptElement(encryptedEL)
		assert.NoError(t, err)

		doc = etree.NewDocument()
		doc.SetRoot(assertionEl)
		assertionBuf, err = doc.WriteToBytes()
		assert.NoError(t, err)
	}

	assertion := Assertion{}
	err = xml.Unmarshal(assertionBuf, &assertion)
	assert.NoError(t, err)

	err = s.validateAssertion(&assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, TimeNow().Add(time.Hour))
	assert.EqualError(t, err, "assertion expired at 2015-12-01 01:57:51.375 +0000 UTC")

	assertion.Issuer.Value = "bob"
	err = s.validateAssertion(&assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, TimeNow())
	assert.EqualError(t, err, "issuer is not \"https://idp.testshib.org/idp/shibboleth\"")

	assertion = Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Subject.NameID.NameQualifier = "bob"
	err = s.validateAssertion(&assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, TimeNow())
	assert.NoError(t, err) // not verified.

	assertion = Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Subject.NameID.SPNameQualifier = "bob"
	err = s.validateAssertion(&assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, TimeNow())
	assert.NoError(t, err) // not verified.

	assertion = Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	err = s.validateAssertion(&assertion, []string{"any request id"}, TimeNow())
	assert.EqualError(t, err, "assertion SubjectConfirmation one of the possible request IDs ([any request id])")

	assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData.Recipient = "wrong/acs/url"
	err = s.validateAssertion(&assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, TimeNow())
	assert.EqualError(t, err, "assertion SubjectConfirmation Recipient is not https://15661444.ngrok.io/saml2/acs")

	assertion = Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData.NotOnOrAfter = TimeNow().Add(-1 * time.Hour)
	err = s.validateAssertion(&assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, TimeNow())
	assert.EqualError(t, err, "assertion SubjectConfirmationData is expired")

	assertion = Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Conditions.NotBefore = TimeNow().Add(time.Hour)
	err = s.validateAssertion(&assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, TimeNow())
	assert.EqualError(t, err, "assertion Conditions is not yet valid")

	assertion = Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Conditions.NotOnOrAfter = TimeNow().Add(-1 * time.Hour)
	err = s.validateAssertion(&assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, TimeNow())
	assert.EqualError(t, err, "assertion Conditions is expired")

	assertion = Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Conditions.AudienceRestrictions[0].Audiences[0].Value = "not/our/metadata/url"
	err = s.validateAssertion(&assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, TimeNow())
	assert.EqualError(t, err, "assertion Conditions AudienceRestriction does not contain \"https://15661444.ngrok.io/saml2/metadata\"")

	assertion = Assertion{}
	assert.NoError(t, xml.Unmarshal(assertionBuf, &assertion))

	assertion.Conditions.AudienceRestrictions = []AudienceRestriction{}
	err = s.validateAssertion(&assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, TimeNow())
	assert.EqualError(t, err, "assertion Conditions does not contain an AudienceRestriction")
}

func TestSPValidateRequestIDAllowIDPInitiated(t *testing.T) {
	testCases := []struct {
		name               string
		allowIDPInitiated  bool
		validateRequestID  func(response Response, possibleRequestIDs []string) error
		inResponseTo       string
		possibleRequestIDs []string
		err                string
	}{
		{
			name:               "unsolicited",
			allowIDPInitiated:  true,
			inResponseTo:       "",
			possibleRequestIDs: []string{""},
		},
		{
			name:               "unsolicited without possible request IDs",
			allowIDPInitiated:  true,
			inResponseTo:       "",
			possibleRequestIDs: nil,
		},
		{
			name:               "solicited",
			allowIDPInitiated:  true,
			inResponseTo:       "id-expected",
			possibleRequestIDs: []string{"", "id-expected"},
		},
		{
			name:               "solicited for another request",
			allowIDPInitiated:  true,
			inResponseTo:       "id-other",
			possibleRequestIDs: []string{"", "id-expected"},
			err:                "`InResponseTo` does not match any of the possible request IDs (expected [ id-expected])",
		},
		{
			name:              "solicited for another request with ValidateRequestID",
			allowIDPInitiated: true,
			validateRequestID: func(Response, []string) error {
				return nil
			},
			inResponseTo:       "id-other",
			possibleRequestIDs: []string{"", "id-expected"},
		},
		{
			name:               "unsolicited when not allowed",
			allowIDPInitiated:  false,
			inResponseTo:       "",
			possibleRequestIDs: []string{"id-expected"},
			err:                "`InResponseTo` does not match any of the possible request IDs (expected [id-expected])",
		},
		{
			name:               "solicited when not allowed",
			allowIDPInitiated:  false,
			inResponseTo:       "id-expected",
			possibleRequestIDs: []string{"id-expected"},
		},
		{
			name:               "solicited for another request when not allowed",
			allowIDPInitiated:  false,
			inResponseTo:       "id-other",
			possibleRequestIDs: []string{"id-expected"},
			err:                "`InResponseTo` does not match any of the possible request IDs (expected [id-expected])",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := ServiceProvider{
				AllowIDPInitiated: tc.allowIDPInitiated,
				ValidateRequestID: tc.validateRequestID,
			}

			err := s.validateRequestID(Response{InResponseTo: tc.inResponseTo}, tc.possibleRequestIDs)
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				return
			}

			assert.NoError(t, err)
		})
	}
}

func TestSPValidateAssertionInResponseToAllowIDPInitiated(t *testing.T) {
	testCases := []struct {
		name               string
		allowIDPInitiated  bool
		inResponseTo       string
		possibleRequestIDs []string
		err                string
	}{
		{
			name:               "unsolicited",
			allowIDPInitiated:  true,
			inResponseTo:       "",
			possibleRequestIDs: []string{""},
		},
		{
			name:               "unsolicited without possible request IDs",
			allowIDPInitiated:  true,
			inResponseTo:       "",
			possibleRequestIDs: nil,
		},
		{
			name:               "solicited",
			allowIDPInitiated:  true,
			inResponseTo:       "id-expected",
			possibleRequestIDs: []string{"", "id-expected"},
		},
		{
			name:               "solicited for another request",
			allowIDPInitiated:  true,
			inResponseTo:       "id-other",
			possibleRequestIDs: []string{"", "id-expected"},
			err:                "assertion SubjectConfirmation one of the possible request IDs ([ id-expected])",
		},
		{
			name:               "unsolicited when not allowed",
			allowIDPInitiated:  false,
			inResponseTo:       "",
			possibleRequestIDs: []string{"id-expected"},
			err:                "assertion SubjectConfirmation one of the possible request IDs ([id-expected])",
		},
		{
			name:               "solicited when not allowed",
			allowIDPInitiated:  false,
			inResponseTo:       "id-expected",
			possibleRequestIDs: []string{"id-expected"},
		},
		{
			name:               "solicited for another request when not allowed",
			allowIDPInitiated:  false,
			inResponseTo:       "id-other",
			possibleRequestIDs: []string{"id-expected"},
			err:                "assertion SubjectConfirmation one of the possible request IDs ([id-expected])",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewServiceProviderTest(t)
			s := ServiceProvider{
				Key:               test.Key,
				Certificate:       test.Certificate,
				MetadataURL:       mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
				AcsURL:            mustParseURL("https://15661444.ngrok.io/saml2/acs"),
				IDPMetadata:       &EntityDescriptor{},
				AllowIDPInitiated: tc.allowIDPInitiated,
			}
			require.NoError(t, xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata))

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromBytes(test.SamlResponse))
			assertionEl, err := s.decryptElement(doc.Root().FindElement("//EncryptedAssertion"))
			require.NoError(t, err)

			doc = etree.NewDocument()
			doc.SetRoot(assertionEl)
			assertionBuf, err := doc.WriteToBytes()
			require.NoError(t, err)

			assertion := Assertion{}
			require.NoError(t, xml.Unmarshal(assertionBuf, &assertion))
			assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData.InResponseTo = tc.inResponseTo

			err = s.validateAssertion(&assertion, tc.possibleRequestIDs, TimeNow())
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				return
			}

			assert.NoError(t, err)
		})
	}
}

func TestSPValidateAudienceRestriction(t *testing.T) {
	testCases := []struct {
		name                        string
		audiences                   string
		validateAudienceRestriction func(assertion *Assertion) error
		err                         string
	}{
		{
			name:      "ours",
			audiences: `<saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction>`,
		},
		{
			name:      "ours first of two",
			audiences: `<saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience><saml:Audience>https://other.example.com/</saml:Audience></saml:AudienceRestriction>`,
		},
		{
			name:      "ours second of two",
			audiences: `<saml:AudienceRestriction><saml:Audience>https://other.example.com/</saml:Audience><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction>`,
		},
		{
			name:      "ours in every restriction",
			audiences: `<saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction><saml:AudienceRestriction><saml:Audience>https://other.example.com/</saml:Audience><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction>`,
		},
		{
			name:      "other",
			audiences: `<saml:AudienceRestriction><saml:Audience>https://other.example.com/</saml:Audience></saml:AudienceRestriction>`,
			err:       "assertion Conditions AudienceRestriction does not contain \"https://sp.example.com/saml2/metadata\"",
		},
		{
			name:      "ours then other restriction",
			audiences: `<saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction><saml:AudienceRestriction><saml:Audience>https://other.example.com/</saml:Audience></saml:AudienceRestriction>`,
			err:       "assertion Conditions AudienceRestriction does not contain \"https://sp.example.com/saml2/metadata\"",
		},
		{
			name:      "other then ours restriction",
			audiences: `<saml:AudienceRestriction><saml:Audience>https://other.example.com/</saml:Audience></saml:AudienceRestriction><saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction>`,
			err:       "assertion Conditions AudienceRestriction does not contain \"https://sp.example.com/saml2/metadata\"",
		},
		{
			name:      "empty restriction",
			audiences: `<saml:AudienceRestriction></saml:AudienceRestriction>`,
			err:       "assertion Conditions AudienceRestriction does not contain \"https://sp.example.com/saml2/metadata\"",
		},
		{
			name:      "no restriction",
			audiences: ``,
			err:       "assertion Conditions does not contain an AudienceRestriction",
		},
		{
			name:      "no restriction with ValidateAudienceRestriction",
			audiences: ``,
			validateAudienceRestriction: func(*Assertion) error {
				return nil
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := ServiceProvider{
				MetadataURL:                 mustParseURL("https://sp.example.com/saml2/metadata"),
				ValidateAudienceRestriction: tc.validateAudienceRestriction,
			}

			conditions := &Conditions{}
			require.NoError(t, xml.Unmarshal([]byte(`<saml:Conditions xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">`+tc.audiences+`</saml:Conditions>`), conditions))

			err := s.validateAudienceRestriction(&Assertion{Conditions: conditions})
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				return
			}

			assert.NoError(t, err)
		})
	}
}

func TestSPValidateAssertionWithoutConditions(t *testing.T) {
	testCases := []struct {
		name                        string
		validateAudienceRestriction func(assertion *Assertion) error
		err                         string
	}{
		{
			name: "default",
			err:  "assertion Conditions does not contain an AudienceRestriction",
		},
		{
			name: "with ValidateAudienceRestriction",
			validateAudienceRestriction: func(*Assertion) error {
				return nil
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewServiceProviderTest(t)
			s := ServiceProvider{
				Key:                         test.Key,
				Certificate:                 test.Certificate,
				MetadataURL:                 mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
				AcsURL:                      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
				IDPMetadata:                 &EntityDescriptor{},
				ValidateAudienceRestriction: tc.validateAudienceRestriction,
			}
			require.NoError(t, xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata))

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromBytes(test.SamlResponse))
			assertionEl, err := s.decryptElement(doc.Root().FindElement("//EncryptedAssertion"))
			require.NoError(t, err)

			doc = etree.NewDocument()
			doc.SetRoot(assertionEl)
			assertionBuf, err := doc.WriteToBytes()
			require.NoError(t, err)

			assertion := Assertion{}
			require.NoError(t, xml.Unmarshal(assertionBuf, &assertion))
			assertion.Conditions = nil

			err = s.validateAssertion(&assertion, []string{"id-9e61753d64e928af5a7a341a97f420c9"}, TimeNow())
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				return
			}

			assert.NoError(t, err)
		})
	}
}

func TestSPValidateAssertionSubjectConfirmations(t *testing.T) {
	const (
		cm        = "urn:oasis:names:tc:SAML:2.0:cm:"
		recipient = "https://15661444.ngrok.io/saml2/acs"
		requestID = "id-9e61753d64e928af5a7a341a97f420c9"
	)

	confirmation := func(method, recipient string) SubjectConfirmation {
		return SubjectConfirmation{
			Method: method,
			SubjectConfirmationData: &SubjectConfirmationData{
				NotOnOrAfter: TimeNow().Add(time.Minute),
				Recipient:    recipient,
				InResponseTo: requestID,
			},
		}
	}

	expired := func() SubjectConfirmation {
		c := confirmation(cm+"bearer", recipient)
		c.SubjectConfirmationData.NotOnOrAfter = TimeNow().Add(-time.Hour)

		return c
	}
	otherRequest := func() SubjectConfirmation {
		c := confirmation(cm+"bearer", recipient)
		c.SubjectConfirmationData.InResponseTo = "id-other"

		return c
	}

	testCases := []struct {
		name    string
		subject func(subject *Subject) *Subject
		err     string
	}{
		{
			name: "bearer",
			subject: func(subject *Subject) *Subject {
				return subject
			},
		},
		{
			name: "bearer and holder-of-key for another recipient",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = []SubjectConfirmation{
					confirmation(cm+"bearer", recipient),
					confirmation(cm+"holder-of-key", "https://other.example.com/acs"),
				}

				return subject
			},
		},
		{
			name: "bearer for another recipient then ours",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = []SubjectConfirmation{
					confirmation(cm+"bearer", "https://other.example.com/acs"),
					confirmation(cm+"bearer", recipient),
				}

				return subject
			},
		},
		{
			name: "bearer for other recipients",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = []SubjectConfirmation{
					confirmation(cm+"bearer", "https://other.example.com/acs"),
					confirmation(cm+"bearer", "https://another.example.com/acs"),
				}

				return subject
			},
			err: "assertion SubjectConfirmation Recipient is not https://15661444.ngrok.io/saml2/acs",
		},
		{
			name: "expired bearer then valid",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = []SubjectConfirmation{expired(), confirmation(cm+"bearer", recipient)}
				return subject
			},
		},
		{
			name: "bearer for another request then valid",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = []SubjectConfirmation{otherRequest(), confirmation(cm+"bearer", recipient)}
				return subject
			},
		},
		{
			name: "expired bearers",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = []SubjectConfirmation{expired(), expired()}
				return subject
			},
			err: "assertion SubjectConfirmationData is expired",
		},
		{
			name: "bearers failing for different reasons",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = []SubjectConfirmation{expired(), otherRequest(), expired()}
				return subject
			},
			err: "assertion SubjectConfirmationData is expired; assertion SubjectConfirmation one of the possible request IDs ([id-9e61753d64e928af5a7a341a97f420c9])",
		},
		{
			name: "holder-of-key only",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = []SubjectConfirmation{
					confirmation(cm+"holder-of-key", recipient),
				}

				return subject
			},
			err: "assertion Subject does not contain a bearer SubjectConfirmation",
		},
		{
			name: "no subject confirmations",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = nil
				return subject
			},
			err: "assertion Subject does not contain a bearer SubjectConfirmation",
		},
		{
			name: "no subject",
			subject: func(*Subject) *Subject {
				return nil
			},
			err: "assertion Subject does not contain a bearer SubjectConfirmation",
		},
		{
			name: "bearer without subject confirmation data",
			subject: func(subject *Subject) *Subject {
				subject.SubjectConfirmations = []SubjectConfirmation{
					{Method: cm + "bearer"},
				}

				return subject
			},
			err: "assertion SubjectConfirmation does not contain SubjectConfirmationData",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s, assertion := newTestAssertion(t)
			assertion.Subject = tc.subject(assertion.Subject)

			err := s.validateAssertion(assertion, []string{requestID}, TimeNow())
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				return
			}

			assert.NoError(t, err)
		})
	}
}

func TestXswPermutationOneIsRejected(t *testing.T) {
	test := NewServiceProviderTest(t)
	idpMetadata := golden.Get(t, "TestSPCanHandleOneloginResponse_IDPMetadata")
	respStr := golden.Get(t, "TestXswPermutationOneIsRejected_response")
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05 UTC 2006", "Tue Jan 5 17:53:12 UTC 2016")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())

	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://29ee6d2e.ngrok.io/saml/metadata"),
		AcsURL:      mustParseURL("https://29ee6d2e.ngrok.io/saml/acs"),
		IDPMetadata: &EntityDescriptor{},
		// The identity provider signs with RSA-SHA1, which is only accepted when it is listed.
		SignatureMethods: sha1SignatureFixtureMethods,
		DigestMethods:    sha1DigestFixtureMethods,
	}
	err := xml.Unmarshal(idpMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", string(respStr))
	_, err = s.ParseResponse(&req, []string{"id-d40c15c104b52691eccf0a2a5c8a15595be75423"})
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"cannot validate signature on Response: Invalid Signature: the signature has no Reference to \"#_evil_response_ID\"")
}

func TestXswPermutationTwoIsRejected(t *testing.T) {
	test := NewServiceProviderTest(t)
	idpMetadata := golden.Get(t, "TestSPCanHandleOneloginResponse_IDPMetadata")
	respStr := golden.Get(t, "TestXswPermutationTwoIsRejected_response")
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05 UTC 2006", "Tue Jan 5 17:53:12 UTC 2016")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())

	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://29ee6d2e.ngrok.io/saml/metadata"),
		AcsURL:      mustParseURL("https://29ee6d2e.ngrok.io/saml/acs"),
		IDPMetadata: &EntityDescriptor{},
		// The identity provider signs with RSA-SHA1, which is only accepted when it is listed.
		SignatureMethods: sha1SignatureFixtureMethods,
		DigestMethods:    sha1DigestFixtureMethods,
	}
	err := xml.Unmarshal(idpMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", string(respStr))
	_, err = s.ParseResponse(&req, []string{"id-d40c15c104b52691eccf0a2a5c8a15595be75423"})
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"cannot validate signature on Response: Invalid Signature: the signature has no Reference to \"#_evil_response_ID\"")
}

func TestXswPermutationThreeIsRejected(t *testing.T) {
	test := NewServiceProviderTest(t)
	idpMetadata := golden.Get(t, "TestServiceProviderCanHandleSignedAssertionsResponse_IDPMetadata")
	respStr := golden.Get(t, "TestXswPermutationThreeIsRejected_response")
	TimeNow = func() time.Time {
		rv, _ := time.Parse(timeFormat, "2014-07-17T01:02:59Z")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())

	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("http://sp.example.com/demo1/metadata.php"),
		AcsURL:      mustParseURL("http://sp.example.com/demo1/index.php?acs"),
		IDPMetadata: &EntityDescriptor{},
		// The identity provider signs with RSA-SHA1, which is only accepted when it is listed.
		SignatureMethods: sha1SignatureFixtureMethods,
		DigestMethods:    sha1DigestFixtureMethods,
	}
	err := xml.Unmarshal(idpMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", string(respStr))
	_, err = s.ParseResponse(&req, []string{"ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685"})

	// This response contains two assertions. The first is missing a Signature element. The second is
	// signed by a certificate that is not yet valid at the time of issue.
	//
	// The Response is not signed, so it may carry only one assertion, and it is refused before either
	// assertion is looked at.
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"an unsigned Response must contain exactly one Assertion or EncryptedAssertion, not 2")
}

func TestXswPermutationFourIsRejected(t *testing.T) {
	test := NewServiceProviderTest(t)
	idpMetadata := golden.Get(t, "TestServiceProviderCanHandleSignedAssertionsResponse_IDPMetadata")
	respStr := golden.Get(t, "TestXswPermutationFourIsRejected_response")
	TimeNow = func() time.Time {
		rv, _ := time.Parse(timeFormat, "2014-07-17T01:02:59Z")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())

	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("http://sp.example.com/demo1/metadata.php"),
		AcsURL:      mustParseURL("http://sp.example.com/demo1/index.php?acs"),
		IDPMetadata: &EntityDescriptor{},
		// The identity provider signs with RSA-SHA1, which is only accepted when it is listed.
		SignatureMethods: sha1SignatureFixtureMethods,
		DigestMethods:    sha1DigestFixtureMethods,
	}
	err := xml.Unmarshal(idpMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", string(respStr))
	_, err = s.ParseResponse(&req, []string{"ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685"})

	// This permutation contains a signed assertion embedded within an unsigned assertion.
	// I'm pretty sure this is just not allowed, so we properly decide that there are no
	// signed assertions at all.
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr, "signature element not present")
}

func TestXswPermutationFiveIsRejected(t *testing.T) {
	test := NewServiceProviderTest(t)
	idpMetadata := golden.Get(t, "TestServiceProviderCanHandleSignedAssertionsResponse_IDPMetadata")
	respStr := golden.Get(t, "TestXswPermutationFiveIsRejected_response")
	TimeNow = func() time.Time {
		rv, _ := time.Parse(timeFormat, "2014-07-17T01:02:59Z")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())

	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("http://sp.example.com/demo1/metadata.php"),
		AcsURL:      mustParseURL("http://sp.example.com/demo1/index.php?acs"),
		IDPMetadata: &EntityDescriptor{},
		// The identity provider signs with RSA-SHA1, which is only accepted when it is listed.
		SignatureMethods: sha1SignatureFixtureMethods,
		DigestMethods:    sha1DigestFixtureMethods,
	}
	err := xml.Unmarshal(idpMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", string(respStr))
	_, err = s.ParseResponse(&req, []string{"ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685"})
	// The unsigned Response carries two assertions, so it is refused before either is looked at.
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"an unsigned Response must contain exactly one Assertion or EncryptedAssertion, not 2")
}

func TestXswPermutationSixIsRejected(t *testing.T) {
	test := NewServiceProviderTest(t)
	idpMetadata := golden.Get(t, "TestServiceProviderCanHandleSignedAssertionsResponse_IDPMetadata")
	respStr := golden.Get(t, "TestXswPermutationSixIsRejected_response")
	TimeNow = func() time.Time {
		rv, _ := time.Parse(timeFormat, "2014-07-17T01:02:59Z")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())

	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("http://sp.example.com/demo1/metadata.php"),
		AcsURL:      mustParseURL("http://sp.example.com/demo1/index.php?acs"),
		IDPMetadata: &EntityDescriptor{},
		// The identity provider signs with RSA-SHA1, which is only accepted when it is listed.
		SignatureMethods: sha1SignatureFixtureMethods,
		DigestMethods:    sha1DigestFixtureMethods,
	}
	err := xml.Unmarshal(idpMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", string(respStr))
	_, err = s.ParseResponse(&req, []string{"ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685"})
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"cannot validate signature on Assertion: Invalid Signature: the signature has no Reference to \"#_evil_assertion_ID\"")
}

func TestXswPermutationSevenIsRejected(t *testing.T) {
	test := NewServiceProviderTest(t)
	idpMetadata := golden.Get(t, "TestServiceProviderCanHandleSignedAssertionsResponse_IDPMetadata")
	respStr := golden.Get(t, "TestXswPermutationSevenIsRejected_response")
	TimeNow = func() time.Time {
		rv, _ := time.Parse(timeFormat, "2014-07-17T01:02:59Z")
		return rv
	}
	Clock = dsig.NewFakeClockAt(func() time.Time {
		rv, _ := time.Parse(timeFormat, "2014-07-17T14:12:57Z")
		return rv
	}())

	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("http://sp.example.com/demo1/metadata.php"),
		AcsURL:      mustParseURL("http://sp.example.com/demo1/index.php?acs"),
		IDPMetadata: &EntityDescriptor{},
		// The identity provider signs with RSA-SHA1, which is only accepted when it is listed.
		SignatureMethods: sha1SignatureFixtureMethods,
		DigestMethods:    sha1DigestFixtureMethods,
	}
	err := xml.Unmarshal(idpMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", string(respStr))
	_, err = s.ParseResponse(&req, []string{"ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685"})
	// It's the assertion signature that can't be verified. goxmldsig now runs the
	// signature check before the digest comparison, so the underlying
	// crypto error surfaces instead of the generic "Signature could not be verified".
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"cannot validate signature on Assertion: crypto/rsa: verification error")
}

func TestXswPermutationEightIsRejected(t *testing.T) {
	test := NewServiceProviderTest(t)
	idpMetadata := golden.Get(t, "TestServiceProviderCanHandleSignedAssertionsResponse_IDPMetadata")
	respStr := golden.Get(t, "TestXswPermutationEightIsRejected_response")
	TimeNow = func() time.Time {
		rv, _ := time.Parse(timeFormat, "2014-07-17T01:02:59Z")
		return rv
	}
	Clock = dsig.NewFakeClockAt(func() time.Time {
		rv, _ := time.Parse(timeFormat, "2014-07-17T14:12:57Z")
		return rv
	}())

	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("http://sp.example.com/demo1/metadata.php"),
		AcsURL:      mustParseURL("http://sp.example.com/demo1/index.php?acs"),
		IDPMetadata: &EntityDescriptor{},
		// The identity provider signs with RSA-SHA1, which is only accepted when it is listed.
		SignatureMethods: sha1SignatureFixtureMethods,
		DigestMethods:    sha1DigestFixtureMethods,
	}
	err := xml.Unmarshal(idpMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", string(respStr))
	_, err = s.ParseResponse(&req, []string{"ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685"})
	// It's the assertion signature that can't be verified. goxmldsig now runs the
	// signature check before the digest comparison, so the underlying
	// crypto error surfaces instead of the generic "Signature could not be verified".
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"cannot validate signature on Assertion: crypto/rsa: verification error")
}

func TestXswPermutationNineIsRejected(t *testing.T) {
	test := NewServiceProviderTest(t)
	idpMetadata := golden.Get(t, "TestServiceProviderCanHandleSignedAssertionsResponse_IDPMetadata")
	respStr := golden.Get(t, "TestXswPermutationNineIsRejected_response")
	TimeNow = func() time.Time {
		rv, _ := time.Parse(timeFormat, "2014-07-17T01:02:59Z")
		return rv
	}
	Clock = dsig.NewFakeClockAt(func() time.Time {
		rv, _ := time.Parse(timeFormat, "2014-07-17T14:12:57Z")
		return rv
	}())

	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("http://sp.example.com/demo1/metadata.php"),
		AcsURL:      mustParseURL("http://sp.example.com/demo1/index.php?acs"),
		IDPMetadata: &EntityDescriptor{},
		// The identity provider signs with RSA-SHA1, which is only accepted when it is listed.
		SignatureMethods: sha1SignatureFixtureMethods,
		DigestMethods:    sha1DigestFixtureMethods,
	}
	err := xml.Unmarshal(idpMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", string(respStr))
	_, err = s.ParseResponse(&req, []string{"ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685"})
	// It's the assertion signature that can't be verified. goxmldsig now runs the
	// signature check before the digest comparison, so the underlying
	// crypto error surfaces instead of the generic "Signature could not be verified".
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"cannot validate signature on Assertion: Invalid Signature: the signature has no Reference to \"#spoofed_assertion_id\"")
}

func TestSPRealWorldKeyInfoHasRSAPublicKeyNotX509Cert(t *testing.T) {
	// This is a real world SAML response that we observed. It contains <ds:RSAKeyValue> elements.
	idpMetadata := golden.Get(t, "TestSPRealWorldKeyInfoHasRSAPublicKeyNotX509Cert_idp_metadata")
	respStr := golden.Get(t, "TestSPRealWorldKeyInfoHasRSAPublicKeyNotX509Cert_response")
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05 MST 2006", "Fri Apr 21 13:12:51 UTC 2017")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())
	s := ServiceProvider{
		Key:         mustParsePrivateKey(golden.Get(t, "key_2017.pem")).(*rsa.PrivateKey),
		Certificate: mustParseCertificate(golden.Get(t, "cert_2017.pem")),
		MetadataURL: mustParseURL("https://preview.docrocket-ross.test.octolabs.io/saml/metadata"),
		AcsURL:      mustParseURL("https://preview.docrocket-ross.test.octolabs.io/saml/acs"),
		IDPMetadata: &EntityDescriptor{},
		// The identity provider signs with RSA-SHA1, which is only accepted when it is listed.
		SignatureMethods: sha1SignatureFixtureMethods,
		DigestMethods:    sha1DigestFixtureMethods,
	}
	err := xml.Unmarshal(idpMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(respStr))

	_, err = s.ParseResponse(&req, []string{"id-3992f74e652d89c3cf1efd6c7e472abaac9bc917"})
	if err != nil {
		assert.NoError(t, err.(*InvalidResponseError).PrivateErr)
	}

	assert.NoError(t, err)
}

func TestSPRealWorldAssertionSignedNotResponse(t *testing.T) {
	// This is a real world SAML response that we observed. It contains <ds:RSAKeyValue> elements rather than
	// a certificate in the response.
	idpMetadata := golden.Get(t, "TestSPRealWorldAssertionSignedNotResponse_idp_metadata")
	respStr := golden.Get(t, "TestSPRealWorldAssertionSignedNotResponse_response")

	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05 MST 2006", "Fri Apr 21 13:12:51 UTC 2017")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())

	s := ServiceProvider{
		Key:         mustParsePrivateKey(golden.Get(t, "key_2017.pem")).(*rsa.PrivateKey),
		Certificate: mustParseCertificate(golden.Get(t, "cert_2017.pem")),
		MetadataURL: mustParseURL("https://preview.docrocket-ross.test.octolabs.io/saml/metadata"),
		AcsURL:      mustParseURL("https://preview.docrocket-ross.test.octolabs.io/saml/acs"),
		IDPMetadata: &EntityDescriptor{},
		// The identity provider signs with RSA-SHA1, which is only accepted when it is listed.
		SignatureMethods: sha1SignatureFixtureMethods,
		DigestMethods:    sha1DigestFixtureMethods,
	}
	err := xml.Unmarshal(idpMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(respStr))

	_, err = s.ParseResponse(&req, []string{"id-3992f74e652d89c3cf1efd6c7e472abaac9bc917"})
	if err != nil {
		assert.NoError(t, err.(*InvalidResponseError).PrivateErr)
	}

	assert.NoError(t, err)
}

func TestServiceProviderCanHandleSignedAssertionsResponse(t *testing.T) {
	test := NewServiceProviderTest(t)

	// Note: This test uses an actual response from onelogin, submitted by a user.
	// However, the test data below isn't actually valid -- the issue instant is
	// before the certificate's issued time. In order to preserve this test data and
	// signatures, we assign a different time to Clock, used by xmldsig than to
	// TimeNow which is used to verify the issue time of the SAML assertion.

	Clock = dsig.NewFakeClockAt(func() time.Time {
		rv, _ := time.Parse(timeFormat, "2014-07-17T14:12:57Z")
		return rv
	}())
	TimeNow = func() time.Time {
		rv, _ := time.Parse(timeFormat, "2014-07-17T01:02:59Z")
		return rv
	}

	SamlResponse := golden.Get(t, "TestServiceProviderCanHandleSignedAssertionsResponse_response")
	test.IDPMetadata = golden.Get(t, "TestServiceProviderCanHandleSignedAssertionsResponse_IDPMetadata")
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("http://sp.example.com/demo1/metadata.php"),
		AcsURL:      mustParseURL("http://sp.example.com/demo1/index.php?acs"),
		IDPMetadata: &EntityDescriptor{},
		// The identity provider signs with RSA-SHA1, which is only accepted when it is listed.
		SignatureMethods: sha1SignatureFixtureMethods,
		DigestMethods:    sha1DigestFixtureMethods,
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", string(SamlResponse))

	assertion, err := s.ParseResponse(&req, []string{"ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685"})
	if err != nil {
		t.Logf("%s", err.(*InvalidResponseError).PrivateErr)
	}

	assert.NoError(t, err)

	assert.Equal(t, "_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7", assertion.Subject.NameID.Value)
	assert.Equal(t, []Attribute{
		{
			Name:       "uid",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "test",
				},
			},
		},
		{
			Name:       "mail",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "test@example.com",
				},
			},
		},
		{
			Name:       "eduPersonAffiliation",
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values: []AttributeValue{
				{
					Type:  "xs:string",
					Value: "users",
				},
				{
					Type:  "xs:string",
					Value: "examplerole1",
				},
			},
		},
	}, assertion.AttributeStatements[0].Attributes)
}

func TestSPResponseWithNoIssuer(t *testing.T) {
	test := NewServiceProviderTest(t)

	// This test case for the IdP response with no <Issuer> element. SAML standard says
	// that the <Issuer> element MAY be omitted in the <Response> (but MUST present in the <Assertion>).

	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}

	// Response with no <Issuer> (modified ServiceProviderTest.CapturedSamlResponse), with its assertion encrypted
	// in GCM mode, as the Response is not signed.
	samlResponse := withGCMEncryptedAssertions(t, golden.Get(t, "TestSPResponseWithNoIssuer_response"), test.Key, test.Certificate)
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(samlResponse))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.NoError(t, err)
}

func TestGetArtifactBindingLocation(t *testing.T) {
	test := NewServiceProviderTest(t)
	test.IDPMetadata = golden.Get(t, "TestGetArtifactBindingLocation_IDPMetadata")

	sp := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:      mustParseURL("https://example.com/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}

	location := sp.GetArtifactBindingLocation(SOAPBinding)
	assert.Equal(t, location, "")

	err := xml.Unmarshal(test.IDPMetadata, &sp.IDPMetadata)
	assert.NoError(t, err)

	location = sp.GetArtifactBindingLocation(SOAPBinding)
	assert.Equal(t, location, "https://samltest.id/idp/profile/SAML2/SOAP/ArtifactResolution")
}

func TestMakeArtifactResolveRequest(t *testing.T) {
	test := NewServiceProviderTest(t)

	sp := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:      mustParseURL("https://example.com/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}

	req, err := sp.MakeArtifactResolveRequest("artifactId")
	assert.NoError(t, err)

	x, err := xml.Marshal(req)
	assert.NoError(t, err)
	golden.Assert(t, string(x), t.Name())
}

func TestMakeSignedArtifactResolveRequest(t *testing.T) {
	test := NewServiceProviderTest(t)

	sp := ServiceProvider{
		Key:             test.Key,
		Certificate:     test.Certificate,
		MetadataURL:     mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:          mustParseURL("https://example.com/saml2/acs"),
		IDPMetadata:     &EntityDescriptor{},
		SignatureMethod: dsig.RSASHA1SignatureMethod,
	}

	req, err := sp.MakeArtifactResolveRequest("artifactId")
	assert.NoError(t, err)

	x, err := xml.Marshal(req)
	assert.NoError(t, err)
	golden.Assert(t, string(x), t.Name())
}

func TestMakeSignedArtifactResolveRequestWithBogusSignatureMethod(t *testing.T) {
	test := NewServiceProviderTest(t)

	sp := ServiceProvider{
		Key:             test.Key,
		Certificate:     test.Certificate,
		MetadataURL:     mustParseURL("https://example.com/saml2/metadata"),
		AcsURL:          mustParseURL("https://example.com/saml2/acs"),
		IDPMetadata:     &EntityDescriptor{},
		SignatureMethod: "bogus",
	}

	_, err := sp.MakeArtifactResolveRequest("artifactId")
	assert.ErrorContains(t, err, "invalid signing method bogus")
}

func TestParseXMLArtifactResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	TimeNow = func() time.Time {
		rv, _ := time.Parse(timeFormat, "2021-08-17T10:26:57Z")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())

	// an actual response from samltest.id.
	samlResponse := golden.Get(t, "TestParseXMLArtifactResponse_response")
	test.IDPMetadata = golden.Get(t, "TestGetArtifactBindingLocation_IDPMetadata")

	sp := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("http://localhost:8000/saml/metadata"),
		AcsURL:      mustParseURL("http://localhost:8000/saml/acs"),
		IDPMetadata: &EntityDescriptor{},
	}

	err := xml.Unmarshal(test.IDPMetadata, &sp.IDPMetadata)
	assert.NoError(t, err)

	possibleReqIDs := []string{"id-f3c7bc7d626a4ededa6028b718e5252c6e770b94"}
	reqID := "id-218eb155248f7db7c85fe4e2709a3f17a70d09c7"

	assertion, err := sp.ParseXMLArtifactResponse(samlResponse, possibleReqIDs, reqID, sp.AcsURL)
	assert.NoError(t, err)

	x, err := xml.Marshal(assertion)
	assert.NoError(t, err)

	golden.Assert(t, string(x), t.Name()+"_assertion")
}

func TestParseBadXMLArtifactResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	TimeNow = func() time.Time {
		rv, _ := time.Parse(timeFormat, "2021-08-17T10:26:57Z")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())

	// an actual response from samltest.id.
	samlResponse := golden.Get(t, "TestParseXMLArtifactResponse_response")
	test.IDPMetadata = golden.Get(t, "TestGetArtifactBindingLocation_IDPMetadata")

	possibleReqIDs := []string{"id-f3c7bc7d626a4ededa6028b718e5252c6e770b94"}
	reqID := "id-218eb155248f7db7c85fe4e2709a3f17a70d09c7"

	sp := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("http://localhost:8000/saml/metadata"),
		AcsURL:      mustParseURL("https://example.com/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}

	assertion, err := sp.ParseXMLArtifactResponse(samlResponse, possibleReqIDs, reqID, sp.AcsURL)
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"response Issuer does not match the IDP metadata (expected \"\")")
	assert.Nil(t, assertion)

	err = xml.Unmarshal(test.IDPMetadata, &sp.IDPMetadata)
	assert.NoError(t, err)

	assertion, err = sp.ParseXMLArtifactResponse(samlResponse, possibleReqIDs, reqID, sp.AcsURL)
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"`Destination` does not match requested URL or AcsURL (destination \"http://localhost:8000/saml/acs\", requested \"https://example.com/saml2/acs\", acs \"https://example.com/saml2/acs\")")
	assert.Nil(t, assertion)

	sp.AcsURL = mustParseURL("http://localhost:8000/saml/acs")

	// TimeNow is used to verify the response time.
	TimeNow = func() time.Time {
		rv, _ := time.Parse(timeFormat, "2022-08-17T10:26:57Z")
		return rv
	}

	assertion, err = sp.ParseXMLArtifactResponse(samlResponse, possibleReqIDs, reqID, sp.AcsURL)
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"response expired at 2021-08-17 10:28:50.146 +0000 UTC")
	assert.Nil(t, assertion)

	// Clock is used to verify the certificate.
	Clock = dsig.NewFakeClockAt(func() time.Time {
		rv, _ := time.Parse(timeFormat, "2039-08-17T10:26:57Z")
		return rv
	}())
	TimeNow = func() time.Time {
		rv, _ := time.Parse(timeFormat, "2021-08-17T10:26:57Z")
		return rv
	}

	assertion, err = sp.ParseXMLArtifactResponse(samlResponse, possibleReqIDs, reqID, sp.AcsURL)
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"cannot validate signature on ArtifactResponse: Cert is not valid at this time")
	assert.Nil(t, assertion)

	Clock = dsig.NewFakeClockAt(TimeNow())

	wrongReqID := "id-218eb155248f7db7c85fe4e2709a3f17a70d09c8"
	assertion, err = sp.ParseXMLArtifactResponse(samlResponse, possibleReqIDs, wrongReqID, sp.AcsURL)
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"`InResponseTo` does not match the artifact request ID (expected id-218eb155248f7db7c85fe4e2709a3f17a70d09c8)")
	assert.Nil(t, assertion)

	wrongPossibleReqIDs := []string{"id-f3c7bc7d626a4ededa6028b718e5252c6e770b95"}
	assertion, err = sp.ParseXMLArtifactResponse(samlResponse, wrongPossibleReqIDs, reqID, sp.AcsURL)
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"`InResponseTo` does not match any of the possible request IDs (expected [id-f3c7bc7d626a4ededa6028b718e5252c6e770b95])")
	assert.Nil(t, assertion)

	// random other key.
	sp.Key = mustParsePrivateKey(golden.Get(t, "key_2017.pem")).(*rsa.PrivateKey)
	assertion, err = sp.ParseXMLArtifactResponse(samlResponse, possibleReqIDs, reqID, sp.AcsURL)
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"failed to decrypt EncryptedAssertion: failed to decrypt key from response: certificate does not match provided key")
	assert.Nil(t, assertion)

	// no input.
	assertion, err = sp.ParseXMLArtifactResponse([]byte("<!-- no xml root -->"), possibleReqIDs, reqID, sp.AcsURL)
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"invalid xml: no root")
	assert.Nil(t, assertion)

	assertion, err = sp.ParseXMLArtifactResponse([]byte("<invalid xml"), possibleReqIDs, reqID, sp.AcsURL)
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"invalid xml: XML syntax error on line 1: unexpected EOF")
	assert.Nil(t, assertion)
}

func TestParseBadXMLResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	TimeNow = func() time.Time {
		rv, _ := time.Parse(timeFormat, "2021-08-17T10:26:57Z")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())

	sp := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("http://localhost:8000/saml/metadata"),
		AcsURL:      mustParseURL("https://example.com/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}

	assertion, err := sp.ParseXMLResponse([]byte("<!-- no xml root -->"), []string{}, mustParseURL("http://test.com"))
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"invalid xml: no root")
	assert.Nil(t, assertion)

	assertion, err = sp.ParseXMLResponse([]byte("<invalid xml"), []string{}, mustParseURL("http://test.com"))
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"invalid xml: XML syntax error on line 1: unexpected EOF")
	assert.Nil(t, assertion)
}

func TestMultipleAssertions(t *testing.T) {
	idpMetadata := golden.Get(t, "TestSPRealWorldKeyInfoHasRSAPublicKeyNotX509Cert_idp_metadata")
	respStr := golden.Get(t, "TestSPMultipleAssertions")
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05 MST 2006", "Fri Apr 21 13:12:51 UTC 2017")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())
	s := ServiceProvider{
		Key:         mustParsePrivateKey(golden.Get(t, "key_2017.pem")).(*rsa.PrivateKey),
		Certificate: mustParseCertificate(golden.Get(t, "cert_2017.pem")),
		MetadataURL: mustParseURL("https://preview.docrocket-ross.test.octolabs.io/saml/metadata"),
		AcsURL:      mustParseURL("https://preview.docrocket-ross.test.octolabs.io/saml/acs"),
		IDPMetadata: &EntityDescriptor{},
		// The identity provider signs with RSA-SHA1, which is only accepted when it is listed.
		SignatureMethods: sha1SignatureFixtureMethods,
		DigestMethods:    sha1DigestFixtureMethods,
	}
	err := xml.Unmarshal(idpMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(respStr))
	profile, err := s.ParseResponse(&req, []string{"id-3992f74e652d89c3cf1efd6c7e472abaac9bc917"})

	// The unsigned Response carries an injected, unsigned assertion for admin@evil.com beside the signed one. It
	// was accepted, and the signed assertion returned, before an unsigned Response could carry only one.
	require.Error(t, err)
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"an unsigned Response must contain exactly one Assertion or EncryptedAssertion, not 2")
	assert.Nil(t, profile)
}

func TestSPRejectsMalformedResponse(t *testing.T) {
	test := NewServiceProviderTest(t)
	// An actual response from google.
	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05 UTC 2006", "Tue Jan 5 16:55:39 UTC 2016")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())
	SamlResponse := golden.Get(t, "TestSPRejectsMalformedResponse_response")
	test.IDPMetadata = golden.Get(t, "TestSPRejectsMalformedResponse_IDPMetadata")

	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://29ee6d2e.ngrok.io/saml/metadata"),
		AcsURL:      mustParseURL("https://29ee6d2e.ngrok.io/saml/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	// this is a valid response.
	{
		req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
		req.PostForm.Set("SAMLResponse", string(SamlResponse))
		assertion, err := s.ParseResponse(&req, []string{"id-fd419a5ab0472645427f8e07d87a3a5dd0b2e9a6"})
		assert.NoError(t, err)
		assert.Equal(t, "ross@octolabs.io", assertion.Subject.NameID.Value)
	}

	// this is a valid response but with a comment injected.
	{
		x, _ := base64.StdEncoding.DecodeString(string(SamlResponse))
		y := strings.Replace(string(x), "<saml2p:Response", "<saml2p:Response ::foo=\"bar\"", 1)
		SamlResponse = []byte(base64.StdEncoding.EncodeToString([]byte(y)))

		req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
		req.PostForm.Set("SAMLResponse", string(SamlResponse))
		assertion, err := s.ParseResponse(&req, []string{"id-fd419a5ab0472645427f8e07d87a3a5dd0b2e9a6"})
		assert.NotNil(t, err)
		assert.Nil(t, assertion)
	}
}

func TestSPInvalidResponses(t *testing.T) {
	test := NewServiceProviderTest(t)
	s := ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	err := xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata)
	assert.NoError(t, err)

	req := http.Request{PostForm: url.Values{}, URL: &s.AcsURL}
	req.PostForm.Set("SAMLResponse", "???")
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"cannot parse base64: illegal base64 data at input byte 0")

	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString([]byte("<hello>World!</hello>")))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"cannot unmarshal response: expected element type <Response> but have <hello>")

	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	_, err = s.ParseResponse(&req, []string{"wrongRequestID"})
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"`InResponseTo` does not match any of the possible request IDs (expected [wrongRequestID])")

	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05 MST 2006", "Mon Nov 30 20:57:09 UTC 2016")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())

	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"response expired at 2015-12-01 01:57:51.375 +0000 UTC")

	TimeNow = func() time.Time {
		rv, _ := time.Parse("Mon Jan 2 15:04:05 MST 2006", "Mon Dec 1 01:57:09 UTC 2015")
		return rv
	}
	Clock = dsig.NewFakeClockAt(TimeNow())

	s.IDPMetadata.EntityID = "http://snakeoil.com"

	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"response Issuer does not match the IDP metadata (expected \"http://snakeoil.com\")")

	s.IDPMetadata.EntityID = "https://idp.testshib.org/idp/shibboleth"

	oldSpStatusSuccess := StatusSuccess
	StatusSuccess = "not:the:success:value"

	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	// The status of the identity provider is exposed as a StatusError, which the InvalidResponseError wraps.
	var statusErr *StatusError

	require.True(t, errors.As(err, &statusErr), "%v", err)
	assert.True(t, errors.Is(err, ErrReceivedStatus))
	assert.Equal(t, statusErr.TopLevelField, "urn:oasis:names:tc:SAML:2.0:status:Success")
	assert.Equal(t, err.Error(), "Authentication failed")

	StatusSuccess = oldSpStatusSuccess

	s.IDPMetadata.IDPSSODescriptors[0].KeyDescriptors[0].KeyInfo.X509Data.X509Certificates[0].Data = "invalid"

	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})
	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"cannot validate signature on Assertion: cannot parse certificate: illegal base64 data at input byte 4")

	s.IDPMetadata.IDPSSODescriptors[0].KeyDescriptors[0].KeyInfo.X509Data.X509Certificates[0].Data = "aW52YWxpZA=="

	req.PostForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	_, err = s.ParseResponse(&req, []string{"id-9e61753d64e928af5a7a341a97f420c9"})

	assert.EqualError(t, err.(*InvalidResponseError).PrivateErr,
		"cannot validate signature on Assertion: x509: malformed certificate")
}

func newTestAssertion(t *testing.T) (*ServiceProvider, *Assertion) {
	test := NewServiceProviderTest(t)
	s := &ServiceProvider{
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://15661444.ngrok.io/saml2/metadata"),
		AcsURL:      mustParseURL("https://15661444.ngrok.io/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	require.NoError(t, xml.Unmarshal(test.IDPMetadata, &s.IDPMetadata))

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(test.SamlResponse))
	assertionEl, err := s.decryptElement(doc.Root().FindElement("//EncryptedAssertion"))
	require.NoError(t, err)

	doc = etree.NewDocument()
	doc.SetRoot(assertionEl)
	assertionBuf, err := doc.WriteToBytes()
	require.NoError(t, err)

	assertion := &Assertion{}
	require.NoError(t, xml.Unmarshal(assertionBuf, assertion))

	return s, assertion
}
