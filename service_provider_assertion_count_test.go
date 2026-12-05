package saml

import (
	"crypto"
	"crypto/rsa"
	"encoding/xml"
	"io"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
)

// countingKey is the key of a service provider that counts the RSA decryptions made with it.
type countingKey struct {
	*rsa.PrivateKey

	decryptions *atomic.Int32
}

func (k countingKey) Decrypt(rand io.Reader, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	k.decryptions.Add(1)

	return k.PrivateKey.Decrypt(rand, ciphertext, opts)
}

// countingSP returns a service provider whose key counts its decryptions, and the count.
func countingSP(t *testing.T) (*ServiceProvider, *atomic.Int32) {
	t.Helper()

	test := NewServiceProviderTest(t)
	decryptions := &atomic.Int32{}
	sp := &ServiceProvider{
		Key:         countingKey{PrivateKey: test.Key, decryptions: decryptions},
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://sp.example.com/saml2/metadata"),
		AcsURL:      mustParseURL("https://sp.example.com/saml2/acs"),
		IDPMetadata: &EntityDescriptor{},
	}
	require.NoError(t, xml.Unmarshal(test.IDPMetadata, sp.IDPMetadata))

	return sp, decryptions
}

const unsignedResponseAssertionsError = "an unsigned Response must contain exactly one Assertion or EncryptedAssertion, not "

const unsignedResponseAssertion = `<saml:Assertion ID="id-a" Version="2.0"><saml:Issuer>x</saml:Issuer></saml:Assertion>`

// Each assertion of an unsigned Response is decrypted and has its signature verified, so a Response with many would
// cost an RSA decryption and a signature verification for each, which anyone can send.
func TestSPRefusesUnsignedResponseWithAssertionsBeforeDecryption(t *testing.T) {
	sp, decryptions := countingSP(t)
	plaintext := []byte(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="id-a" Version="2.0"/>`)
	encrypted := encryptedAssertionTo(t, sp.Certificate, plaintext)

	for _, tc := range []struct {
		name    string
		content []string
		count   string
	}{
		{"two encrypted assertions", []string{encrypted, encrypted}, "2"},
		{"an assertion and an encrypted assertion", []string{unsignedResponseAssertion, encrypted}, "2"},
		{"two assertions", []string{unsignedResponseAssertion, unsignedResponseAssertion}, "2"},
		{"many encrypted assertions", []string{encrypted, encrypted, encrypted, encrypted, encrypted}, "5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decryptions.Store(0)

			_, err := sp.ParseXMLResponse(unsignedResponseWith(t, sp, tc.content...), []string{"id-1"}, sp.AcsURL)
			require.Error(t, err)
			assert.EqualError(t, privateError(err), unsignedResponseAssertionsError+tc.count)
			assert.Equal(t, int32(0), decryptions.Load())
		})
	}

	// One encrypted assertion is decrypted, and refused for having no signature, which shows that the count of
	// decryptions above means something.
	t.Run("one encrypted assertion", func(t *testing.T) {
		decryptions.Store(0)

		_, err := sp.ParseXMLResponse(unsignedResponseWith(t, sp, encrypted), []string{"id-1"}, sp.AcsURL)
		require.Error(t, err)
		assert.NotContains(t, privateError(err).Error(), unsignedResponseAssertionsError)
		assert.Positive(t, decryptions.Load())
	})
}

// A Response whose signature is verified needs no signature on its assertions, so it may carry more than one, of
// which the first is returned.
func TestSPAcceptsSignedResponseWithTwoAssertions(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.SP.IDPMetadata = test.IDP.Metadata()

	previousClock := Clock

	t.Cleanup(func() { Clock = previousClock })

	Clock = dsig.NewFakeClockAt(test.Certificate.NotBefore)

	metadata := test.SP.Metadata()
	descriptor := &metadata.SPSSODescriptors[0]
	descriptor.KeyDescriptors = nil
	req := &IdpAuthnRequest{
		IDP:                     &test.IDP,
		HTTPRequest:             httptest.NewRequest("GET", "/", nil),
		Now:                     TimeNow(),
		ServiceProviderMetadata: metadata,
		SPSSODescriptor:         descriptor,
		ACSEndpoint:             &descriptor.AssertionConsumerServices[0],
	}
	req.Request.ID = "id-request"
	req.Request.Issuer = &Issuer{Value: test.SP.MetadataURL.String()}

	assertionEls := make([]*etree.Element, 0, 2)

	for _, nameID := range []string{"alice", "bob"} {
		require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(req, &Session{ID: "session-" + nameID, NameID: nameID}))
		require.NoError(t, req.MakeAssertionEl())

		assertionEls = append(assertionEls, req.AssertionEl)
	}

	response := req.newResponse(Status{StatusCode: StatusCode{Value: StatusSuccess}})
	responseEl := mustElement(response.Element())

	for _, el := range assertionEls {
		responseEl.AddChild(el.Copy())
	}

	signingContext, err := test.IDP.signingContext()
	require.NoError(t, err)

	signedEl, err := signingContext.SignEnveloped(responseEl)
	require.NoError(t, err)

	response.Signature = signedEl.ChildElements()[len(signedEl.ChildElements())-1]
	responseEl = mustElement(response.Element())

	for _, el := range assertionEls {
		responseEl.AddChild(el.Copy())
	}

	doc := etree.NewDocument()
	doc.SetRoot(responseEl)
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	assertion, err := test.SP.ParseXMLResponse(body, []string{"id-request"}, test.SP.AcsURL)
	require.NoError(t, err)
	assert.Equal(t, assertionEls[0].SelectAttrValue("ID", ""), assertion.ID)
	assert.NotEqual(t, assertionEls[1].SelectAttrValue("ID", ""), assertion.ID)

	// Without the signature of the Response, the same two assertions are refused, though each is signed.
	unsigned := etree.NewDocument()
	unsignedEl := mustElement(req.newResponse(Status{StatusCode: StatusCode{Value: StatusSuccess}}).Element())

	for _, el := range assertionEls {
		unsignedEl.AddChild(el.Copy())
	}

	unsigned.SetRoot(unsignedEl)
	body, err = unsigned.WriteToBytes()
	require.NoError(t, err)

	_, err = test.SP.ParseXMLResponse(body, []string{"id-request"}, test.SP.AcsURL)
	require.Error(t, err)
	assert.EqualError(t, privateError(err), unsignedResponseAssertionsError+"2")
}
