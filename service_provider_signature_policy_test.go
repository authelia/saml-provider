package saml

import (
	"crypto"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // The tests are of signatures with SHA-1.
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
)

// sha1SignatureFixtureMethods and sha1DigestFixtureMethods accept SHA-1 beside SHA-256, for the fixtures that an
// identity provider signed with RSA-SHA1.
var (
	sha1SignatureFixtureMethods = []string{dsig.RSASHA256SignatureMethod, dsig.RSASHA1SignatureMethod}
	sha1DigestFixtureMethods    = []string{dsig.SHA256DigestMethod, dsig.SHA1DigestMethod}
)

// sha1Accepted lists SHA-1 among the algorithms that the service provider accepts, as one that must accept it
// from an identity provider that can sign with nothing else would.
func sha1Accepted(sp *ServiceProvider) {
	sp.SignatureMethods = sha1SignatureFixtureMethods
	sp.DigestMethods = sha1DigestFixtureMethods
}

// signatureMethodResponse returns a response in plaintext from the identity provider to the test service provider,
// for the request id-request, which signs what sign says with the signature and digest methods.
func signatureMethodResponse(t *testing.T, sign ResponseSigning, signatureMethod, digestMethod string) (*IdentityProviderTest, string) {
	t.Helper()

	test, req := encryptedPartsRequest(t)

	if sign == SignResponse {
		wantAssertionsSigned := false
		req.SPSSODescriptor.WantAssertionsSigned = &wantAssertionsSigned
	}

	test.IDP.IssuancePolicy = issuancePolicyFunc(func(r IssuanceRequest) (Issuance, error) {
		issuance := r.Defaults
		issuance.Sign = sign
		issuance.SignatureMethod = signatureMethod
		issuance.DigestMethod = digestMethod
		issuance.AssertionEncryption = NoAssertionEncryption

		return issuance, nil
	})

	return test, respond(t, req)
}

// SHA-1 is no longer collision resistant (RFC 6194), so a signature that uses it, as its signature method or as
// the digest of a Reference, is refused by default, as the identity provider of this library refuses it. Listing it
// accepts it.
func TestSPRefusesSHA1SignaturesUnlessListed(t *testing.T) {
	for name, tc := range map[string]struct {
		sign            ResponseSigning
		signatureMethod string
		digestMethod    string
	}{
		"response and assertion":        {SignResponseAndAssertion, dsig.RSASHA1SignatureMethod, dsig.SHA1DigestMethod},
		"response only":                 {SignResponse, dsig.RSASHA1SignatureMethod, dsig.SHA256DigestMethod},
		"assertion only":                {SignAssertion, dsig.RSASHA1SignatureMethod, dsig.SHA256DigestMethod},
		"sha-1 digest of the response":  {SignResponse, dsig.RSASHA256SignatureMethod, dsig.SHA1DigestMethod},
		"sha-1 digest of the assertion": {SignAssertion, dsig.RSASHA256SignatureMethod, dsig.SHA1DigestMethod},
	} {
		t.Run(name, func(t *testing.T) {
			test, body := signatureMethodResponse(t, tc.sign, tc.signatureMethod, tc.digestMethod)

			_, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
			require.Error(t, err)
			assert.ErrorContains(t, privateError(err), "is not allowed")

			sha1Accepted(&test.SP)

			assertion, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
			require.NoError(t, err)
			assert.Equal(t, "alice@example.com", assertion.Subject.NameID.Value)
		})
	}
}

func TestSPAcceptsSHA2SignaturesByDefault(t *testing.T) {
	for _, method := range []string{dsig.RSASHA256SignatureMethod, dsig.RSASHA384SignatureMethod, dsig.RSASHA512SignatureMethod} {
		t.Run(method, func(t *testing.T) {
			test, body := signatureMethodResponse(t, SignResponseAndAssertion, method, dsig.SHA512DigestMethod)

			_, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
			require.NoError(t, err)
		})
	}
}

// Only what is listed is accepted, so a list without SHA-512 refuses it.
func TestSPRefusesSignatureMethodsThatAreNotListed(t *testing.T) {
	test, body := signatureMethodResponse(t, SignResponseAndAssertion, dsig.RSASHA512SignatureMethod, dsig.SHA256DigestMethod)
	test.SP.SignatureMethods = []string{dsig.RSASHA256SignatureMethod}

	_, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
	require.Error(t, err)
	assert.ErrorContains(t, privateError(err), "is not allowed")

	test.SP.SignatureMethods = []string{"urn:example:unsupported"}

	_, err = test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
	require.Error(t, err)
	assert.ErrorContains(t, privateError(err), "ServiceProvider.SignatureMethods")
}

// recordingSignatureVerifier is a SignatureVerifier that accepts every signature it is given.
type recordingSignatureVerifier struct {
	calls int
}

func (v *recordingSignatureVerifier) VerifySignature(_ *ValidationContext, _ *etree.Element) error {
	v.calls++

	return nil
}

// The algorithms are held to also when a SignatureVerifier verifies the signature, which may not look at them.
func TestSPRefusesSHA1SignatureBeforeSignatureVerifier(t *testing.T) {
	test, body := signatureMethodResponse(t, SignResponseAndAssertion, dsig.RSASHA1SignatureMethod, dsig.SHA256DigestMethod)

	verifier := &recordingSignatureVerifier{}
	test.SP.SignatureVerifier = verifier

	_, err := test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
	require.Error(t, err)
	assert.ErrorContains(t, privateError(err), "is not allowed")
	assert.Equal(t, 0, verifier.calls)

	sha1Accepted(&test.SP)

	_, err = test.SP.ParseXMLResponse([]byte(body), []string{"id-request"}, test.SP.AcsURL)
	require.NoError(t, err)
	assert.NotZero(t, verifier.calls)
}

func TestSPRefusesSHA1LogoutResponseUnlessListed(t *testing.T) {
	t.Run("post", func(t *testing.T) {
		f := newLogoutResponseFixture(t)

		idp := ServiceProvider{
			EntityID:        f.sp.IDPMetadata.EntityID,
			Key:             f.key,
			Certificate:     f.cert,
			IDPMetadata:     f.sp.IDPMetadata,
			SignatureMethod: dsig.RSASHA1SignatureMethod,
		}
		response, err := idp.MakeLogoutResponse(f.sp.SloURL.String(), "id-request")
		require.NoError(t, err)

		doc := etree.NewDocument()
		doc.SetRoot(response.Element())
		body, err := doc.WriteToBytes()
		require.NoError(t, err)

		form := base64.StdEncoding.EncodeToString(body)

		err = f.sp.ValidateLogoutResponseForm(form, []string{"id-request"})
		require.Error(t, err)
		assert.ErrorContains(t, privateError(err), "is not allowed")

		sha1Accepted(&f.sp)
		assert.NoError(t, f.sp.ValidateLogoutResponseForm(form, []string{"id-request"}))
	})

	t.Run("redirect", func(t *testing.T) {
		f := newLogoutResponseFixture(t)
		query := "SAMLResponse=" + url.QueryEscape(f.message) + "&RelayState=relay&SigAlg=" + url.QueryEscape(dsig.RSASHA1SignatureMethod)
		digest := sha1.Sum([]byte(query)) //nolint:gosec // The test is of a signature with SHA-1.
		signature, err := f.key.Sign(rand.Reader, digest[:], crypto.SHA1)
		require.NoError(t, err)

		query += "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(signature))

		err = f.sp.ValidateLogoutResponseRedirect(&url.URL{RawQuery: query}, []string{"id-request"})
		require.Error(t, err)
		assert.ErrorContains(t, privateError(err), "is not allowed")

		// The query has no digest, so only the signature method needs listing.
		f.sp.SignatureMethods = []string{dsig.RSASHA1SignatureMethod}
		assert.NoError(t, f.sp.ValidateLogoutResponseRedirect(&url.URL{RawQuery: query}, []string{"id-request"}))
	})
}
