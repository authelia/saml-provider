// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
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

			_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			require.Error(t, err)
			assert.ErrorContains(t, privateError(err), "is not allowed")

			sha1Accepted(&test.SP)

			assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			require.NoError(t, err)
			assert.Equal(t, "alice@example.com", assertion.Assertion().Subject.NameID.Value)
		})
	}
}

func TestSPAcceptsSHA2SignaturesByDefault(t *testing.T) {
	for _, method := range []string{dsig.RSASHA256SignatureMethod, dsig.RSASHA384SignatureMethod, dsig.RSASHA512SignatureMethod} {
		t.Run(method, func(t *testing.T) {
			test, body := signatureMethodResponse(t, SignResponseAndAssertion, method, dsig.SHA512DigestMethod)

			_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			require.NoError(t, err)
		})
	}
}

func TestSPRefusesSignatureMethodsThatAreNotListed(t *testing.T) {
	test, body := signatureMethodResponse(t, SignResponseAndAssertion, dsig.RSASHA512SignatureMethod, dsig.SHA256DigestMethod)
	spConfig(&test.SP).SignatureMethods = []string{dsig.RSASHA256SignatureMethod}

	_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.Error(t, err)
	assert.ErrorContains(t, privateError(err), "is not allowed")

	spConfig(&test.SP).SignatureMethods = []string{"urn:example:unsupported"}

	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.Error(t, err)
	assert.ErrorContains(t, privateError(err), "ServiceProviderConfig.SignatureMethods")
}

func TestSPRefusesSHA1SignatureBeforeSignatureVerifier(t *testing.T) {
	test, body := signatureMethodResponse(t, SignResponseAndAssertion, dsig.RSASHA1SignatureMethod, dsig.SHA256DigestMethod)

	verifier := &recordingSignatureVerifier{}
	spConfig(&test.SP).SignatureVerifier = verifier

	_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.Error(t, err)
	assert.ErrorContains(t, privateError(err), "is not allowed")
	assert.Equal(t, 0, verifier.calls)

	sha1Accepted(&test.SP)

	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, err)
	assert.NotZero(t, verifier.calls)
}

func TestSPRefusesSHA1LogoutResponseUnlessListed(t *testing.T) {
	t.Run("post", func(t *testing.T) {
		f := newLogoutResponseFixture(t)

		idp := ServiceProvider{Store: &ServiceProviderStore{
			IDPMetadata: spStore(&f.sp).IDPMetadata,
		}, Config: &ServiceProviderConfig{
			Clock:           testClock{},
			EntityID:        spStore(&f.sp).IDPMetadata.EntityID,
			Key:             f.key,
			Certificate:     f.cert,
			SignatureMethod: dsig.RSASHA1SignatureMethod,
		}}
		response, err := idp.MakeLogoutResponse(context.Background(), spConfig(&f.sp).SloURL.String(), "id-request")
		require.NoError(t, err)

		doc := etree.NewDocument()
		doc.SetRoot(response.Element())
		body, err := doc.WriteToBytes()
		require.NoError(t, err)

		form := base64.StdEncoding.EncodeToString(body)

		err = f.sp.ValidateLogoutResponseForm(context.Background(), form, []string{"id-request"})
		require.Error(t, err)
		assert.ErrorContains(t, privateError(err), "is not allowed")

		sha1Accepted(&f.sp)
		assert.NoError(t, f.sp.ValidateLogoutResponseForm(context.Background(), form, []string{"id-request"}))
	})

	t.Run("redirect", func(t *testing.T) {
		f := newLogoutResponseFixture(t)
		query := "SAMLResponse=" + url.QueryEscape(f.message) + "&RelayState=relay&SigAlg=" + url.QueryEscape(dsig.RSASHA1SignatureMethod)
		digest := sha1.Sum([]byte(query)) //nolint:gosec // The test is of a signature with SHA-1.
		signature, err := f.key.Sign(rand.Reader, digest[:], crypto.SHA1)
		require.NoError(t, err)

		query += "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(signature))

		err = f.sp.ValidateLogoutResponseRedirect(context.Background(), &url.URL{RawQuery: query}, []string{"id-request"})
		require.Error(t, err)
		assert.ErrorContains(t, privateError(err), "is not allowed")

		spConfig(&f.sp).SignatureMethods = []string{dsig.RSASHA1SignatureMethod}
		assert.NoError(t, f.sp.ValidateLogoutResponseRedirect(context.Background(), &url.URL{RawQuery: query}, []string{"id-request"}))
	})
}

func sha1Accepted(sp *ServiceProvider) {
	spConfig(sp).SignatureMethods = sha1SignatureFixtureMethods
	spConfig(sp).DigestMethods = sha1DigestFixtureMethods
}

func signatureMethodResponse(t *testing.T, sign ResponseSigning, signatureMethod, digestMethod string) (*IdentityProviderTest, string) {
	t.Helper()

	test, req := encryptedPartsRequest(t)

	if sign == SignResponse {
		wantAssertionsSigned := false
		req.spSSODescriptor.WantAssertionsSigned = &wantAssertionsSigned
	}

	test.Config().IssuancePolicy = issuancePolicyFunc(func(r IssuanceRequest) (Issuance, error) {
		issuance := r.Defaults
		issuance.Sign = sign
		issuance.SignatureMethod = signatureMethod
		issuance.DigestMethod = digestMethod
		issuance.AssertionEncryption = NoAssertionEncryption

		return issuance, nil
	})

	return test, respond(t, req)
}

type recordingSignatureVerifier struct {
	calls int
}

func (v *recordingSignatureVerifier) VerifySignature(_ *ValidationContext, _ *etree.Element) error {
	v.calls++

	return nil
}
