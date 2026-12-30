// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/samlsp"
)

func TestSPRefusesSHA1SignaturesUnlessListed(t *testing.T) {
	testCases := []struct {
		name                string
		haveSign            saml.ResponseSigning
		haveSignatureMethod string
		haveDigestMethod    string
	}{
		{"ResponseAndAssertion", saml.SignResponseAndAssertion, dsig.RSASHA1SignatureMethod, dsig.SHA1DigestMethod},
		{"ResponseOnly", saml.SignResponse, dsig.RSASHA1SignatureMethod, dsig.SHA256DigestMethod},
		{"AssertionOnly", saml.SignAssertion, dsig.RSASHA1SignatureMethod, dsig.SHA256DigestMethod},
		{"SHA1DigestOfTheResponse", saml.SignResponse, dsig.RSASHA256SignatureMethod, dsig.SHA1DigestMethod},
		{"SHA1DigestOfTheAssertion", saml.SignAssertion, dsig.RSASHA256SignatureMethod, dsig.SHA1DigestMethod},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, body := signatureMethodResponse(t, tc.haveSign, tc.haveSignatureMethod, tc.haveDigestMethod)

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
			test, body := signatureMethodResponse(t, saml.SignResponseAndAssertion, method, dsig.SHA512DigestMethod)

			_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			require.NoError(t, err)
		})
	}
}

func TestSPRefusesSignatureMethodsThatAreNotListed(t *testing.T) {
	test, body := signatureMethodResponse(t, saml.SignResponseAndAssertion, dsig.RSASHA512SignatureMethod, dsig.SHA256DigestMethod)
	spConfig(&test.SP).SignatureMethods = []string{dsig.RSASHA256SignatureMethod}

	_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.Error(t, err)
	assert.ErrorContains(t, privateError(err), "is not allowed")

	spConfig(&test.SP).SignatureMethods = []string{"urn:example:unsupported"}

	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.Error(t, err)
	assert.ErrorContains(t, privateError(err), "samlsp.Config.SignatureMethods")
}

func TestSPRefusesSHA1SignatureBeforeSignatureVerifier(t *testing.T) {
	test, body := signatureMethodResponse(t, saml.SignResponseAndAssertion, dsig.RSASHA1SignatureMethod, dsig.SHA256DigestMethod)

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

func sha1Accepted(sp *samlsp.Provider) {
	spConfig(sp).SignatureMethods = sha1SignatureFixtureMethods
	spConfig(sp).DigestMethods = sha1DigestFixtureMethods
}

func signatureMethodResponse(t *testing.T, sign saml.ResponseSigning, signatureMethod, digestMethod string) (*IdentityProviderTest, string) {
	t.Helper()

	test, req := encryptedPartsRequest(t)

	if sign == saml.SignResponse {
		wantAssertionsSigned := false
		req.spSSODescriptor.WantAssertionsSigned = &wantAssertionsSigned
	}

	test.Config().IssuancePolicy = issuancePolicyFunc(func(r IssuanceRequest) (Issuance, error) {
		issuance := r.Defaults
		issuance.Sign = sign
		issuance.SignatureMethod = signatureMethod
		issuance.DigestMethod = digestMethod
		issuance.AssertionEncryption = saml.NoAssertionEncryption

		return issuance, nil
	})

	return test, respond(t, req)
}

type recordingSignatureVerifier struct {
	calls int
}

func (v *recordingSignatureVerifier) VerifySignature(_ *samlsp.ValidationContext, el *etree.Element) (*etree.Element, error) {
	v.calls++

	return el, nil
}
