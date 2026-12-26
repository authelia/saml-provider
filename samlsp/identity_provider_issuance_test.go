// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/xmlutil"
	"authelia.com/provider/saml/samlidp"
	"authelia.com/provider/saml/xmlenc"
)

func TestIssuanceSigningShapes(t *testing.T) {
	testCases := []struct {
		name                                string
		have                                saml.ResponseSigning
		expectedResponse, expectedAssertion bool
	}{
		{"Default", saml.SignResponseAndAssertion, true, true},
		{"AssertionOnly", saml.SignAssertion, false, true},
		{"ResponseOnly", saml.SignResponse, true, false},
	}

	for _, tc := range testCases {
		for _, encrypted := range []bool{true, false} {
			name := tc.name + "/InTheClear"
			if encrypted {
				name = tc.name + "/Encrypted"
			}

			t.Run(name, func(t *testing.T) {
				test := issuanceTestIDP(t)
				issuanceFor(test, samlidp.ServiceProviderIssuance{Sign: tc.have})

				if encrypted {
					issuanceMetadata(test, issuanceWantAssertionsSigned(nil))
				} else {
					issuanceMetadata(test, issuanceWantAssertionsSigned(nil), issuanceUnencrypted)
				}

				responseEl, responseXML, id := issuanceSSO(t, test)

				responseSignature, assertionSignature, wasEncrypted := issuanceSignatures(t, &test.SP, responseEl)
				assert.Equal(t, responseSignature != nil, tc.expectedResponse, "response signature")
				assert.Equal(t, assertionSignature != nil, tc.expectedAssertion, "assertion signature")
				assert.Equal(t, wasEncrypted, encrypted)

				assertion := issuanceAccept(t, &test.SP, responseXML, []string{id})
				assert.Equal(t, assertion.Issuer.Value, test.IDP.Metadata(context.Background()).EntityID)
			})
		}
	}
}

func TestIssuanceWithoutPolicySignsBoth(t *testing.T) {
	test := issuanceTestIDP(t)
	issuanceMetadata(test, issuanceWantAssertionsSigned(nil))

	responseEl, responseXML, id := issuanceSSO(t, test)

	responseSignature, assertionSignature, _ := issuanceSignatures(t, &test.SP, responseEl)

	for _, signature := range []*etree.Element{responseSignature, assertionSignature} {
		signatureMethod, digestMethod := issuanceAlgorithms(t, signature)
		assert.Equal(t, signatureMethod, dsig.RSASHA256SignatureMethod)
		assert.Equal(t, digestMethod, issuanceSHA256Digest)
	}

	issuanceAccept(t, &test.SP, responseXML, []string{id})
}

func TestIssuanceHonoursWantAssertionsSigned(t *testing.T) {
	yes, no := true, false

	testCases := []struct {
		name              string
		expected          *bool
		expectedAssertion bool
	}{
		{"True", &yes, true},
		{"False", &no, false},
		{"Absent", nil, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := issuanceTestIDP(t)
			issuanceFor(test, samlidp.ServiceProviderIssuance{Sign: saml.SignResponse})
			issuanceMetadata(test, issuanceWantAssertionsSigned(tc.expected))

			responseEl, responseXML, id := issuanceSSO(t, test)

			responseSignature, assertionSignature, _ := issuanceSignatures(t, &test.SP, responseEl)
			assert.NotNil(t, responseSignature)
			assert.Equal(t, assertionSignature != nil, tc.expectedAssertion)

			issuanceAccept(t, &test.SP, responseXML, []string{id})
		})
	}
}

func TestIssuanceErrorResponseIsAlwaysSigned(t *testing.T) {
	for _, sign := range []saml.ResponseSigning{saml.SignResponseAndAssertion, saml.SignAssertion, saml.SignResponse} {
		test := issuanceTestIDP(t)
		issuanceFor(test, samlidp.ServiceProviderIssuance{Sign: sign, SignatureMethod: dsig.RSASHA1SignatureMethod})

		test.Config().AssertionMaker = assertionMakerFunc(func(*samlidp.AuthnRequest, *saml.Session) error { return errors.New("boom") })

		body := signedPostBody(t, &test.SP, nil)
		w := serveSSO(test, replayPostRequest(body, nil))
		assertRequestStatus(t, w, authnRequestID(t, body), saml.StatusResponder, "")

		doc, _ := postedResponse(t, w.Body.String())

		signature, err := samlcore.FindChild(doc.Root(), "http://www.w3.org/2000/09/xmldsig#", "Signature")
		require.NoError(t, err)

		signatureMethod, _ := issuanceAlgorithms(t, signature)
		assert.Equal(t, signatureMethod, dsig.RSASHA1SignatureMethod)

		require.NoError(t, test.SP.validateSignature(context.Background(), doc.Root()))
	}
}

func TestIssuanceSignatureMethod(t *testing.T) {
	testCases := []struct {
		name                                     string
		have                                     samlidp.ServiceProviderIssuance
		expectedSignatureMethod, expectedDigests string
	}{
		{"SHA1ForTheServiceProvider", samlidp.ServiceProviderIssuance{SignatureMethod: dsig.RSASHA1SignatureMethod},
			dsig.RSASHA1SignatureMethod, issuanceSHA1Digest},
		{"SHA1WithAnotherDigest", samlidp.ServiceProviderIssuance{SignatureMethod: dsig.RSASHA1SignatureMethod, DigestMethod: issuanceSHA256Digest},
			dsig.RSASHA1SignatureMethod, issuanceSHA256Digest},
		{"DigestOnly", samlidp.ServiceProviderIssuance{DigestMethod: issuanceSHA512Digest},
			dsig.RSASHA256SignatureMethod, issuanceSHA512Digest},
		{"SHA512", samlidp.ServiceProviderIssuance{SignatureMethod: dsig.RSASHA512SignatureMethod},
			dsig.RSASHA512SignatureMethod, issuanceSHA512Digest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := issuanceTestIDP(t)
			issuanceFor(test, tc.have)

			responseEl, responseXML, id := issuanceSSO(t, test)

			responseSignature, assertionSignature, _ := issuanceSignatures(t, &test.SP, responseEl)

			for _, signature := range []*etree.Element{responseSignature, assertionSignature} {
				signatureMethod, digestMethod := issuanceAlgorithms(t, signature)
				assert.Equal(t, signatureMethod, tc.expectedSignatureMethod)
				assert.Equal(t, digestMethod, tc.expectedDigests)
			}

			issuanceAccept(t, &test.SP, responseXML, []string{id})
		})
	}
}

func TestIssuanceSignatureMethodIsForOneServiceProvider(t *testing.T) {
	test := issuanceTestIDP(t)
	test.Config().IssuancePolicy = samlidp.DefaultIssuancePolicy{ServiceProviders: map[string]samlidp.ServiceProviderIssuance{
		"https://legacy.example.com/metadata": {Sign: saml.SignAssertion, SignatureMethod: dsig.RSASHA1SignatureMethod},
	}}

	responseEl, _, _ := issuanceSSO(t, test)

	responseSignature, assertionSignature, _ := issuanceSignatures(t, &test.SP, responseEl)

	for _, signature := range []*etree.Element{responseSignature, assertionSignature} {
		signatureMethod, _ := issuanceAlgorithms(t, signature)
		assert.Equal(t, signatureMethod, dsig.RSASHA256SignatureMethod)
	}
}

func TestIssuancePolicyReceivesTheRequest(t *testing.T) {
	test := issuanceTestIDP(t)

	var requests []samlidp.IssuanceRequest

	test.Config().IssuancePolicy = issuancePolicyFunc(func(req samlidp.IssuanceRequest) (samlidp.Issuance, error) {
		requests = append(requests, req)

		issuance := req.Defaults
		issuance.Sign = saml.SignAssertion

		return issuance, nil
	})

	responseEl, responseXML, id := issuanceSSO(t, test)

	responseSignature, assertionSignature, _ := issuanceSignatures(t, &test.SP, responseEl)
	assert.Nil(t, responseSignature)
	assert.NotNil(t, assertionSignature)

	issuanceAccept(t, &test.SP, responseXML, []string{id})

	require.True(t, len(requests) > 0)

	for _, req := range requests {
		assert.NotNil(t, req.HTTPRequest)
		require.True(t, req.ServiceProviderMetadata != nil && req.SPSSODescriptor != nil && req.ACSEndpoint != nil)
		assert.Equal(t, req.ServiceProviderMetadata.EntityID, spConfig(&test.SP).MetadataURL.String())
		assert.Equal(t, req.ACSEndpoint.Location, spConfig(&test.SP).AcsURL.String())
		require.NotNil(t, req.AuthnRequest)
		assert.Equal(t, req.AuthnRequest.Request.ID, id)
		require.NotNil(t, req.Session)
		assert.Equal(t, req.Session.ID, "f00f00")
		assert.Equal(t, req.Defaults, samlidp.Issuance{
			SignatureMethod:   dsig.RSASHA256SignatureMethod,
			AssertionLifetime: saml.DefaultMaxIssueDelay,
		})
	}
}

func TestIssuanceIDPInitiated(t *testing.T) {
	test := issuanceTestIDP(t)
	issuanceFor(test, samlidp.ServiceProviderIssuance{Sign: saml.SignAssertion, SignatureMethod: dsig.RSASHA1SignatureMethod})

	w := httptest.NewRecorder()
	test.IDP.ServeIDPInitiated(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/services/sp", nil), samlidp.IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String(), RelayState: "relay"})
	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	doc, _ := postedResponse(t, w.Body.String())

	responseSignature, assertionSignature, _ := issuanceSignatures(t, &test.SP, doc.Root())
	assert.Nil(t, responseSignature)

	signatureMethod, _ := issuanceAlgorithms(t, assertionSignature)
	assert.Equal(t, signatureMethod, dsig.RSASHA1SignatureMethod)

	responseXML, err := doc.WriteToBytes()
	require.NoError(t, err)

	spConfig(&test.SP).AllowIDPInitiated = true
	issuanceAccept(t, &test.SP, responseXML, nil)
}

func TestIssuanceArtifactResponse(t *testing.T) {
	test, _ := artifactTestIDP(t)
	issuanceFor(test, samlidp.ServiceProviderIssuance{Sign: saml.SignAssertion, SignatureMethod: dsig.RSASHA1SignatureMethod})
	issuanceMetadata(test, issuanceUnencrypted)

	artifact, _ := issueTestArtifact(t, test, &test.SP)
	r, _ := artifactResolvePost(t, &test.SP, artifact, nil)

	envelope := soapTestParseResponse(t, serveArtifactResolution(test, r))

	artifactResponseEl := envelope.FindElement("./Body/ArtifactResponse")
	require.NotNil(t, artifactResponseEl)

	signature, err := samlcore.FindChild(artifactResponseEl, "http://www.w3.org/2000/09/xmldsig#", "Signature")
	require.NoError(t, err)

	signatureMethod, digestMethod := issuanceAlgorithms(t, signature)
	assert.Equal(t, signatureMethod, dsig.RSASHA1SignatureMethod)
	assert.Equal(t, digestMethod, issuanceSHA1Digest)

	responseEl, err := samlcore.FindChild(artifactResponseEl, xmlutil.SAMLProtocolNS, "Response")
	require.NoError(t, err)
	require.NotNil(t, responseEl)

	responseSignature, assertionSignature, _ := issuanceSignatures(t, &test.SP, responseEl)
	assert.Nil(t, responseSignature)

	signatureMethod, _ = issuanceAlgorithms(t, assertionSignature)
	assert.Equal(t, signatureMethod, dsig.RSASHA1SignatureMethod)
}

type issuancePolicyFunc func(req samlidp.IssuanceRequest) (samlidp.Issuance, error)

func (f issuancePolicyFunc) Issuance(_ context.Context, req samlidp.IssuanceRequest) (samlidp.Issuance, error) {
	return f(req)
}

func issuanceTestIDP(t *testing.T) *IdentityProviderTest {
	t.Helper()

	test := signatureTestIDP(t)
	useSession(test)

	previousRand, previousEncryptionRand := saml.RandReader, xmlenc.RandReader

	t.Cleanup(func() { saml.RandReader, xmlenc.RandReader = previousRand, previousEncryptionRand })

	saml.RandReader, xmlenc.RandReader = rand.Reader, rand.Reader

	spConfig(&test.SP).SignatureMethods, spConfig(&test.SP).DigestMethods = sigverify.SupportedSignatureMethods, sigverify.SupportedDigestMethods

	return test
}

func issuanceFor(test *IdentityProviderTest, issuance samlidp.ServiceProviderIssuance) {
	test.Config().IssuancePolicy = samlidp.DefaultIssuancePolicy{ServiceProviders: map[string]samlidp.ServiceProviderIssuance{
		spConfig(&test.SP).MetadataURL.String(): issuance,
	}}
}

func issuanceMetadata(test *IdentityProviderTest, mutate ...func(*saml.SPSSODescriptor)) {
	inner := test.Store().ServiceProviderProvider

	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(ctx context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			registered, err := inner.GetServiceProvider(ctx, serviceProviderID)
			if err != nil {
				return nil, err
			}

			metadata := registered.GetMetadata()

			for _, f := range mutate {
				f(&metadata.SPSSODescriptors[0])
			}

			return metadata, nil
		},
	}
}

func issuanceUnencrypted(descriptor *saml.SPSSODescriptor) {
	descriptor.KeyDescriptors = slices.DeleteFunc(descriptor.KeyDescriptors, func(key saml.KeyDescriptor) bool {
		return key.Use != "signing"
	})
}

func issuanceWantAssertionsSigned(want *bool) func(*saml.SPSSODescriptor) {
	return func(descriptor *saml.SPSSODescriptor) { descriptor.WantAssertionsSigned = want }
}

func issuanceSSO(t *testing.T, test *IdentityProviderTest) (*etree.Element, []byte, string) {
	t.Helper()

	body := signedPostBody(t, &test.SP, nil)

	w := serveSSO(test, replayPostRequest(body, nil))
	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	doc, _ := postedResponse(t, w.Body.String())

	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	return doc.Root(), buf, authnRequestID(t, body)
}

func issuanceSignatures(t *testing.T, sp *Provider, responseEl *etree.Element) (response, assertion *etree.Element, encrypted bool) {
	t.Helper()

	response, err := samlcore.FindChild(responseEl, "http://www.w3.org/2000/09/xmldsig#", "Signature")
	require.NoError(t, err)

	assertionEl, err := samlcore.FindChild(responseEl, samlcore.SamlAssertionNS, "Assertion")
	require.NoError(t, err)

	if assertionEl == nil {
		encryptedEl, err := samlcore.FindChild(responseEl, samlcore.SamlAssertionNS, "EncryptedAssertion")
		require.NoError(t, err)
		require.True(t, encryptedEl != nil, "the response has no assertion")

		encrypted = true

		assertionEl, err = spDecryptElement(context.Background(), sp, encryptedEl)
		require.NoError(t, err)
	}

	assertion, err = samlcore.FindChild(assertionEl, "http://www.w3.org/2000/09/xmldsig#", "Signature")
	require.NoError(t, err)

	return response, assertion, encrypted
}

func issuanceAlgorithms(t *testing.T, signature *etree.Element) (signatureMethod, digestMethod string) {
	t.Helper()

	require.True(t, signature != nil, "no signature")

	methodEl := signature.FindElement("./SignedInfo/SignatureMethod")
	digestEl := signature.FindElement("./SignedInfo/Reference/DigestMethod")
	require.True(t, methodEl != nil && digestEl != nil)

	return methodEl.SelectAttrValue("Algorithm", ""), digestEl.SelectAttrValue("Algorithm", "")
}

func issuanceAccept(t *testing.T, sp *Provider, responseXML []byte, possibleRequestIDs []string) *saml.Assertion {
	t.Helper()

	assertion, err := sp.ParseXMLResponse(context.Background(), responseXML, possibleRequestIDs, spConfig(sp).AcsURL)
	if invalid, ok := errors.AsType[*InvalidResponseError](err); ok {
		require.NoError(t, invalid.PrivateErr, "the service provider refused the response")
	}

	require.NoError(t, err)

	return assertion.Assertion()
}
