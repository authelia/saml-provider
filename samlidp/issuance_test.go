// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/samlsp"
	"authelia.com/provider/saml/xmlenc"
)

func TestIssuanceDefaults(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)

	issuance, err := req.Issuance(nil)
	require.NoError(t, err)
	assert.Equal(t, issuance, Issuance{
		Sign:              saml.SignResponseAndAssertion,
		SignatureMethod:   dsig.RSASHA256SignatureMethod,
		AssertionLifetime: saml.DefaultMaxIssueDelay,
	})

	test.Config().SigningKeys[0].SignatureMethods = []string{dsig.RSASHA512SignatureMethod}
	test.Config().AssertionLifetime = time.Minute
	test.Config().IncludeSessionNotOnOrAfter = true

	req, err = hardeningValidate(test, hardeningRequest(`ID="id-2"`, testNow(), hardeningIssuer))
	require.NoError(t, err)

	issuance, err = req.Issuance(nil)
	require.NoError(t, err)
	assert.Equal(t, issuance, Issuance{
		Sign:                       saml.SignResponseAndAssertion,
		SignatureMethod:            dsig.RSASHA512SignatureMethod,
		AssertionLifetime:          time.Minute,
		IncludeSessionNotOnOrAfter: true,
	})
}

func TestIssuanceRefusesWhatCannotBeDone(t *testing.T) {
	for name, issuance := range map[string]ServiceProviderIssuance{
		"signature method of another key type": {SignatureMethod: dsig.ECDSASHA256SignatureMethod},
		"unknown signature method":             {SignatureMethod: "http://www.w3.org/2001/04/xmldsig-more#rsa-md5"},
		"unknown digest method":                {DigestMethod: "http://www.w3.org/2001/04/xmldsig-more#md5"},
		"unknown signing":                      {Sign: saml.ResponseSigning(42)},
		"negative lifetime":                    {AssertionLifetime: -time.Second},
		"empty audience":                       {AdditionalAudiences: []string{""}},
	} {
		t.Run(name, func(t *testing.T) {
			test := issuanceTestIDP(t)
			issuanceFor(test, issuance)

			logs := &bytes.Buffer{}
			test.Config().Observer = logObserver(logs)

			w := serveSSO(test, replayPostRequest(signedPostBody(t, &test.SP, nil), nil))
			assert.Equal(t, w.Code, http.StatusInternalServerError)
			assert.False(t, strings.Contains(w.Body.String(), "SAMLResponse"))
			assert.Contains(t, logs.String(), "IssuancePolicy")
		})
	}
}

func TestIssuancePolicyErrorFailsTheLogin(t *testing.T) {
	test := issuanceTestIDP(t)
	test.Config().IssuancePolicy = issuancePolicyFunc(func(IssuanceRequest) (Issuance, error) {
		return Issuance{}, errors.New("boom")
	})

	w := serveSSO(test, replayPostRequest(signedPostBody(t, &test.SP, nil), nil))
	assert.Equal(t, w.Code, http.StatusInternalServerError)
	assert.False(t, strings.Contains(w.Body.String(), "SAMLResponse"))
	assert.False(t, strings.Contains(w.Body.String(), "boom"))
}

func TestIssuanceAssertionLifetime(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().AssertionLifetime = 30 * time.Second
	issuanceFor(test, ServiceProviderIssuance{AssertionLifetime: 10 * time.Minute})

	req := issuanceAssertion(t, test, &saml.Session{ID: "f00d", NameID: "alice"})

	confirmation := req.Assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData
	assert.True(t, req.Assertion.Conditions.NotOnOrAfter.Equal(testNow().Add(10*time.Minute)))
	assert.True(t, confirmation.NotOnOrAfter.Equal(testNow().Add(10*time.Minute)))
	assert.True(t, req.Assertion.Conditions.NotBefore.Equal(testNow().Add(-timeutil.DefaultMaxClockSkew)))

	test.Config().IssuancePolicy = DefaultIssuancePolicy{ServiceProviders: map[string]ServiceProviderIssuance{
		"https://other.example.com/metadata": {AssertionLifetime: 10 * time.Minute},
	}}

	req = issuanceAssertion(t, test, &saml.Session{ID: "f00d", NameID: "alice"})
	assert.True(t, req.Assertion.Conditions.NotOnOrAfter.Equal(testNow().Add(30*time.Second)))
}

func TestIssuanceSessionNotOnOrAfter(t *testing.T) {
	yes, no := true, false
	expire := testNow().Add(time.Hour)

	for _, tc := range []struct {
		name     string
		idp      bool
		override *bool
		stated   bool
	}{
		{"on for the service provider", false, &yes, true},
		{"off for the service provider", true, &no, false},
		{"as the identity provider, on", true, nil, true},
		{"as the identity provider, off", false, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.Config().IncludeSessionNotOnOrAfter = tc.idp
			issuanceFor(test, ServiceProviderIssuance{IncludeSessionNotOnOrAfter: tc.override})

			req := issuanceAssertion(t, test, &saml.Session{ID: "f00d", NameID: "alice", ExpireTime: expire})

			got := req.Assertion.AuthnStatements[0].SessionNotOnOrAfter
			require.Equal(t, got != nil, tc.stated)

			if tc.stated {
				assert.True(t, got.Equal(expire))
			}
		})
	}
}

func TestIssuanceAdditionalAudiences(t *testing.T) {
	test := issuanceTestIDP(t)
	issuanceFor(test, ServiceProviderIssuance{AdditionalAudiences: []string{
		"https://alias.example.com/sp",
		spConfig(&test.SP).MetadataURL.String(),
		"urn:example:proxy",
		"https://alias.example.com/sp",
	}})

	_, responseXML, id := issuanceSSO(t, test)

	assertion := issuanceAccept(t, &test.SP, responseXML, []string{id})

	require.Len(t, assertion.Conditions.AudienceRestrictions, 1)
	assert.Equal(t, assertion.Conditions.AudienceRestrictions[0].Audiences, []saml.Audience{
		{Value: spConfig(&test.SP).MetadataURL.String()},
		{Value: "https://alias.example.com/sp"},
		{Value: "urn:example:proxy"},
	})
}

func TestIssuanceArtifactEndToEnd(t *testing.T) {
	for name, sign := range map[string]saml.ResponseSigning{"assertion only": saml.SignAssertion, "response only": saml.SignResponse} {
		for _, encrypted := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, encrypted %t", name, encrypted), func(t *testing.T) {
				test, logs := artifactTestIDP(t)
				issuanceFor(test, ServiceProviderIssuance{Sign: sign})

				if encrypted {
					issuanceMetadata(test, issuanceWantAssertionsSigned(nil))
				} else {
					issuanceMetadata(test, issuanceWantAssertionsSigned(nil), issuanceUnencrypted)
				}

				artifactEndToEnd(t, test, logs)
			})
		}
	}
}

func TestIssuanceECPEndToEnd(t *testing.T) {
	for _, tc := range []struct {
		name                string
		sign                saml.ResponseSigning
		response, assertion bool
	}{
		{"assertion only", saml.SignAssertion, false, true},
		{"response only", saml.SignResponse, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test, _, sp := newECPEndToEnd(t)
			issuanceMetadata(test, issuanceWantAssertionsSigned(nil))

			test.Config().IssuancePolicy = DefaultIssuancePolicy{ServiceProviders: map[string]ServiceProviderIssuance{
				spConfig(sp).MetadataURL.String(): {Sign: tc.sign, SignatureMethod: dsig.RSASHA384SignatureMethod},
			}}

			request, err := sp.MakeAuthenticationRequest(context.Background(), "", saml.HTTPPostBinding, saml.PAOSBinding)
			require.NoError(t, err)

			client := &ecpTestClient{t: t, username: "alice", password: "secret"}
			responseXML := client.exchange(ecpTestPAOSRequest(t, request, ecpTestPAOSURL), sp.GetSSOBindingLocation(context.Background(), saml.SOAPBinding))

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromBytes(responseXML))

			responseSignature, assertionSignature, _ := issuanceSignatures(t, sp, doc.Root())
			assert.Equal(t, responseSignature != nil, tc.response)
			assert.Equal(t, assertionSignature != nil, tc.assertion)

			for _, signature := range []*etree.Element{responseSignature, assertionSignature} {
				if signature != nil {
					signatureMethod, _ := issuanceAlgorithms(t, signature)
					assert.Equal(t, signatureMethod, dsig.RSASHA384SignatureMethod)
				}
			}

			issuanceAccept(t, sp, responseXML, []string{request.ID})
		})
	}
}

func TestIssuanceQueryResponse(t *testing.T) {
	e := newQueryE2E(t)
	f, sp := e.f, &e.f.test.SP

	issuanceMetadata(f.test, issuanceWantAssertionsSigned(nil))
	issuanceFor(f.test, ServiceProviderIssuance{Sign: saml.SignResponse, SignatureMethod: dsig.RSASHA1SignatureMethod, DigestMethod: dsig.SHA1DigestMethod})

	spConfig(sp).SignatureMethods, spConfig(sp).DigestMethods = sigverify.SupportedSignatureMethods, sigverify.SupportedDigestMethods

	issued := e.sso(t)

	query := f.attributeQuery()
	query.Destination, query.Subject = e.attributeService, &saml.Subject{NameID: issued.Subject.NameID}

	req, err := http.NewRequest(http.MethodPost, e.attributeService, bytes.NewReader(soapLogoutEnvelope(t, signQueryElement(t, sp, query.Element()))))
	require.NoError(t, err)

	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("SOAPAction", `"`+samlcore.SoapActionSAML+`"`)

	res, err := e.server.Client().Do(req)
	require.NoError(t, err)

	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.Equal(t, res.StatusCode, http.StatusOK, "body: %s", body)

	_, _, message, err := samlcore.ParseSOAPEnvelope(body)
	require.NoError(t, err)
	require.Equal(t, message.Tag, "Response")

	responseSignature, assertionSignature, _ := issuanceSignatures(t, sp, message)
	assert.Nil(t, assertionSignature)

	signatureMethod, digestMethod := issuanceAlgorithms(t, responseSignature)
	assert.Equal(t, signatureMethod, dsig.RSASHA1SignatureMethod)
	assert.Equal(t, digestMethod, issuanceSHA1Digest)

	require.NoError(t, spValidateSignature(context.Background(), sp, message))
}

func TestIssuanceLogoutRequestSignatureMethod(t *testing.T) {
	f := newPropagationFixture(t)

	f.test.Config().IssuancePolicy = DefaultIssuancePolicy{ServiceProviders: map[string]ServiceProviderIssuance{
		spConfig(f.a).MetadataURL.String(): {SignatureMethod: dsig.RSASHA1SignatureMethod},
		spConfig(f.b).MetadataURL.String(): {SignatureMethod: dsig.RSASHA512SignatureMethod},
	}}

	location := sentLogoutRequest(t, f.startLogout(t))

	expected := map[string]string{
		spConfig(f.a).SloURL.Host: dsig.RSASHA1SignatureMethod,
		spConfig(f.b).SloURL.Host: dsig.RSASHA512SignatureMethod,
	}

	assert.Equal(t, location.Query().Get("SigAlg"), expected[location.Host])
}

func TestIssuanceSigningContextForServiceProvider(t *testing.T) {
	test := issuanceTestIDP(t)
	issuanceFor(test, ServiceProviderIssuance{SignatureMethod: dsig.RSASHA1SignatureMethod, DigestMethod: issuanceSHA256Digest})

	r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/slo", nil)

	signingContext, err := test.IDP.signingContextFor(r, test.SP.Metadata(context.Background()))
	require.NoError(t, err)
	assert.Equal(t, signingContext.GetSignatureMethodIdentifier(), dsig.RSASHA1SignatureMethod)
	assert.Equal(t, signingContext.GetDigestAlgorithmIdentifier(), issuanceSHA256Digest)

	for _, metadata := range []*saml.EntityDescriptor{nil, {EntityID: "https://other.example.com/metadata"}} {
		signingContext, err = test.IDP.signingContextFor(r, metadata)
		require.NoError(t, err)
		assert.Equal(t, signingContext.GetSignatureMethodIdentifier(), dsig.RSASHA256SignatureMethod)
		assert.Equal(t, signingContext.GetDigestAlgorithmIdentifier(), issuanceSHA256Digest)
	}

	var requests []IssuanceRequest

	test.Config().IssuancePolicy = issuancePolicyFunc(func(req IssuanceRequest) (Issuance, error) {
		requests = append(requests, req)

		return req.Defaults, nil
	})

	_, err = test.IDP.signingContextFor(r, test.SP.Metadata(context.Background()))
	require.NoError(t, err)
	require.Len(t, requests, 1)
	assert.True(t, requests[0].HTTPRequest == r)
	assert.Equal(t, requests[0].ServiceProviderMetadata.EntityID, spConfig(&test.SP).MetadataURL.String())
	assert.True(t, requests[0].SPSSODescriptor == nil && requests[0].ACSEndpoint == nil)
	assert.True(t, requests[0].AuthnRequest == nil && requests[0].Session == nil)
}

type issuancePolicyFunc func(req IssuanceRequest) (Issuance, error)

func (f issuancePolicyFunc) Issuance(_ context.Context, req IssuanceRequest) (Issuance, error) {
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

func issuanceFor(test *IdentityProviderTest, issuance ServiceProviderIssuance) {
	test.Config().IssuancePolicy = DefaultIssuancePolicy{ServiceProviders: map[string]ServiceProviderIssuance{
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

func issuanceWantAssertionsSigned(want *bool) func(*saml.SPSSODescriptor) { //nolint:unparam // The helper is as it is in the tests of package samlsp, which use all of it.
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

func issuanceSignatures(t *testing.T, sp *samlsp.Provider, responseEl *etree.Element) (response, assertion *etree.Element, encrypted bool) { //nolint:unparam // The helper is as it is in the tests of package samlsp, which use all of it.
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

func issuanceAccept(t *testing.T, sp *samlsp.Provider, responseXML []byte, possibleRequestIDs []string) *saml.Assertion {
	t.Helper()

	assertion, err := sp.ParseXMLResponse(context.Background(), responseXML, possibleRequestIDs, spConfig(sp).AcsURL)
	if invalid, ok := errors.AsType[*samlsp.InvalidResponseError](err); ok {
		t.Fatalf("the service provider refused the response: %s", invalid.PrivateErr)
	}

	require.NoError(t, err)

	return assertion.Assertion()
}

func issuanceAssertion(t *testing.T, test *IdentityProviderTest, session *saml.Session) *AuthnRequest {
	t.Helper()

	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, session))

	return req
}
