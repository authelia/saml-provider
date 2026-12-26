// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/testcert"
	"authelia.com/provider/saml/samlsp"
)

func TestValidateAcceptsSignedRedirect(t *testing.T) {
	test := signatureTestIDP(t)
	require.NoError(t, validateURL(t, test, signedRedirectURL(t, test).String()))
}

func TestValidateRejectsAlteredRedirect(t *testing.T) {
	testCases := []struct {
		name string
		have func(q string) string
	}{
		{name: "RelayState", have: func(q string) string { return strings.Replace(q, "RelayState=relay", "RelayState=other", 1) }},
		{name: "AddedRelayState", have: func(q string) string {
			return strings.Replace(q, "&RelayState=relay", "", 1) + "&RelayState=relay2"
		}},
		{name: "RemovedRelayState", have: func(q string) string { return strings.Replace(q, "&RelayState=relay", "", 1) }},
		{name: "Signature", have: func(q string) string { return strings.Replace(q, "&Signature=", "&Signature=AAAA", 1) }},
		{name: "NoSignature", have: func(q string) string {
			before, _, _ := strings.Cut(q, "&Signature=")
			return before
		}},
		{name: "NoAlgorithm", have: func(q string) string {
			before, after, _ := strings.Cut(q, "&SigAlg=")
			_, signature, _ := strings.Cut(after, "&Signature=")

			return before + "&Signature=" + signature
		}},
		{name: "OtherAlgorithm", have: func(q string) string {
			return strings.Replace(q, url.QueryEscape(dsig.RSASHA256SignatureMethod), url.QueryEscape(dsig.RSASHA512SignatureMethod), 1)
		}},
		{name: "UnknownAlgorithm", have: func(q string) string {
			return strings.Replace(q, url.QueryEscape(dsig.RSASHA256SignatureMethod), "none", 1)
		}},
		{name: "DuplicateParameter", have: func(q string) string { return q + "&RelayState=other" }},
		{name: "EncodedDuplicateRequest", have: func(q string) string { return "SAML%52equest=AAAA&" + q }},
		{name: "EncodedDuplicateRelay", have: func(q string) string { return "Relay%53tate=other&" + q }},
		{name: "EncodedDuplicateSigalg", have: func(q string) string { return "Sig%41lg=none&" + q }},
		{name: "InvalidParameterEncoding", have: func(q string) string { return q + "&%zz=1" }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := signatureTestIDP(t)
			u := signedRedirectURL(t, test)
			u.RawQuery = tc.have(u.RawQuery)
			assert.True(t, validateURL(t, test, u.String()) != nil)
		})
	}
}

func TestValidateRejectsRedirectSignedByAnotherKey(t *testing.T) {
	test := signatureTestIDP(t)
	other := serviceProviderWithOtherKey(t, test)
	request, err := other.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	require.NoError(t, err)
	u, err := other.RedirectURL(context.Background(), request, "relay")
	require.NoError(t, err)

	assert.ErrorContains(t, validateURL(t, test, u.String()), "signature")
}

func TestValidateRejectsRedirectSignedWithExpiredCertificate(t *testing.T) {
	test := signatureTestIDP(t)
	holdCertificatesToValidity(test)

	test.Config().MaxClockSkew = 100 * 365 * 24 * time.Hour

	u := signedRedirectURL(t, test)
	require.NoError(t, validateURL(t, test, u.String()))

	setTestNow(t, test.SPCertificate.NotAfter.Add(time.Hour))

	assert.ErrorContains(t, validateURL(t, test, u.String()), "signature")
}

func TestValidateRejectsBadSignatureFromUndeclaredSigner(t *testing.T) {
	test := signatureTestIDP(t)
	u := signedRedirectURL(t, test)
	no := false
	metadata := test.SP.Metadata(context.Background())
	metadata.SPSSODescriptors[0].AuthnRequestsSigned = &no
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) { return metadata, nil },
	}
	u.RawQuery = strings.Replace(u.RawQuery, "&Signature=", "&Signature=AAAA", 1)

	assert.ErrorContains(t, validateURL(t, test, u.String()), "signature")
}

func TestValidateRequiresSignatureWhenDeclaredBySP(t *testing.T) {
	test := signatureTestIDP(t)
	unsigned := *cloneSP(&test.SP)
	spConfig(&unsigned).SignatureMethod = ""
	spConfig(&unsigned).SendUnsignedAuthnRequests = true
	request, err := unsigned.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	require.NoError(t, err)
	u, err := unsigned.RedirectURL(context.Background(), request, "relay")
	require.NoError(t, err)

	assert.Contains(t, errorText(validateURL(t, test, u.String())), "not signed")
}

func TestValidateRequiresSignatureWhenDeclaredByAnyDescriptor(t *testing.T) {
	test := signatureTestIDP(t)
	yes, no := true, false
	metadata := test.SP.Metadata(context.Background())
	metadata.SPSSODescriptors[0].AuthnRequestsSigned = &no
	second := metadata.SPSSODescriptors[0]
	second.AuthnRequestsSigned = &yes
	metadata.SPSSODescriptors = append(metadata.SPSSODescriptors, second)
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) { return metadata, nil },
	}

	unsigned := *cloneSP(&test.SP)
	spConfig(&unsigned).SignatureMethod = ""
	spConfig(&unsigned).SendUnsignedAuthnRequests = true
	request, err := unsigned.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	require.NoError(t, err)
	u, err := unsigned.RedirectURL(context.Background(), request, "")
	require.NoError(t, err)

	assert.Contains(t, errorText(validateURL(t, test, u.String())), "not signed")
}

func TestValidateRequiresSignatureWhenWantedByIDP(t *testing.T) {
	test := signatureTestIDP(t)
	spConfig(&test.SP).SignatureMethod = ""
	spConfig(&test.SP).SendUnsignedAuthnRequests = true
	test.Config().WantAuthnRequestsSigned = true

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	require.NoError(t, err)
	u, err := test.SP.RedirectURL(context.Background(), request, "")
	require.NoError(t, err)

	assert.Contains(t, errorText(validateURL(t, test, u.String())), "not signed")
}

func TestValidateAcceptsSignedRequestWhenWantedByIDP(t *testing.T) {
	test := signatureTestIDP(t)
	test.Config().WantAuthnRequestsSigned = true
	require.NoError(t, validateURL(t, test, signedRedirectURL(t, test).String()))
}

func TestMetadataDeclaresWantAuthnRequestsSigned(t *testing.T) {
	test := signatureTestIDP(t)
	assert.Nil(t, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].WantAuthnRequestsSigned)

	test.Config().WantAuthnRequestsSigned = true
	want := test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].WantAuthnRequestsSigned
	require.NotNil(t, want)
	assert.True(t, *want)
}

func TestValidateAcceptsECDSARedirectInXMLSignatureForm(t *testing.T) {
	test := signatureTestIDP(t)
	key := ecdsaServiceProvider(t, test)
	target := ecdsaRedirectURL(t, test, key, func(r, s *big.Int, _ []byte) []byte {
		return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	})

	require.NoError(t, validateURL(t, test, target))
}

func TestValidateRejectsECDSARedirectInDERForm(t *testing.T) {
	test := signatureTestIDP(t)
	key := ecdsaServiceProvider(t, test)
	target := ecdsaRedirectURL(t, test, key, func(_, _ *big.Int, digest []byte) []byte {
		der, err := ecdsa.SignASN1(rand.Reader, key, digest)
		require.NoError(t, err)

		return der
	})

	assert.True(t, validateURL(t, test, target) != nil)
}

func TestValidateRejectsAlgorithmForAnotherKeyType(t *testing.T) {
	test := signatureTestIDP(t)
	key := ecdsaServiceProvider(t, test)
	target := ecdsaRedirectURL(t, test, key, func(r, s *big.Int, _ []byte) []byte {
		return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	})
	target = strings.Replace(target, url.QueryEscape(dsig.ECDSASHA256SignatureMethod), url.QueryEscape(dsig.RSASHA256SignatureMethod), 1)

	assert.True(t, validateURL(t, test, target) != nil)
}

func TestValidateAcceptsSignedPost(t *testing.T) {
	test := signatureTestIDP(t)
	require.NoError(t, validatePost(t, test, signedPostBody(t, &test.SP, nil)))
}

func TestValidateAcceptsPostSignedTwice(t *testing.T) {
	test := signatureTestIDP(t)
	body := signedPostBody(t, &test.SP, func(request *saml.AuthnRequest) {
		require.NoError(t, test.SP.SignAuthnRequest(context.Background(), request))
	})
	require.NoError(t, validatePost(t, test, body))
}

func TestValidateRejectsAlteredSignedPost(t *testing.T) {
	test := signatureTestIDP(t)
	body := signedPostBody(t, &test.SP, nil)
	altered := strings.Replace(string(body), `AssertionConsumerServiceURL="https://sp.example.com/saml2/acs"`,
		`AssertionConsumerServiceURL="https://sp.example.com/saml2/acs" ProviderName="other"`, 1)
	require.True(t, altered != string(body))

	assert.ErrorContains(t, validatePost(t, test, []byte(altered)), "signature")
}

func TestValidateRejectsPostSignedByAnotherKey(t *testing.T) {
	test := signatureTestIDP(t)
	other := serviceProviderWithOtherKey(t, test)

	assert.ErrorContains(t, validatePost(t, test, signedPostBody(t, &other, nil)), "signature")
}

func TestValidateRequiresSignatureOnPostWhenDeclaredBySP(t *testing.T) {
	test := signatureTestIDP(t)
	unsigned := *cloneSP(&test.SP)
	spConfig(&unsigned).SignatureMethod = ""
	spConfig(&unsigned).SendUnsignedAuthnRequests = true
	request, err := unsigned.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	assert.Contains(t, errorText(validatePost(t, test, body)), "not signed")
}

func TestValidateRequiresDestinationOnSignedRequest(t *testing.T) {
	test := signatureTestIDP(t)
	body := signedPostBody(t, &test.SP, func(r *saml.AuthnRequest) { r.Destination = "" })

	assert.Contains(t, errorText(validatePost(t, test, body)), "destination")
}

func TestSignedRedirectResumesThroughFormField(t *testing.T) {
	test := signatureTestIDP(t)
	u := signedRedirectURL(t, test)

	first, err := NewAuthnRequest(&test.IDP, httptest.NewRequest(http.MethodGet, u.String(), nil))
	require.NoError(t, err)
	assert.Equal(t, first.RedirectQuery, u.RawQuery)

	form := url.Values{
		"SAMLRequest":               {base64.StdEncoding.EncodeToString([]byte("<forged/>"))},
		"RelayState":                {"forged"},
		saml.RedirectQueryFormField: {first.RedirectQuery},
	}
	r := httptest.NewRequest(http.MethodPost, signatureTestSSOURL, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	second, err := NewAuthnRequest(&test.IDP, r)
	require.NoError(t, err)

	assert.Equal(t, second.RequestBuffer, first.RequestBuffer)
	assert.Equal(t, second.RelayState, "relay")
	assert.NoError(t, second.Validate())
}

func TestResumedRedirectWithAlteredQueryIsRejected(t *testing.T) {
	test := signatureTestIDP(t)
	u := signedRedirectURL(t, test)

	form := url.Values{saml.RedirectQueryFormField: {strings.Replace(u.RawQuery, "RelayState=relay", "RelayState=other", 1)}}
	r := httptest.NewRequest(http.MethodPost, signatureTestSSOURL, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req, err := NewAuthnRequest(&test.IDP, r)
	require.NoError(t, err)

	assert.ErrorContains(t, req.Validate(), "signature")
}

func TestUnsignedRedirectHasNoRedirectQuery(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	request, err := test.SP.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	require.NoError(t, err)
	u, err := test.SP.RedirectURL(context.Background(), request, "relay")
	require.NoError(t, err)

	req, err := NewAuthnRequest(&test.IDP, httptest.NewRequest(http.MethodGet, u.String(), nil))
	require.NoError(t, err)
	assert.Equal(t, req.RedirectQuery, "")
	assert.NoError(t, req.Validate())
}

func TestValidateIgnoresAttributesSmuggledIntoSignedPost(t *testing.T) {
	test := signatureTestIDP(t)
	metadata := test.SP.Metadata(context.Background())
	metadata.SPSSODescriptors[0].AssertionConsumerServices = append(metadata.SPSSODescriptors[0].AssertionConsumerServices,
		saml.IndexedEndpoint{Binding: saml.HTTPPostBinding, Location: "https://sp.example.com/saml2/other-acs", Index: 9})
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) { return metadata, nil },
	}
	acsAttr := `xmlns:AssertionConsumerServiceURL="https://sp.example.com/saml2/other-acs"`

	testCases := []struct {
		name           string
		haveMutate     func(*saml.AuthnRequest)
		haveAttributes string
	}{
		{"ACSURL", nil, acsAttr},
		{"IsPassive", nil, `xmlns:IsPassive="true"`},
		{"ForceAuthn", nil, `xmlns:ForceAuthn="true"`},
		{"UsedOnlyInSignature", nil, `xmlns:IsPassive="true"`},
		{
			"Expired",
			func(r *saml.AuthnRequest) {
				r.IssueInstant = saml.RelaxedTime{Time: testNow().Add(-30 * 24 * time.Hour)}
			},
			`xmlns:IssueInstant="` + testNow().UTC().Format(time.RFC3339) + `"`,
		},
		{
			"OtherDestination",
			func(r *saml.AuthnRequest) { r.Destination = "https://other-idp.example.com/sso" },
			`xmlns:Destination="` + signatureTestSSOURL + `"`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			signed := signedPostBody(t, &test.SP, tc.haveMutate)
			if tc.name == "UsedOnlyInSignature" {
				signed = []byte(strings.Replace(string(signed), "</ds:Signature>", "<IsPassive:x/></ds:Signature>", 1))
			}

			body := smuggleRootAttributes(t, signed, tc.haveAttributes)
			form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
			r := httptest.NewRequest(http.MethodPost, signatureTestSSOURL, strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req, err := NewAuthnRequest(&test.IDP, r)
			require.NoError(t, err)

			err = req.Validate()
			if tc.haveMutate != nil {
				assert.True(t, err != nil, "the signed values must be the ones checked")
				return
			}

			if err != nil {
				return
			}

			assert.Equal(t, req.acsEndpoint.Location, "https://sp.example.com/saml2/acs")
			assert.Nil(t, req.Request.IsPassive)
			assert.Nil(t, req.Request.ForceAuthn)
		})
	}
}

func TestValidateIgnoresSmuggledNameIDPolicyFormat(t *testing.T) {
	test := signatureTestIDP(t)
	format := "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
	body := signedPostBody(t, &test.SP, func(r *saml.AuthnRequest) {
		r.NameIDPolicy = &saml.NameIDPolicy{Format: &format}
	})
	altered := appendAttributes(t, string(body), "<samlp:NameIDPolicy ", `xmlns:Format="forged"`)

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(altered))}}
	r := httptest.NewRequest(http.MethodPost, signatureTestSSOURL, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req, err := NewAuthnRequest(&test.IDP, r)
	require.NoError(t, err)

	if err := req.Validate(); err != nil {
		return
	}

	assert.Equal(t, *req.Request.NameIDPolicy.Format, format)
}

func TestValidateDoesNotPanicOnOversizedSignedDocument(t *testing.T) {
	test := signatureTestIDP(t)
	unsigned := *cloneSP(&test.SP)
	spConfig(&unsigned).SignatureMethod = ""
	spConfig(&unsigned).SendUnsignedAuthnRequests = true
	request, err := unsigned.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	doc.Root().AddChild(etree.NewElement("ds:Signature"))
	doc.Root().FindElement("./Signature").CreateAttr("xmlns:ds", "http://www.w3.org/2000/09/xmldsig#")

	for range 1100 {
		doc.Root().AddChild(etree.NewElement("x"))
	}

	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	assert.True(t, validatePost(t, test, body) != nil)
}

func TestSigningCertificatesExcludeChain(t *testing.T) {
	test := signatureTestIDP(t)
	key := ecdsaServiceProvider(t, test)
	leaf := spConfig(&test.SP).Certificate
	spConfig(&test.SP).Certificate = test.SPCertificate
	spConfig(&test.SP).Intermediates = []*x509.Certificate{leaf}
	spConfig(&test.SP).SignatureMethod = dsig.RSASHA256SignatureMethod
	spConfig(&test.SP).SendUnsignedAuthnRequests = false
	metadata := test.SP.Metadata(context.Background())
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) { return metadata, nil },
	}
	target := ecdsaRedirectURL(t, test, key, func(r, s *big.Int, _ []byte) []byte {
		return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	})

	assert.True(t, validateURL(t, test, target) != nil)
}

func TestSignedRedirectPreservesRelayState(t *testing.T) {
	for _, relayState := range []string{"a&b=c", "https://app.example.com/x?a=1&b=2", "100%", "a+b", "a b"} {
		t.Run(relayState, func(t *testing.T) {
			test := signatureTestIDP(t)
			request, err := test.SP.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
			require.NoError(t, err)
			u, err := test.SP.RedirectURL(context.Background(), request, relayState)
			require.NoError(t, err)

			req, err := NewAuthnRequest(&test.IDP, httptest.NewRequest(http.MethodGet, u.String(), nil))
			require.NoError(t, err)
			assert.NoError(t, req.Validate())
			assert.Equal(t, req.RelayState, relayState)
		})
	}
}

func TestSignedRedirectExcludesOtherQueryParameters(t *testing.T) {
	test := signatureTestIDP(t)
	request, err := test.SP.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	request.Destination = signatureTestSSOURL + "?tenant=1"
	test.Config().SSOURL.RawQuery = "tenant=1"
	u, err := test.SP.RedirectURL(context.Background(), request, "relay")
	require.NoError(t, err)
	assert.Equal(t, u.Query().Get("tenant"), "1")

	assert.NoError(t, validateURL(t, test, u.String()))
}

func signatureTestIDP(t *testing.T) *IdentityProviderTest {
	t.Helper()
	test := NewIdentityProviderTest(t, applyKey)
	spConfig(&test.SP).SignatureMethod = dsig.RSASHA256SignatureMethod
	spConfig(&test.SP).SendUnsignedAuthnRequests = false

	return test
}

func signedRedirectURL(t *testing.T, test *IdentityProviderTest) *url.URL {
	t.Helper()

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	require.NoError(t, err)
	u, err := test.SP.RedirectURL(context.Background(), request, "relay")
	require.NoError(t, err)

	return u
}

func validateURL(t *testing.T, test *IdentityProviderTest, target string) error {
	t.Helper()

	req, err := NewAuthnRequest(&test.IDP, httptest.NewRequest(http.MethodGet, target, nil))
	if err != nil {
		return err
	}

	return req.Validate()
}

func signedPostBody(t *testing.T, sp *samlsp.Provider, mutate func(*saml.AuthnRequest)) []byte {
	t.Helper()

	unsigned := *cloneSP(sp)
	spConfig(&unsigned).SignatureMethod = ""
	spConfig(&unsigned).SendUnsignedAuthnRequests = true
	request, err := unsigned.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	if mutate != nil {
		mutate(request)
	}

	require.NoError(t, sp.SignAuthnRequest(context.Background(), request))

	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	return buf
}

func validatePost(t *testing.T, test *IdentityProviderTest, body []byte) error {
	t.Helper()

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
	r := httptest.NewRequest(http.MethodPost, signatureTestSSOURL, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req, err := NewAuthnRequest(&test.IDP, r)
	require.NoError(t, err)

	return req.Validate()
}

func serviceProviderWithOtherKey(t *testing.T, test *IdentityProviderTest) samlsp.Provider {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	other := *cloneSP(&test.SP)
	spConfig(&other).Key = key

	return other
}

func ecdsaServiceProvider(t *testing.T, test *IdentityProviderTest) *ecdsa.PrivateKey {
	t.Helper()

	key := testcert.ECDSA(t, elliptic.P256())
	spConfig(&test.SP).Certificate = testcert.New(t, key, testcert.CommonName("sp"), testcert.Validity(test.SPCertificate.NotBefore.Add(-time.Hour), test.SPCertificate.NotAfter))

	return key
}

func ecdsaRedirectURL(t *testing.T, test *IdentityProviderTest, key *ecdsa.PrivateKey, encode func(r, s *big.Int, digest []byte) []byte) string {
	t.Helper()

	unsigned := *cloneSP(&test.SP)
	spConfig(&unsigned).SignatureMethod = ""
	spConfig(&unsigned).SendUnsignedAuthnRequests = true
	request, err := unsigned.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	require.NoError(t, err)
	u, err := unsigned.RedirectURL(context.Background(), request, "")
	require.NoError(t, err)

	query := u.RawQuery + "&SigAlg=" + url.QueryEscape(dsig.ECDSASHA256SignatureMethod)
	h := crypto.SHA256.New()
	h.Write([]byte(query))
	digest := h.Sum(nil)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	require.NoError(t, err)

	u.RawQuery = query + "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(encode(r, s, digest)))

	return u.String()
}

func smuggleRootAttributes(t *testing.T, body []byte, attributes string) []byte {
	t.Helper()
	return []byte(appendAttributes(t, string(body), "<samlp:AuthnRequest ", attributes))
}

func appendAttributes(t *testing.T, body, prefix, attributes string) string {
	t.Helper()

	start := strings.Index(body, prefix)
	require.True(t, start >= 0, "no %s in %s", prefix, body)

	end := start + strings.Index(body[start:], ">")
	if body[end-1] == '/' {
		end--
	}

	return body[:end] + " " + attributes + body[end:]
}
