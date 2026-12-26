// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/testcert"
	"authelia.com/provider/saml/samlidp"
)

func TestIDPNegotiatesSignatureAlgorithmsWithServiceProvider(t *testing.T) {
	testCases := []struct {
		name                                          string
		haveSigning                                   []saml.SigningMethod
		haveDigests                                   []saml.DigestMethod
		expectedSignatureMethod, expectedDigestMethod string
	}{
		{
			name:                    "NoneListedKeepsTheMethodOfTheIdentityProvider",
			expectedSignatureMethod: dsig.RSASHA256SignatureMethod, expectedDigestMethod: dsig.SHA256DigestMethod,
		},
		{
			name:                    "TheFirstOfEachThatCanBeUsedInTheOrderOfTheServiceProvider",
			haveSigning:             signingMethods(dsig.ECDSASHA384SignatureMethod, "http://www.w3.org/2007/05/xmldsig-more#rsa-pss", dsig.RSASHA512SignatureMethod, dsig.RSASHA256SignatureMethod),
			haveDigests:             digestMethods("http://www.w3.org/2007/05/xmldsig-more#sha3-256", dsig.SHA384DigestMethod, dsig.SHA256DigestMethod),
			expectedSignatureMethod: dsig.RSASHA512SignatureMethod, expectedDigestMethod: dsig.SHA384DigestMethod,
		},
		{
			name:                    "SigningMethodsOnlyAndTheDigestFollows",
			haveSigning:             signingMethods(dsig.RSASHA384SignatureMethod),
			expectedSignatureMethod: dsig.RSASHA384SignatureMethod, expectedDigestMethod: dsig.SHA384DigestMethod,
		},
		{
			name:                    "DigestMethodsOnly",
			haveDigests:             digestMethods(dsig.SHA512DigestMethod),
			expectedSignatureMethod: dsig.RSASHA256SignatureMethod, expectedDigestMethod: dsig.SHA512DigestMethod,
		},
		{
			name:                    "SHA1IsNeverNegotiated",
			haveSigning:             signingMethods(dsig.RSASHA1SignatureMethod, dsig.RSASHA512SignatureMethod),
			haveDigests:             digestMethods(dsig.SHA1DigestMethod, dsig.SHA384DigestMethod),
			expectedSignatureMethod: dsig.RSASHA512SignatureMethod, expectedDigestMethod: dsig.SHA384DigestMethod,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := issuanceTestIDP(t)
			logged := algorithmLog(test)

			algorithmMetadata(test, algorithmsListed(tc.haveSigning, tc.haveDigests))

			algorithmsNegotiated(t, test, tc.expectedSignatureMethod, tc.expectedDigestMethod)
			assert.Equal(t, "", logged.String())
		})
	}
}

func TestIDPSignsWithItsDefaultWhenNoListedAlgorithmCanBeUsed(t *testing.T) {
	testCases := []struct {
		name                                          string
		haveSigning                                   []saml.SigningMethod
		haveDigests                                   []saml.DigestMethod
		expectedSignatureMethod, expectedDigestMethod string
		expectedLines                                 int
		expectedLogged                                []string
	}{
		{
			name:                    "NoSigningMethodForTheKey",
			haveSigning:             signingMethods(dsig.ECDSASHA256SignatureMethod, "http://www.w3.org/2007/05/xmldsig-more#rsa-pss"),
			expectedSignatureMethod: dsig.RSASHA256SignatureMethod, expectedDigestMethod: dsig.SHA256DigestMethod,
			expectedLines: 1, expectedLogged: []string{"alg:SigningMethod", dsig.RSASHA256SignatureMethod},
		},
		{
			name:                    "OnlySHA1",
			haveSigning:             signingMethods(dsig.RSASHA1SignatureMethod),
			haveDigests:             digestMethods(dsig.SHA1DigestMethod),
			expectedSignatureMethod: dsig.RSASHA256SignatureMethod, expectedDigestMethod: dsig.SHA256DigestMethod,
			expectedLines: 2, expectedLogged: []string{"alg:SigningMethod", "alg:DigestMethod"},
		},
		{
			name:                    "NoDigestWithASigningMethodThatCanBeUsed",
			haveSigning:             signingMethods(dsig.RSASHA512SignatureMethod),
			haveDigests:             digestMethods("http://www.w3.org/2007/05/xmldsig-more#sha3-256"),
			expectedSignatureMethod: dsig.RSASHA512SignatureMethod, expectedDigestMethod: dsig.SHA512DigestMethod,
			expectedLines: 1, expectedLogged: []string{"alg:DigestMethod"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := issuanceTestIDP(t)
			logged := algorithmLog(test)

			algorithmMetadata(test, algorithmsListed(tc.haveSigning, tc.haveDigests))

			algorithmsNegotiated(t, test, tc.expectedSignatureMethod, tc.expectedDigestMethod)

			lines := strings.Split(strings.TrimSpace(logged.String()), "\n")
			require.Len(t, lines, tc.expectedLines, logged.String())

			for _, line := range lines {
				assert.Contains(t, line, spConfig(&test.SP).MetadataURL.String())
			}

			for _, expected := range tc.expectedLogged {
				assert.Contains(t, logged.String(), expected)
			}
		})
	}
}

func TestIDPNegotiatesSHA1OnlyWhenItIsItsOwnMethod(t *testing.T) {
	test := issuanceTestIDP(t)
	test.Config().SigningKeys[0].SignatureMethods = []string{dsig.RSASHA1SignatureMethod}

	algorithmMetadata(test, algorithmsListed(
		signingMethods(dsig.RSASHA1SignatureMethod, dsig.RSASHA256SignatureMethod),
		digestMethods(dsig.SHA1DigestMethod, dsig.SHA256DigestMethod),
	))

	algorithmsNegotiated(t, test, dsig.RSASHA1SignatureMethod, dsig.SHA1DigestMethod)
}

func TestIDPNegotiatesWithAnECDSAKey(t *testing.T) {
	testCases := []struct {
		name string
		have func(*samlidp.Provider, *ecdsa.PrivateKey)
	}{
		{name: "Key", have: func(idp *samlidp.Provider, key *ecdsa.PrivateKey) { idpConfig(idp).SigningKeys[0].Signer = key }},
		{name: "OpaqueSigner", have: func(idp *samlidp.Provider, key *ecdsa.PrivateKey) {
			idpConfig(idp).SigningKeys[0].Signer = opaqueSigner{key}
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := issuanceTestIDP(t)

			key := testcert.ECDSA(t, elliptic.P256())
			certificate := testcert.New(t, key, testcert.CommonName("idp"), testcert.Validity(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)))

			tc.have(&test.IDP, key)
			test.Config().SigningKeys[0].Certificate = certificate
			spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())

			algorithmMetadata(test, algorithmsListed([]saml.SigningMethod{
				{Algorithm: dsig.RSASHA512SignatureMethod},
				{Algorithm: dsig.ECDSASHA512SignatureMethod, MinKeySize: 384},
				{Algorithm: dsig.ECDSASHA384SignatureMethod, MinKeySize: 256, MaxKeySize: 511},
				{Algorithm: dsig.ECDSASHA256SignatureMethod},
			}, digestMethods(dsig.SHA512DigestMethod)))

			algorithmsNegotiated(t, test, dsig.ECDSASHA384SignatureMethod, dsig.SHA512DigestMethod)
		})
	}
}

func TestIssuancePolicyOverridesNegotiatedAlgorithms(t *testing.T) {
	listed := algorithmsListed(signingMethods(dsig.RSASHA512SignatureMethod), digestMethods(dsig.SHA384DigestMethod))

	testCases := []struct {
		name                                          string
		haveIssuance                                  samlidp.ServiceProviderIssuance
		expectedSignatureMethod, expectedDigestMethod string
	}{
		{"Both", samlidp.ServiceProviderIssuance{SignatureMethod: dsig.RSASHA384SignatureMethod, DigestMethod: dsig.SHA256DigestMethod},
			dsig.RSASHA384SignatureMethod, dsig.SHA256DigestMethod},
		{"TheMethodOfTheIdentityProviderChosenForTheServiceProvider", samlidp.ServiceProviderIssuance{SignatureMethod: dsig.RSASHA256SignatureMethod, DigestMethod: dsig.SHA256DigestMethod},
			dsig.RSASHA256SignatureMethod, dsig.SHA256DigestMethod},
		{"SHA1", samlidp.ServiceProviderIssuance{SignatureMethod: dsig.RSASHA1SignatureMethod, DigestMethod: dsig.SHA1DigestMethod},
			dsig.RSASHA1SignatureMethod, dsig.SHA1DigestMethod},
		{"TheSignatureMethodOnlyAndTheDigestIsStillNegotiated", samlidp.ServiceProviderIssuance{SignatureMethod: dsig.RSASHA384SignatureMethod},
			dsig.RSASHA384SignatureMethod, dsig.SHA384DigestMethod},
		{"TheDigestOnlyAndTheSignatureMethodIsStillNegotiated", samlidp.ServiceProviderIssuance{DigestMethod: dsig.SHA256DigestMethod},
			dsig.RSASHA512SignatureMethod, dsig.SHA256DigestMethod},
		{"Neither", samlidp.ServiceProviderIssuance{Sign: saml.SignResponseAndAssertion},
			dsig.RSASHA512SignatureMethod, dsig.SHA384DigestMethod},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := issuanceTestIDP(t)
			issuanceFor(test, tc.haveIssuance)
			algorithmMetadata(test, listed)

			algorithmsNegotiated(t, test, tc.expectedSignatureMethod, tc.expectedDigestMethod)
		})
	}
}

func TestIssuancePolicyReceivesTheNegotiatedAlgorithms(t *testing.T) {
	test := issuanceTestIDP(t)
	algorithmMetadata(test, algorithmsListed(signingMethods(dsig.RSASHA512SignatureMethod), digestMethods(dsig.SHA384DigestMethod)))

	var defaults []samlidp.Issuance

	test.Config().IssuancePolicy = issuancePolicyFunc(func(req samlidp.IssuanceRequest) (samlidp.Issuance, error) {
		defaults = append(defaults, req.Defaults)

		return samlidp.Issuance{IncludeSessionNotOnOrAfter: true}, nil
	})

	algorithmsNegotiated(t, test, dsig.RSASHA512SignatureMethod, dsig.SHA384DigestMethod)

	require.True(t, len(defaults) != 0)

	for _, issuance := range defaults {
		assert.Equal(t, issuance.SignatureMethod, dsig.RSASHA512SignatureMethod)
		assert.Equal(t, issuance.DigestMethod, dsig.SHA384DigestMethod)
	}
}

func signingMethods(algorithms ...string) []saml.SigningMethod {
	methods := make([]saml.SigningMethod, 0, len(algorithms))
	for _, algorithm := range algorithms {
		methods = append(methods, saml.SigningMethod{Algorithm: algorithm})
	}

	return methods
}

func digestMethods(algorithms ...string) []saml.DigestMethod {
	methods := make([]saml.DigestMethod, 0, len(algorithms))
	for _, algorithm := range algorithms {
		methods = append(methods, saml.DigestMethod{Algorithm: algorithm})
	}

	return methods
}

func algorithmMetadata(test *IdentityProviderTest, mutate func(*saml.EntityDescriptor)) {
	inner := test.Store().ServiceProviderProvider

	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(ctx context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			registered, err := inner.GetServiceProvider(ctx, serviceProviderID)
			if err != nil {
				return nil, err
			}

			metadata := registered.GetMetadata()

			mutate(metadata)

			return metadata, nil
		},
	}
}

func algorithmsListed(signing []saml.SigningMethod, digests []saml.DigestMethod) func(*saml.EntityDescriptor) {
	return func(metadata *saml.EntityDescriptor) {
		metadata.Extensions = &saml.Extensions{SigningMethods: signing, DigestMethods: digests}
	}
}

func algorithmLog(test *IdentityProviderTest) *bytes.Buffer {
	var buf bytes.Buffer

	test.Config().Observer = logObserver(&buf)

	return &buf
}

func algorithmsNegotiated(t *testing.T, test *IdentityProviderTest, signatureMethod, digestMethod string) {
	t.Helper()

	responseEl, responseXML, id := issuanceSSO(t, test)

	responseSignature, assertionSignature, _ := issuanceSignatures(t, &test.SP, responseEl)

	for _, signature := range []*etree.Element{responseSignature, assertionSignature} {
		gotSignatureMethod, gotDigestMethod := issuanceAlgorithms(t, signature)
		assert.Equal(t, gotSignatureMethod, signatureMethod)
		assert.Equal(t, gotDigestMethod, digestMethod)
	}

	issuanceAccept(t, &test.SP, responseXML, []string{id})
}
