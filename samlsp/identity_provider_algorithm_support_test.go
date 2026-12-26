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
	for _, tc := range []struct {
		name                          string
		signing                       []saml.SigningMethod
		digests                       []saml.DigestMethod
		signatureMethod, digestMethod string
	}{
		{
			name:            "none listed keeps the method of the identity provider",
			signatureMethod: dsig.RSASHA256SignatureMethod, digestMethod: dsig.SHA256DigestMethod,
		},
		{
			name:            "the first of each that can be used, in the order of the service provider",
			signing:         signingMethods(dsig.ECDSASHA384SignatureMethod, "http://www.w3.org/2007/05/xmldsig-more#rsa-pss", dsig.RSASHA512SignatureMethod, dsig.RSASHA256SignatureMethod),
			digests:         digestMethods("http://www.w3.org/2007/05/xmldsig-more#sha3-256", dsig.SHA384DigestMethod, dsig.SHA256DigestMethod),
			signatureMethod: dsig.RSASHA512SignatureMethod, digestMethod: dsig.SHA384DigestMethod,
		},
		{
			name:            "signing methods only, and the digest follows",
			signing:         signingMethods(dsig.RSASHA384SignatureMethod),
			signatureMethod: dsig.RSASHA384SignatureMethod, digestMethod: dsig.SHA384DigestMethod,
		},
		{
			name:            "digest methods only",
			digests:         digestMethods(dsig.SHA512DigestMethod),
			signatureMethod: dsig.RSASHA256SignatureMethod, digestMethod: dsig.SHA512DigestMethod,
		},
		{
			name:            "sha-1 is never negotiated",
			signing:         signingMethods(dsig.RSASHA1SignatureMethod, dsig.RSASHA512SignatureMethod),
			digests:         digestMethods(dsig.SHA1DigestMethod, dsig.SHA384DigestMethod),
			signatureMethod: dsig.RSASHA512SignatureMethod, digestMethod: dsig.SHA384DigestMethod,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test := issuanceTestIDP(t)
			logged := algorithmLog(test)

			algorithmMetadata(test, algorithmsListed(tc.signing, tc.digests))

			algorithmsNegotiated(t, test, tc.signatureMethod, tc.digestMethod)
			assert.Equal(t, "", logged.String())
		})
	}
}

func TestIDPSignsWithItsDefaultWhenNoListedAlgorithmCanBeUsed(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		signing                       []saml.SigningMethod
		digests                       []saml.DigestMethod
		signatureMethod, digestMethod string
		lines                         int
		logged                        []string
	}{
		{
			name:            "no signing method for the key",
			signing:         signingMethods(dsig.ECDSASHA256SignatureMethod, "http://www.w3.org/2007/05/xmldsig-more#rsa-pss"),
			signatureMethod: dsig.RSASHA256SignatureMethod, digestMethod: dsig.SHA256DigestMethod,
			lines: 1, logged: []string{"alg:SigningMethod", dsig.RSASHA256SignatureMethod},
		},
		{
			name:            "only sha-1",
			signing:         signingMethods(dsig.RSASHA1SignatureMethod),
			digests:         digestMethods(dsig.SHA1DigestMethod),
			signatureMethod: dsig.RSASHA256SignatureMethod, digestMethod: dsig.SHA256DigestMethod,
			lines: 2, logged: []string{"alg:SigningMethod", "alg:DigestMethod"},
		},
		{
			name:            "no digest, with a signing method that can be used",
			signing:         signingMethods(dsig.RSASHA512SignatureMethod),
			digests:         digestMethods("http://www.w3.org/2007/05/xmldsig-more#sha3-256"),
			signatureMethod: dsig.RSASHA512SignatureMethod, digestMethod: dsig.SHA512DigestMethod,
			lines: 1, logged: []string{"alg:DigestMethod"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test := issuanceTestIDP(t)
			logged := algorithmLog(test)

			algorithmMetadata(test, algorithmsListed(tc.signing, tc.digests))

			algorithmsNegotiated(t, test, tc.signatureMethod, tc.digestMethod)

			lines := strings.Split(strings.TrimSpace(logged.String()), "\n")
			require.Len(t, lines, tc.lines, logged.String())

			for _, line := range lines {
				assert.Contains(t, line, spConfig(&test.SP).MetadataURL.String())
			}

			for _, expected := range tc.logged {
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
	for name, apply := range map[string]func(*samlidp.Provider, *ecdsa.PrivateKey){
		"key": func(idp *samlidp.Provider, key *ecdsa.PrivateKey) { idpConfig(idp).SigningKeys[0].Signer = key },
		"opaque signer": func(idp *samlidp.Provider, key *ecdsa.PrivateKey) {
			idpConfig(idp).SigningKeys[0].Signer = opaqueSigner{key}
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := issuanceTestIDP(t)

			key := testcert.ECDSA(t, elliptic.P256())
			certificate := testcert.New(t, key, testcert.CommonName("idp"), testcert.Validity(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)))

			apply(&test.IDP, key)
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

	for _, tc := range []struct {
		name                          string
		issuance                      samlidp.ServiceProviderIssuance
		signatureMethod, digestMethod string
	}{
		{"both", samlidp.ServiceProviderIssuance{SignatureMethod: dsig.RSASHA384SignatureMethod, DigestMethod: dsig.SHA256DigestMethod},
			dsig.RSASHA384SignatureMethod, dsig.SHA256DigestMethod},
		{"the method of the identity provider, chosen for the service provider", samlidp.ServiceProviderIssuance{SignatureMethod: dsig.RSASHA256SignatureMethod, DigestMethod: dsig.SHA256DigestMethod},
			dsig.RSASHA256SignatureMethod, dsig.SHA256DigestMethod},
		{"sha-1", samlidp.ServiceProviderIssuance{SignatureMethod: dsig.RSASHA1SignatureMethod, DigestMethod: dsig.SHA1DigestMethod},
			dsig.RSASHA1SignatureMethod, dsig.SHA1DigestMethod},
		{"the signature method only, and the digest is still negotiated", samlidp.ServiceProviderIssuance{SignatureMethod: dsig.RSASHA384SignatureMethod},
			dsig.RSASHA384SignatureMethod, dsig.SHA384DigestMethod},
		{"the digest only, and the signature method is still negotiated", samlidp.ServiceProviderIssuance{DigestMethod: dsig.SHA256DigestMethod},
			dsig.RSASHA512SignatureMethod, dsig.SHA256DigestMethod},
		{"neither", samlidp.ServiceProviderIssuance{Sign: saml.SignResponseAndAssertion},
			dsig.RSASHA512SignatureMethod, dsig.SHA384DigestMethod},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test := issuanceTestIDP(t)
			issuanceFor(test, tc.issuance)
			algorithmMetadata(test, listed)

			algorithmsNegotiated(t, test, tc.signatureMethod, tc.digestMethod)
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
