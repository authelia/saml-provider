// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

func TestIDPMetadataPublishesTheAlgorithmsItAccepts(t *testing.T) {
	test := NewIdentityProviderTest(t)
	test.Config().SigningKeyEnforcer = nil

	metadata := test.IDP.Metadata(context.Background())

	require.NotNil(t, metadata.Extensions)
	assert.Equal(t, sizedSigningMethods(
		dsig.RSASHA256SignatureMethod, dsig.RSASHA384SignatureMethod, dsig.RSASHA512SignatureMethod,
		dsig.ECDSASHA256SignatureMethod, dsig.ECDSASHA384SignatureMethod, dsig.ECDSASHA512SignatureMethod,
	), metadata.Extensions.SigningMethods)
	assert.Equal(t, digestMethods(
		dsig.SHA256DigestMethod, dsig.SHA384DigestMethod, dsig.SHA512DigestMethod,
	), metadata.Extensions.DigestMethods)

	buf, err := xml.Marshal(metadata)
	require.NoError(t, err)
	assert.False(t, strings.Contains(string(buf), "sha1"))
	assert.Equal(t, 3, strings.Count(string(buf), `MinKeySize="2048"`))
	assert.Equal(t, 3, strings.Count(string(buf), `MinKeySize="256"`))

	assert.Nil(t, metadata.IDPSSODescriptors[0].Extensions)
	assert.Equal(t, metadata.Extensions.SigningMethods, metadata.SigningMethods(&metadata.IDPSSODescriptors[0].RoleDescriptor))

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(buf))
	assert.Equal(t, "Extensions", doc.Root().ChildElements()[0].Tag)
	assert.Equal(t, "IDPSSODescriptor", doc.Root().ChildElements()[1].Tag)
}

func TestIDPMetadataPublishesTheConfiguredAlgorithmsInOrder(t *testing.T) {
	test := NewIdentityProviderTest(t)
	test.Config().SigningKeyEnforcer = nil
	test.Config().SignatureMethods = []string{dsig.ECDSASHA384SignatureMethod, dsig.RSASHA256SignatureMethod}
	test.Config().DigestMethods = []string{dsig.SHA512DigestMethod, dsig.SHA256DigestMethod}

	metadata := test.IDP.Metadata(context.Background())

	assert.Equal(t, sizedSigningMethods(dsig.ECDSASHA384SignatureMethod, dsig.RSASHA256SignatureMethod), metadata.Extensions.SigningMethods)
	assert.Equal(t, digestMethods(dsig.SHA512DigestMethod, dsig.SHA256DigestMethod), metadata.Extensions.DigestMethods)

	test.Config().SignatureMethods = nil

	metadata = test.IDP.Metadata(context.Background())
	assert.Len(t, metadata.Extensions.SigningMethods, 6)
	assert.Equal(t, digestMethods(dsig.SHA512DigestMethod, dsig.SHA256DigestMethod), metadata.Extensions.DigestMethods)
}

func TestIDPMetadataPublishesSHA1OnlyWhenItIsAccepted(t *testing.T) {
	test := NewIdentityProviderTest(t)
	test.Config().SigningKeyEnforcer = nil
	test.Config().SignatureMethods = []string{dsig.RSASHA256SignatureMethod, dsig.RSASHA1SignatureMethod}
	test.Config().DigestMethods = []string{dsig.SHA256DigestMethod, dsig.SHA1DigestMethod}

	metadata := test.IDP.Metadata(context.Background())

	assert.Equal(t, sizedSigningMethods(dsig.RSASHA256SignatureMethod, dsig.RSASHA1SignatureMethod), metadata.Extensions.SigningMethods)
	assert.Equal(t, digestMethods(dsig.SHA256DigestMethod, dsig.SHA1DigestMethod), metadata.Extensions.DigestMethods)
}

// Leaving the smallest key size out would say that there is none.
func TestIDPMetadataPublishesTheSmallestKeySize(t *testing.T) {
	test := NewIdentityProviderTest(t)
	test.Config().SignatureMethods = []string{dsig.RSASHA256SignatureMethod, dsig.ECDSASHA256SignatureMethod}

	sizes := func(enforcer SigningKeyEnforcer) (sizes []int) {
		test.Config().SigningKeyEnforcer = enforcer

		for _, method := range test.IDP.Metadata(context.Background()).Extensions.SigningMethods {
			sizes = append(sizes, method.MinKeySize)
		}

		return sizes
	}

	assert.Equal(t, []int{2048, 256}, sizes(nil))
	assert.Equal(t, []int{3072, 384}, sizes(DefaultSigningKeyEnforcer{MinimumRSAKeySize: 3072, MinimumECKeySize: 384}))
	assert.Equal(t, []int{3072, 384}, sizes(&DefaultSigningKeyEnforcer{MinimumRSAKeySize: 3072, MinimumECKeySize: 384}))
	assert.Equal(t, []int{0, 0}, sizes(signingKeyEnforcerFunc(func(*saml.EntityDescriptor, ServiceProviderSigningKey) error { return nil })))
}

func TestIDPMetadataPublishesNothingItWouldRefuse(t *testing.T) {
	for name, configure := range map[string]func(*Provider){
		"default": func(*Provider) {},
		"custom": func(idp *Provider) {
			idpConfig(idp).SignatureMethods = []string{dsig.ECDSASHA512SignatureMethod, dsig.RSASHA1SignatureMethod}
			idpConfig(idp).DigestMethods = []string{dsig.SHA384DigestMethod}
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t)
			configure(&test.IDP)

			policy, err := test.IDP.signaturePolicy(context.Background(), nil)
			require.NoError(t, err)

			metadata := test.IDP.Metadata(context.Background())

			published := make([]string, 0, len(metadata.Extensions.SigningMethods))
			for _, method := range metadata.Extensions.SigningMethods {
				published = append(published, method.Algorithm)
			}

			assert.Equal(t, policy.SignatureMethods, published)

			published = published[:0]
			for _, method := range metadata.Extensions.DigestMethods {
				published = append(published, method.Algorithm)
			}

			assert.Equal(t, policy.DigestMethods, published)
		})
	}

	test := NewIdentityProviderTest(t)
	test.Config().SignatureMethods = []string{"http://www.w3.org/2007/05/xmldsig-more#rsa-pss"}

	metadata := test.IDP.Metadata(context.Background())
	assert.Nil(t, metadata.Extensions)
}

func TestIDPMetadataAlgorithmsAreOfTheEntityForEveryRole(t *testing.T) {
	test := NewIdentityProviderTest(t)

	ed := &saml.EntityDescriptor{
		IDPSSODescriptors:             []saml.IDPSSODescriptor{{}},
		AttributeAuthorityDescriptors: []saml.AttributeAuthorityDescriptor{{}},
	}
	test.IDP.describeMetadata(context.Background(), ed)

	assert.Len(t, ed.Extensions.SigningMethods, 6)
	assert.Nil(t, ed.IDPSSODescriptors[0].Extensions)
	assert.Nil(t, ed.AttributeAuthorityDescriptors[0].Extensions)
	assert.Len(t, ed.SigningMethods(&ed.AttributeAuthorityDescriptors[0].RoleDescriptor), 6)
	assert.Len(t, ed.DigestMethods(&ed.AttributeAuthorityDescriptors[0].RoleDescriptor), 3)
}

func TestIDPMetadataHookCanRemoveTheAlgorithms(t *testing.T) {
	test := NewIdentityProviderTest(t)
	test.Config().MetadataInfo = federationMetadataInfo()
	test.Config().MetadataHook = func(metadata *saml.EntityDescriptor) {
		assert.Len(t, metadata.Extensions.SigningMethods, 6)

		metadata.Extensions.SigningMethods, metadata.Extensions.DigestMethods = nil, nil
	}

	buf, err := xml.Marshal(test.IDP.Metadata(context.Background()))
	require.NoError(t, err)
	assert.False(t, strings.Contains(string(buf), "algsupport"))
	assert.True(t, strings.Contains(string(buf), "EntityAttributes"))
}

func TestSignedIDPMetadataWithAlgorithmsIsVerified(t *testing.T) {
	test, verifier := metadataSigningTest(t)

	signed, err := test.IDP.SignedMetadata(context.Background())
	require.NoError(t, err)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(signed))

	extensions := doc.Root().FindElement("./Extensions")
	require.NotNil(t, extensions)
	assert.Len(t, extensions.ChildElements(), 9)

	for i, child := range extensions.ChildElements() {
		assert.Equal(t, "alg", child.Space)
		assert.Equal(t, testNSAlg, child.NamespaceURI())

		if i < 3 {
			assert.Equal(t, "DigestMethod", child.Tag)
		} else {
			assert.Equal(t, "SigningMethod", child.Tag)
		}
	}

	verified, err := verifier.Verify(signed)
	require.NoError(t, err)

	var metadata saml.EntityDescriptor
	require.NoError(t, xml.Unmarshal(verified, &metadata))
	assert.Equal(t, test.IDP.Metadata(context.Background()).Extensions, metadata.Extensions)

	require.Equal(t, 1, strings.Count(string(signed), "ecdsa-sha256"))

	_, err = verifier.Verify([]byte(strings.Replace(string(signed), "ecdsa-sha256", "ecdsa-sha1", 1)))
	assert.NotNil(t, err)
}

func TestIDPNegotiationRespectsKeySizes(t *testing.T) {
	test := issuanceTestIDP(t)

	bits := test.Config().SigningKeys[0].Signer.(*rsa.PrivateKey).N.BitLen()

	for _, tc := range []struct {
		name            string
		signing         []saml.SigningMethod
		signatureMethod string
		logged          bool
	}{
		{
			name: "a minimum above and a maximum below the key are skipped",
			signing: []saml.SigningMethod{
				{Algorithm: dsig.RSASHA512SignatureMethod, MinKeySize: bits + 1},
				{Algorithm: dsig.RSASHA384SignatureMethod, MaxKeySize: bits - 1},
				{Algorithm: dsig.RSASHA256SignatureMethod, MinKeySize: bits, MaxKeySize: bits},
			},
			signatureMethod: dsig.RSASHA256SignatureMethod,
		},
		{
			name: "bounds that hold the key",
			signing: []saml.SigningMethod{
				{Algorithm: dsig.RSASHA512SignatureMethod, MinKeySize: bits - 1, MaxKeySize: bits + 1},
				{Algorithm: dsig.RSASHA384SignatureMethod},
			},
			signatureMethod: dsig.RSASHA512SignatureMethod,
		},
		{
			name:            "no method for a key of this size",
			signing:         []saml.SigningMethod{{Algorithm: dsig.RSASHA512SignatureMethod, MinKeySize: bits * 2}},
			signatureMethod: dsig.RSASHA256SignatureMethod,
			logged:          true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logged := algorithmLog(test)
			test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
				GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) {
					metadata := test.SP.Metadata(context.Background())
					algorithmsListed(tc.signing, nil)(metadata)

					return metadata, nil
				},
			}

			issuance, err := test.IDP.issuance(IssuanceRequest{ServiceProviderMetadata: mustGetServiceProvider(t, test)})
			require.NoError(t, err)
			assert.Equal(t, issuance.SignatureMethod, tc.signatureMethod)
			assert.Equal(t, logged.Len() != 0, tc.logged, logged.String())
		})
	}
}

func TestIDPNegotiationPrefersTheRoleOfTheServiceProvider(t *testing.T) {
	test := issuanceTestIDP(t)

	algorithmMetadata(test, func(metadata *saml.EntityDescriptor) {
		metadata.Extensions = &saml.Extensions{
			SigningMethods: signingMethods(dsig.RSASHA512SignatureMethod),
			DigestMethods:  digestMethods(dsig.SHA256DigestMethod),
		}
		metadata.SPSSODescriptors[0].Extensions = &saml.Extensions{SigningMethods: signingMethods(dsig.RSASHA384SignatureMethod)}
	})

	algorithmsNegotiated(t, test, dsig.RSASHA384SignatureMethod, dsig.SHA256DigestMethod)

	signingContext, err := test.IDP.signingContextFor(httptest.NewRequest(http.MethodGet, "/", nil), mustGetServiceProvider(t, test))
	require.NoError(t, err)
	assert.Equal(t, signingContext.GetSignatureMethodIdentifier(), dsig.RSASHA384SignatureMethod)
	assert.Equal(t, signingContext.GetDigestAlgorithmIdentifier(), dsig.SHA256DigestMethod)
}

func TestIDPNegotiatesTheAlgorithmOfALogoutRequest(t *testing.T) {
	f := newPropagationFixture(t)
	logged := algorithmLog(f.test)

	inner := f.test.Store().ServiceProviderProvider
	f.test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(ctx context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			registered, err := inner.GetServiceProvider(ctx, serviceProviderID)
			if err != nil {
				return nil, err
			}

			metadata := registered.GetMetadata()

			switch serviceProviderID {
			case spConfig(f.a).MetadataURL.String():
				algorithmsListed(signingMethods(dsig.RSASHA1SignatureMethod, dsig.RSASHA384SignatureMethod), nil)(metadata)
			case spConfig(f.b).MetadataURL.String():
				algorithmsListed(signingMethods(dsig.ECDSASHA256SignatureMethod, dsig.RSASHA512SignatureMethod), nil)(metadata)
			}

			return metadata, nil
		},
	}

	expected := map[string]string{
		spConfig(f.a).SloURL.Host: dsig.RSASHA384SignatureMethod,
		spConfig(f.b).SloURL.Host: dsig.RSASHA512SignatureMethod,
	}

	w, id := f.serveSLOFromA(t)

	location := sentLogoutRequest(t, w)
	assert.Equal(t, location.Host, spConfig(f.b).SloURL.Host)
	assert.Equal(t, location.Query().Get("SigAlg"), expected[location.Host])
	sentLogoutRequestElement(t, f.b, location)

	w = serveSLO(f.test, respondAsSP(t, f.b, location))

	location, _ = redirectedLogoutResponse(t, w)
	assert.Equal(t, location.Host, spConfig(f.a).SloURL.Host)
	assert.Equal(t, location.Query().Get("SigAlg"), expected[location.Host])
	assert.NoError(t, f.a.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}))

	assert.Equal(t, "", logged.String())
}

func TestIDPSignsForAnUnknownServiceProviderWithItsOwnMethod(t *testing.T) {
	test := issuanceTestIDP(t)

	signingContext, err := test.IDP.signingContextFor(httptest.NewRequest(http.MethodGet, "/", nil), nil)
	require.NoError(t, err)
	assert.Equal(t, signingContext.GetSignatureMethodIdentifier(), dsig.RSASHA256SignatureMethod)
}

func TestIssuancePolicyDecidesTheAlgorithmOfAPropagatedLogoutResponse(t *testing.T) {
	f := newPropagationFixture(t)

	f.test.Config().IssuancePolicy = DefaultIssuancePolicy{ServiceProviders: map[string]ServiceProviderIssuance{
		spConfig(f.a).MetadataURL.String(): {SignatureMethod: dsig.RSASHA512SignatureMethod},
	}}

	w, id := f.serveSLOFromA(t)
	w = serveSLO(f.test, respondAsSP(t, f.b, sentLogoutRequest(t, w)))

	location, _ := redirectedLogoutResponse(t, w)
	assert.Equal(t, location.Query().Get("SigAlg"), dsig.RSASHA512SignatureMethod)
	assert.NoError(t, f.a.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}))
}

func signingMethods(algorithms ...string) []saml.SigningMethod {
	methods := make([]saml.SigningMethod, 0, len(algorithms))
	for _, algorithm := range algorithms {
		methods = append(methods, saml.SigningMethod{Algorithm: algorithm})
	}

	return methods
}

// sizedSigningMethods returns the methods with the smallest size of key that a DefaultSigningKeyEnforcer trusts.
func sizedSigningMethods(algorithms ...string) []saml.SigningMethod {
	methods := signingMethods(algorithms...)
	for i := range methods {
		methods[i].MinKeySize = saml.DefaultMinimumRSAKeySize
		if strings.Contains(methods[i].Algorithm, "#ecdsa-") {
			methods[i].MinKeySize = saml.DefaultMinimumECKeySize
		}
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

func algorithmsListed(signing []saml.SigningMethod, digests []saml.DigestMethod) func(*saml.EntityDescriptor) { //nolint:unparam // The helper is as it is in the tests of package samlsp, which use all of it.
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

func mustGetServiceProvider(t *testing.T, test *IdentityProviderTest) *saml.EntityDescriptor {
	t.Helper()

	metadata, err := test.Store().ServiceProviderProvider.GetServiceProvider(context.Background(), spConfig(&test.SP).MetadataURL.String())
	require.NoError(t, err)

	return metadata.GetMetadata()
}
