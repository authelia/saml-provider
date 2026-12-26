// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"crypto/elliptic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
)

func TestServiceProviderMetadataListsAlgorithms(t *testing.T) {
	testCases := []struct {
		name     string
		have     []string
		digests  []string
		expected *Extensions
	}{
		// Metadata Profile for Algorithm Support §2.4.
		{
			name: "ShouldListDefaults",
			expected: &Extensions{
				DigestMethods: []DigestMethod{{Algorithm: dsig.SHA256DigestMethod}, {Algorithm: dsig.SHA384DigestMethod}, {Algorithm: dsig.SHA512DigestMethod}},
				SigningMethods: []SigningMethod{
					{Algorithm: dsig.RSASHA256SignatureMethod}, {Algorithm: dsig.RSASHA384SignatureMethod}, {Algorithm: dsig.RSASHA512SignatureMethod},
					{Algorithm: dsig.ECDSASHA256SignatureMethod}, {Algorithm: dsig.ECDSASHA384SignatureMethod}, {Algorithm: dsig.ECDSASHA512SignatureMethod},
				},
			},
		},
		{
			name:    "ShouldListConfiguredInOrder",
			have:    []string{dsig.RSASHA512SignatureMethod, dsig.RSASHA1SignatureMethod},
			digests: []string{dsig.SHA512DigestMethod},
			expected: &Extensions{
				DigestMethods:  []DigestMethod{{Algorithm: dsig.SHA512DigestMethod}},
				SigningMethods: []SigningMethod{{Algorithm: dsig.RSASHA512SignatureMethod}, {Algorithm: dsig.RSASHA1SignatureMethod}},
			},
		},
		{name: "ShouldListNothingThatIsRefused", have: []string{"urn:example:unsupported"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp := NewIdentityProviderTest(t, applyKey).SP
			spConfig(&sp).SignatureMethods, spConfig(&sp).DigestMethods = tc.have, tc.digests

			assert.Equal(t, tc.expected, sp.Metadata(context.Background()).Extensions)
		})
	}
}

func TestServiceProviderNegotiatesAlgorithms(t *testing.T) {
	ecdsaKey, ecdsaCert := newECDSATestKey(t, elliptic.P384())

	testCases := []struct {
		name            string
		entity          *Extensions
		role            *Extensions
		signatureMethod string
		ecdsa           bool
		expected        string
		digest          string
	}{
		{
			name:     "ShouldUseDefaultWhenNothingIsListed",
			expected: dsig.RSASHA256SignatureMethod,
			digest:   dsig.SHA256DigestMethod,
		},
		{
			name:     "ShouldUseDefaultForCurveWhenNothingIsListed",
			ecdsa:    true,
			expected: dsig.ECDSASHA384SignatureMethod,
			digest:   dsig.SHA384DigestMethod,
		},
		// Metadata Profile for Algorithm Support §2.5.
		{
			name:     "ShouldUseFirstThatKeyCanSignWith",
			entity:   &Extensions{SigningMethods: []SigningMethod{{Algorithm: dsig.ECDSASHA512SignatureMethod}, {Algorithm: dsig.RSASHA384SignatureMethod}, {Algorithm: dsig.RSASHA256SignatureMethod}}},
			expected: dsig.RSASHA384SignatureMethod,
			digest:   dsig.SHA384DigestMethod,
		},
		{
			name:     "ShouldUseFirstForKeySize",
			entity:   &Extensions{SigningMethods: []SigningMethod{{Algorithm: dsig.RSASHA512SignatureMethod, MinKeySize: 8192}, {Algorithm: dsig.RSASHA384SignatureMethod}}},
			expected: dsig.RSASHA384SignatureMethod,
			digest:   dsig.SHA384DigestMethod,
		},
		{
			name:     "ShouldPreferRole",
			entity:   &Extensions{SigningMethods: []SigningMethod{{Algorithm: dsig.RSASHA384SignatureMethod}}, DigestMethods: []DigestMethod{{Algorithm: dsig.SHA384DigestMethod}}},
			role:     &Extensions{SigningMethods: []SigningMethod{{Algorithm: dsig.RSASHA512SignatureMethod}}, DigestMethods: []DigestMethod{{Algorithm: dsig.SHA256DigestMethod}}},
			expected: dsig.RSASHA512SignatureMethod,
			digest:   dsig.SHA256DigestMethod,
		},
		// Metadata Profile for Algorithm Support §2.6.
		{
			name:     "ShouldNotStepDownToSHA1",
			entity:   &Extensions{SigningMethods: []SigningMethod{{Algorithm: dsig.RSASHA1SignatureMethod}}, DigestMethods: []DigestMethod{{Algorithm: dsig.SHA1DigestMethod}}},
			expected: dsig.RSASHA256SignatureMethod,
			digest:   dsig.SHA256DigestMethod,
		},
		{
			name:            "ShouldUseConfiguredMethod",
			entity:          &Extensions{SigningMethods: []SigningMethod{{Algorithm: dsig.RSASHA384SignatureMethod}}, DigestMethods: []DigestMethod{{Algorithm: dsig.SHA384DigestMethod}}},
			signatureMethod: dsig.RSASHA512SignatureMethod,
			expected:        dsig.RSASHA512SignatureMethod,
			digest:          dsig.SHA512DigestMethod,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp := NewIdentityProviderTest(t, applyKey).SP
			spConfig(&sp).SendUnsignedAuthnRequests = false
			spConfig(&sp).SignatureMethod = tc.signatureMethod
			spStore(&sp).IDPMetadata.Extensions = tc.entity
			spStore(&sp).IDPMetadata.IDPSSODescriptors[0].Extensions = tc.role

			if tc.ecdsa {
				spConfig(&sp).Key, spConfig(&sp).Certificate = ecdsaKey, ecdsaCert
			}

			request, err := sp.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/sso", HTTPPostBinding, HTTPPostBinding)
			require.NoError(t, err)
			require.NotNil(t, request.Signature)
			assert.Equal(t, tc.expected, request.Signature.FindElement("./SignedInfo/SignatureMethod").SelectAttrValue("Algorithm", ""))
			assert.Equal(t, tc.digest, request.Signature.FindElement("./SignedInfo/Reference/DigestMethod").SelectAttrValue("Algorithm", ""))
		})
	}
}

func TestServiceProviderNegotiatesAlgorithmsOfDestinationRole(t *testing.T) {
	lists := func(method string) RoleDescriptor {
		return RoleDescriptor{Extensions: &Extensions{SigningMethods: []SigningMethod{{Algorithm: method}}}}
	}

	testCases := []struct {
		name     string
		have     string
		message  string
		expected string
	}{
		// Metadata Profile for Algorithm Support §2.5.
		{name: "ShouldUseRoleOfSingleSignOnService", have: "https://idp.example.com/second/sso", expected: dsig.RSASHA384SignatureMethod},
		{name: "ShouldUseRoleOfSingleLogoutResponseLocation", have: "https://idp.example.com/second/slo/response", expected: dsig.RSASHA384SignatureMethod},
		{name: "ShouldUseRoleOfArtifactResolutionService", have: "https://idp.example.com/second/artifact", expected: dsig.RSASHA384SignatureMethod},
		{name: "ShouldUseRoleOfAttributeService", have: "https://idp.example.com/attributes", expected: dsig.RSASHA256SignatureMethod},
		{name: "ShouldUseRoleOfAuthnQueryService", have: "https://idp.example.com/authn-query", expected: dsig.RSASHA384SignatureMethod},
		{name: "ShouldUseSingleSignOnRoleForSharedLocation", have: "https://idp.example.com/shared", message: "AuthnRequest", expected: dsig.RSASHA512SignatureMethod},
		{name: "ShouldUseAttributeAuthorityForAttributeQueryToSharedLocation", have: "https://idp.example.com/shared", message: "AttributeQuery", expected: dsig.RSASHA256SignatureMethod},
		{name: "ShouldUseAuthnAuthorityForAuthnQueryToSharedLocation", have: "https://idp.example.com/shared", message: "AuthnQuery", expected: dsig.RSASHA384SignatureMethod},
		{name: "ShouldUseFirstRoleForFirstEndpoint", have: "https://idp.example.com/first/sso", expected: dsig.RSASHA512SignatureMethod},
		{name: "ShouldUseFirstRoleForUnknownDestination", have: "https://idp.example.com/unknown", expected: dsig.RSASHA512SignatureMethod},
		{name: "ShouldUseFirstRoleWithoutDestination", expected: dsig.RSASHA512SignatureMethod},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp := NewIdentityProviderTest(t, applyKey).SP
			spConfig(&sp).SendUnsignedAuthnRequests = false
			spStore(&sp).IDPMetadata = &EntityDescriptor{
				EntityID: spStore(&sp).IDPMetadata.EntityID,
				IDPSSODescriptors: []IDPSSODescriptor{
					{
						SSODescriptor: SSODescriptor{RoleDescriptor: lists(dsig.RSASHA512SignatureMethod)},
						SingleSignOnServices: []Endpoint{
							{Binding: HTTPPostBinding, Location: "https://idp.example.com/first/sso"},
							{Binding: SOAPBinding, Location: "https://idp.example.com/shared"},
						},
					},
					{
						SSODescriptor: SSODescriptor{
							RoleDescriptor:             lists(dsig.RSASHA384SignatureMethod),
							ArtifactResolutionServices: []IndexedEndpoint{{Binding: SOAPBinding, Location: "https://idp.example.com/second/artifact"}},
							SingleLogoutServices: []Endpoint{{
								Binding: HTTPRedirectBinding, Location: "https://idp.example.com/second/slo", ResponseLocation: "https://idp.example.com/second/slo/response",
							}},
						},
						SingleSignOnServices: []Endpoint{{Binding: HTTPPostBinding, Location: "https://idp.example.com/second/sso"}},
					},
				},
				AttributeAuthorityDescriptors: []AttributeAuthorityDescriptor{{
					RoleDescriptor: lists(dsig.RSASHA256SignatureMethod),
					AttributeServices: []Endpoint{
						{Binding: SOAPBinding, Location: "https://idp.example.com/attributes"},
						{Binding: SOAPBinding, Location: "https://idp.example.com/shared"},
					},
				}},
				AuthnAuthorityDescriptors: []AuthnAuthorityDescriptor{{
					RoleDescriptor: lists(dsig.RSASHA384SignatureMethod),
					AuthnQueryServices: []Endpoint{
						{Binding: SOAPBinding, Location: "https://idp.example.com/authn-query"},
						{Binding: SOAPBinding, Location: "https://idp.example.com/shared"},
					},
				}},
			}

			signingContext, err := sp.signingContextOf(context.Background(), tc.have, tc.message)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, signingContext.GetSignatureMethodIdentifier())

			if tc.have == "" || tc.message != "" {
				return
			}

			request, err := sp.MakeAuthenticationRequest(context.Background(), tc.have, HTTPPostBinding, HTTPPostBinding)
			require.NoError(t, err)
			require.NotNil(t, request.Signature)
			assert.Equal(t, tc.expected, request.Signature.FindElement("./SignedInfo/SignatureMethod").SelectAttrValue("Algorithm", ""))
		})
	}
}
