// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto/elliptic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

func TestServiceProviderMetadataListsAlgorithms(t *testing.T) {
	testCases := []struct {
		name     string
		have     []string
		digests  []string
		expected *saml.Extensions
	}{
		// Metadata Profile for Algorithm Support §2.4.
		{
			name: "ShouldListDefaults",
			expected: &saml.Extensions{
				DigestMethods: []saml.DigestMethod{{Algorithm: dsig.SHA256DigestMethod}, {Algorithm: dsig.SHA384DigestMethod}, {Algorithm: dsig.SHA512DigestMethod}},
				SigningMethods: []saml.SigningMethod{
					{Algorithm: dsig.RSASHA256SignatureMethod, MinKeySize: 2048}, {Algorithm: dsig.RSASHA384SignatureMethod, MinKeySize: 2048}, {Algorithm: dsig.RSASHA512SignatureMethod, MinKeySize: 2048},
					{Algorithm: dsig.ECDSASHA256SignatureMethod, MinKeySize: 256}, {Algorithm: dsig.ECDSASHA384SignatureMethod, MinKeySize: 256}, {Algorithm: dsig.ECDSASHA512SignatureMethod, MinKeySize: 256},
				},
			},
		},
		{
			name:    "ShouldListConfiguredInOrder",
			have:    []string{dsig.RSASHA512SignatureMethod, dsig.RSASHA1SignatureMethod},
			digests: []string{dsig.SHA512DigestMethod},
			expected: &saml.Extensions{
				DigestMethods:  []saml.DigestMethod{{Algorithm: dsig.SHA512DigestMethod}},
				SigningMethods: []saml.SigningMethod{{Algorithm: dsig.RSASHA512SignatureMethod, MinKeySize: 2048}, {Algorithm: dsig.RSASHA1SignatureMethod, MinKeySize: 2048}},
			},
		},
		{name: "ShouldListNothingThatIsRefused", have: []string{"urn:example:unsupported"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp := NewIdentityProviderTest(t, applyKey).SP
			spConfig(&sp).SignatureMethods, spConfig(&sp).DigestMethods = tc.have, tc.digests
			spConfig(&sp).MinimumSigningRSAKeySize = 0

			assert.Equal(t, tc.expected, sp.Metadata(context.Background()).Extensions)
		})
	}
}

func TestServiceProviderNegotiatesAlgorithms(t *testing.T) {
	ecdsaKey, ecdsaCert := newECDSATestKey(t, elliptic.P384())

	testCases := []struct {
		name            string
		entity          *saml.Extensions
		role            *saml.Extensions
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
			entity:   &saml.Extensions{SigningMethods: []saml.SigningMethod{{Algorithm: dsig.ECDSASHA512SignatureMethod}, {Algorithm: dsig.RSASHA384SignatureMethod}, {Algorithm: dsig.RSASHA256SignatureMethod}}},
			expected: dsig.RSASHA384SignatureMethod,
			digest:   dsig.SHA384DigestMethod,
		},
		{
			name:     "ShouldUseFirstForKeySize",
			entity:   &saml.Extensions{SigningMethods: []saml.SigningMethod{{Algorithm: dsig.RSASHA512SignatureMethod, MinKeySize: 8192}, {Algorithm: dsig.RSASHA384SignatureMethod}}},
			expected: dsig.RSASHA384SignatureMethod,
			digest:   dsig.SHA384DigestMethod,
		},
		{
			name:     "ShouldPreferRole",
			entity:   &saml.Extensions{SigningMethods: []saml.SigningMethod{{Algorithm: dsig.RSASHA384SignatureMethod}}, DigestMethods: []saml.DigestMethod{{Algorithm: dsig.SHA384DigestMethod}}},
			role:     &saml.Extensions{SigningMethods: []saml.SigningMethod{{Algorithm: dsig.RSASHA512SignatureMethod}}, DigestMethods: []saml.DigestMethod{{Algorithm: dsig.SHA256DigestMethod}}},
			expected: dsig.RSASHA512SignatureMethod,
			digest:   dsig.SHA256DigestMethod,
		},
		// Metadata Profile for Algorithm Support §2.6.
		{
			name:     "ShouldNotStepDownToSHA1",
			entity:   &saml.Extensions{SigningMethods: []saml.SigningMethod{{Algorithm: dsig.RSASHA1SignatureMethod}}, DigestMethods: []saml.DigestMethod{{Algorithm: dsig.SHA1DigestMethod}}},
			expected: dsig.RSASHA256SignatureMethod,
			digest:   dsig.SHA256DigestMethod,
		},
		{
			name:            "ShouldUseConfiguredMethod",
			entity:          &saml.Extensions{SigningMethods: []saml.SigningMethod{{Algorithm: dsig.RSASHA384SignatureMethod}}, DigestMethods: []saml.DigestMethod{{Algorithm: dsig.SHA384DigestMethod}}},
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

			request, err := sp.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/sso", saml.HTTPPostBinding, saml.HTTPPostBinding)
			require.NoError(t, err)
			require.NotNil(t, request.Signature)
			assert.Equal(t, tc.expected, request.Signature.FindElement("./SignedInfo/SignatureMethod").SelectAttrValue("Algorithm", ""))
			assert.Equal(t, tc.digest, request.Signature.FindElement("./SignedInfo/Reference/DigestMethod").SelectAttrValue("Algorithm", ""))
		})
	}
}

func TestServiceProviderNegotiatesAlgorithmsOfDestinationRole(t *testing.T) {
	lists := func(method string) saml.RoleDescriptor {
		return saml.RoleDescriptor{Extensions: &saml.Extensions{SigningMethods: []saml.SigningMethod{{Algorithm: method}}}}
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
			spStore(&sp).IDPMetadata = &saml.EntityDescriptor{
				EntityID: spStore(&sp).IDPMetadata.EntityID,
				IDPSSODescriptors: []saml.IDPSSODescriptor{
					{
						RoleDescriptor: lists(dsig.RSASHA512SignatureMethod),
						SingleSignOnServices: []saml.Endpoint{
							{Binding: saml.HTTPPostBinding, Location: "https://idp.example.com/first/sso"},
							{Binding: saml.SOAPBinding, Location: "https://idp.example.com/shared"},
						},
					},
					{
						RoleDescriptor:             lists(dsig.RSASHA384SignatureMethod),
						ArtifactResolutionServices: []saml.IndexedEndpoint{{Binding: saml.SOAPBinding, Location: "https://idp.example.com/second/artifact"}},
						SingleLogoutServices: []saml.Endpoint{{
							Binding: saml.HTTPRedirectBinding, Location: "https://idp.example.com/second/slo", ResponseLocation: "https://idp.example.com/second/slo/response",
						}},
						SingleSignOnServices: []saml.Endpoint{{Binding: saml.HTTPPostBinding, Location: "https://idp.example.com/second/sso"}},
					},
				},
				AttributeAuthorityDescriptors: []saml.AttributeAuthorityDescriptor{{
					RoleDescriptor: lists(dsig.RSASHA256SignatureMethod),
					AttributeServices: []saml.Endpoint{
						{Binding: saml.SOAPBinding, Location: "https://idp.example.com/attributes"},
						{Binding: saml.SOAPBinding, Location: "https://idp.example.com/shared"},
					},
				}},
				AuthnAuthorityDescriptors: []saml.AuthnAuthorityDescriptor{{
					RoleDescriptor: lists(dsig.RSASHA384SignatureMethod),
					AuthnQueryServices: []saml.Endpoint{
						{Binding: saml.SOAPBinding, Location: "https://idp.example.com/authn-query"},
						{Binding: saml.SOAPBinding, Location: "https://idp.example.com/shared"},
					},
				}},
			}

			signingContext, err := sp.signingContextOf(context.Background(), tc.have, tc.message)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, signingContext.GetSignatureMethodIdentifier())

			if tc.have == "" || tc.message != "" {
				return
			}

			request, err := sp.MakeAuthenticationRequest(context.Background(), tc.have, saml.HTTPPostBinding, saml.HTTPPostBinding)
			require.NoError(t, err)
			require.NotNil(t, request.Signature)
			assert.Equal(t, tc.expected, request.Signature.FindElement("./SignedInfo/SignatureMethod").SelectAttrValue("Algorithm", ""))
		})
	}
}
