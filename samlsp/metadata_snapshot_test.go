// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestServiceProviderRefusesTheIssuerOfMetadataThatDidNotVerifyTheSignature(t *testing.T) {
	for reads := 1; reads <= 5; reads++ {
		test := newExpiringIDPTest(t)

		other := *test.metadata
		other.EntityID = "https://other.example.org"
		other.IDPSSODescriptors = nil

		response := saml.LogoutResponse{
			ID:           "id-response",
			InResponseTo: "id-request",
			Version:      "2.0",
			IssueInstant: saml.RelaxedTime{Time: test.now},
			Destination:  spConfig(&test.sp).SloURL.String(),
			Issuer:       &saml.Issuer{Value: other.EntityID},
			Status:       saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}},
		}

		signer := Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: spConfig(&test.sp).Key, Certificate: spConfig(&test.sp).Certificate, SignatureMethod: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"}}
		require.NoError(t, signer.SignLogoutResponse(context.Background(), &response))

		buf, err := samlcore.ElementToBytes(response.Element())
		require.NoError(t, err)

		test.response = base64.StdEncoding.EncodeToString(buf)

		changeMetadataAfter(&test.sp, reads, &other)

		assert.ErrorContains(t, test.validate(), "issuer does not match", "%d reads", reads)
	}
}

func TestServiceProviderMakesMessagesWithOneVersionOfTheMetadata(t *testing.T) {
	for name, send := range messagesToTheIDP {
		t.Run(name, func(t *testing.T) {
			sp := messageSendingSP(t)
			changeMetadataAfter(sp, 1, &saml.EntityDescriptor{EntityID: "https://other.example.org"})

			out, err := send(sp)
			require.NoError(t, err)
			assert.Contains(t, out, "https://idp.example.org/")
		})
	}
}

func TestServiceProviderRefusesToSendAMessageWithoutAnEndpoint(t *testing.T) {
	for name, send := range messagesToTheIDP {
		t.Run(name, func(t *testing.T) {
			sp := messageSendingSP(t)
			spStore(sp).IDPMetadata = &saml.EntityDescriptor{EntityID: "https://idp.example.org", IDPSSODescriptors: []saml.IDPSSODescriptor{{}}}

			_, err := send(sp)
			assert.ErrorContains(t, err, "has no Single")
		})
	}
}

func TestMetadataSourceDoesNotDisclosePasswords(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{name: "Refused", have: "http://user:" + metadataURLWord + "@127.0.0.1:1/metadata"},
		{name: "AnotherHost", have: "https://user:" + metadataURLWord + "@127.0.0.1:1/metadata"},
		{name: "NotAURL", have: "https://user:" + metadataURLWord + "@127.0.0.1:port/metadata"},
		{name: "WithoutScheme", have: "user:" + metadataURLWord + "@127.0.0.1/metadata"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			resolver, err := NewIdentityProviderMetadataResolver(IdentityProviderMetadataResolverOptions{URL: tc.have})
			if err == nil {
				err = resolver.Refresh(context.Background())

				assert.NotContains(t, resolver.Status().Source, metadataURLWord)
				assert.Contains(t, resolver.Status().Source, "127.0.0.1")
			}

			require.Error(t, err)
			assert.NotContains(t, err.Error(), metadataURLWord)
		})
	}
}

func changeMetadataAfter(sp *Provider, reads int, next *saml.EntityDescriptor) {
	current := spStore(sp).IDPMetadata

	spStore(sp).IDPMetadata = nil
	spStore(sp).IDPMetadataProvider = idpMetadataProviderFunc(func() (*saml.EntityDescriptor, error) {
		if reads == 0 {
			return next, nil
		}

		reads--

		return current, nil
	})
}

func messageSendingSP(t *testing.T) *Provider {
	t.Helper()

	test := newExpiringIDPTest(t)
	descriptor := &test.metadata.IDPSSODescriptors[0]
	descriptor.SingleSignOnServices = append(descriptor.SingleSignOnServices, saml.Endpoint{Binding: saml.HTTPPostBinding, Location: "https://idp.example.org/sso"})
	descriptor.SingleLogoutServices = append(descriptor.SingleLogoutServices, saml.Endpoint{Binding: saml.HTTPPostBinding, Location: "https://idp.example.org/slo"})

	return &test.sp
}

func redirectString(u *url.URL, err error) (string, error) {
	if err != nil {
		return "", err
	}

	return u.String(), nil
}
