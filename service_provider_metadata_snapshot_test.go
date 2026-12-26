// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServiceProviderValidatesWithOneVersionOfTheMetadata(t *testing.T) {
	other := &EntityDescriptor{EntityID: "https://other.example.org"}

	for name, validate := range map[string]func(*testing.T) error{
		"Response": func(t *testing.T) error {
			test, body := signedResponseForSP(t)
			changeMetadataAfter(&test.SP, 1, other)
			spStore(&test.SP).ReplayStore = newTestReplayStore(0)

			_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)

			return privateError(err)
		},
		"LogoutResponse on HTTP-POST": func(t *testing.T) error {
			test := newExpiringIDPTest(t)
			changeMetadataAfter(&test.sp, 1, other)

			return test.validate()
		},
		"LogoutResponse on HTTP-Redirect": func(t *testing.T) error {
			f := newLogoutResponseFixture(t)
			changeMetadataAfter(&f.sp, 1, other)

			return f.validate(f.signed(t, ""))
		},
	} {
		t.Run(name, func(t *testing.T) {
			assert.NoError(t, validate(t))
		})
	}
}

func TestServiceProviderRefusesTheIssuerOfMetadataThatDidNotVerifyTheSignature(t *testing.T) {
	for reads := 1; reads <= 5; reads++ {
		test := newExpiringIDPTest(t)

		other := *test.metadata
		other.EntityID = "https://other.example.org"
		other.IDPSSODescriptors = nil

		response := LogoutResponse{
			ID:           "id-response",
			InResponseTo: "id-request",
			Version:      "2.0",
			IssueInstant: RelaxedTime{Time: test.now},
			Destination:  spConfig(&test.sp).SloURL.String(),
			Issuer:       &Issuer{Value: other.EntityID},
			Status:       Status{StatusCode: StatusCode{Value: StatusSuccess}},
		}

		signer := ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{Clock: testClock{}, Key: spConfig(&test.sp).Key, Certificate: spConfig(&test.sp).Certificate, SignatureMethod: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"}}
		require.NoError(t, signer.SignLogoutResponse(context.Background(), &response))

		buf, err := elementToBytes(response.Element())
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
			changeMetadataAfter(sp, 1, &EntityDescriptor{EntityID: "https://other.example.org"})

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
			spStore(sp).IDPMetadata = &EntityDescriptor{EntityID: "https://idp.example.org", IDPSSODescriptors: []IDPSSODescriptor{{}}}

			_, err := send(sp)
			assert.ErrorContains(t, err, "has no Single")
		})
	}
}

func TestServiceProviderKeepsItsDefaultReplayStoreWithAMetadataProvider(t *testing.T) {
	test, body := signedResponseForSP(t)
	metadata := spStore(&test.SP).IDPMetadata

	sp := ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadataProvider: idpMetadataProviderFunc(func() (*EntityDescriptor, error) {
			return metadata, nil
		}),
	}, Config: &ServiceProviderConfig{
		Clock:                                  testClock{},
		Key:                                    spConfig(&test.SP).Key,
		Certificate:                            spConfig(&test.SP).Certificate,
		MetadataURL:                            spConfig(&test.SP).MetadataURL,
		AcsURL:                                 spConfig(&test.SP).AcsURL,
		IgnoreSigningCertificateValidityPeriod: true,
	}}

	_, err := sp.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&sp).AcsURL)
	require.NoError(t, privateError(err))

	_, err = sp.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&sp).AcsURL)
	assert.Error(t, err)
}

func TestMetadataSourceDoesNotDisclosePasswords(t *testing.T) {
	for name, location := range map[string]string{
		"refused":        "http://user:" + metadataURLWord + "@127.0.0.1:1/metadata",
		"another host":   "https://user:" + metadataURLWord + "@127.0.0.1:1/metadata",
		"not a URL":      "https://user:" + metadataURLWord + "@127.0.0.1:port/metadata",
		"without scheme": "user:" + metadataURLWord + "@127.0.0.1/metadata",
	} {
		t.Run(name, func(t *testing.T) {
			resolver, err := NewIdentityProviderMetadataResolver(IdentityProviderMetadataResolverOptions{URL: location})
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

func changeMetadataAfter(sp *ServiceProvider, reads int, next *EntityDescriptor) {
	current := spStore(sp).IDPMetadata

	spStore(sp).IDPMetadata = nil
	spStore(sp).IDPMetadataProvider = idpMetadataProviderFunc(func() (*EntityDescriptor, error) {
		if reads == 0 {
			return next, nil
		}

		reads--

		return current, nil
	})
}

func messageSendingSP(t *testing.T) *ServiceProvider {
	t.Helper()

	test := newExpiringIDPTest(t)
	descriptor := &test.metadata.IDPSSODescriptors[0]
	descriptor.SingleSignOnServices = append(descriptor.SingleSignOnServices, Endpoint{Binding: HTTPPostBinding, Location: "https://idp.example.org/sso"})
	descriptor.SingleLogoutServices = append(descriptor.SingleLogoutServices, Endpoint{Binding: HTTPPostBinding, Location: "https://idp.example.org/slo"})

	return &test.sp
}

func redirectString(u *url.URL, err error) (string, error) {
	if err != nil {
		return "", err
	}

	return u.String(), nil
}
